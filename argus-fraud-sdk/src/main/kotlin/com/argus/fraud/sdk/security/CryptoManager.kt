// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/security/CryptoManager.kt
package com.argus.fraud.sdk.security

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.argus.fraud.sdk.logging.ArgusLogger
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Manages secure storage of the API key using EncryptedSharedPreferences (backed by the
 * Android Keystore on API 23+, or a software-based key on API 21-22).
 *
 * The API key is NEVER stored in plaintext SharedPreferences or written to logs.
 *
 * On API 23+: A dedicated AES-256-GCM key is generated in the Android Keystore under the
 *             alias [KEYSTORE_ALIAS] and used by EncryptedSharedPreferences as the master key.
 * On API 21-22: EncryptedSharedPreferences uses the default MasterKey strategy which falls back
 *               to a software-only key (Keystore is unavailable below API 23).
 */
internal class CryptoManager(private val context: Context) {

    private val TAG = "CryptoManager"

    companion object {
        private const val KEYSTORE_ALIAS = "argus_fraud_sdk_key"
        private const val PREFS_FILE = "argus_secure_prefs"
        private const val KEY_API_KEY = "api_key"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    }

    private val sharedPreferences: SharedPreferences by lazy {
        createEncryptedPreferences()
    }

    /**
     * Stores the API key securely in EncryptedSharedPreferences.
     * The key is encrypted at rest; the raw value must never appear in logs.
     */
    fun storeApiKey(apiKey: String) {
        ArgusLogger.i(TAG, "Storing API key securely")
        try {
            sharedPreferences.edit()
                .putString(KEY_API_KEY, apiKey)
                .apply()
            ArgusLogger.i(TAG, "API key stored successfully")
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Failed to store API key securely", e)
            throw e
        }
    }

    /**
     * Retrieves the API key from EncryptedSharedPreferences.
     * Returns null if the key has not been stored or cannot be decrypted.
     */
    fun retrieveApiKey(): String? {
        ArgusLogger.i(TAG, "Retrieving API key from secure storage")
        return try {
            sharedPreferences.getString(KEY_API_KEY, null).also { key ->
                if (key != null) {
                    ArgusLogger.i(TAG, "API key retrieved successfully")
                } else {
                    ArgusLogger.w(TAG, "API key not found in secure storage")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Failed to retrieve API key", e)
            null
        }
    }

    /**
     * Wipes the stored API key from EncryptedSharedPreferences and removes the
     * Keystore entry. Call this on logout or SDK de-initialization.
     */
    fun clearApiKey() {
        ArgusLogger.i(TAG, "Clearing API key from secure storage")
        try {
            sharedPreferences.edit()
                .remove(KEY_API_KEY)
                .apply()
            ArgusLogger.i(TAG, "API key cleared successfully")
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Failed to clear API key", e)
        }

        // Also remove the keystore entry to fully wipe key material
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(KEYSTORE_ALIAS)) {
                keyStore.deleteEntry(KEYSTORE_ALIAS)
                ArgusLogger.i(TAG, "Keystore entry removed")
            }
        } catch (e: Exception) {
            ArgusLogger.w(TAG, "Failed to remove keystore entry during clear", e)
        }
    }

    /**
     * Returns an AES-256-GCM SecretKey from the Android Keystore, creating it if it does not
     * already exist. Requires API 23+. On API 21-22 this path should not be taken (the
     * MasterKey builder handles the fallback automatically).
     */
    private fun getOrCreateSecretKey(): SecretKey {
        ArgusLogger.d(TAG, "Accessing Android Keystore for AES-256-GCM key")
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        // Return existing key if present
        keyStore.getKey(KEYSTORE_ALIAS, null)?.let {
            ArgusLogger.d(TAG, "Reusing existing Keystore key")
            return it as SecretKey
        }

        // Generate a new key
        ArgusLogger.i(TAG, "Generating new AES-256-GCM Keystore key")
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE
        )
        val keySpec = KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false) // SDK should not require user auth for storage
            .build()

        keyGenerator.init(keySpec)
        return keyGenerator.generateKey().also {
            ArgusLogger.i(TAG, "Keystore key generated successfully")
        }
    }

    /**
     * Creates EncryptedSharedPreferences backed by the Android Keystore (API 23+) or a
     * software MasterKey (API 21-22).
     */
    private fun createEncryptedPreferences(): SharedPreferences {
        ArgusLogger.i(TAG, "Initializing EncryptedSharedPreferences")
        return try {
            val masterKey = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                // API 23+: use our Keystore-backed key
                MasterKey.Builder(context, KEYSTORE_ALIAS)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build()
            } else {
                // API 21-22: MasterKey default (software AES key, best effort on old API)
                MasterKey.Builder(context)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build()
            }

            EncryptedSharedPreferences.create(
                context,
                PREFS_FILE,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            ).also {
                ArgusLogger.i(TAG, "EncryptedSharedPreferences initialized successfully")
            }
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Failed to initialize EncryptedSharedPreferences", e)
            throw IllegalStateException("CryptoManager: could not create secure storage", e)
        }
    }
}
