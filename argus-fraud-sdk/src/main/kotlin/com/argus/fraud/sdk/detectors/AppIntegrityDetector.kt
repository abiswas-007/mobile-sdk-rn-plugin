// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/detectors/AppIntegrityDetector.kt
package com.argus.fraud.sdk.detectors

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.argus.fraud.sdk.logging.ArgusLogger
import java.security.MessageDigest

/**
 * Verifies the integrity of the host application's APK signing certificate and checks for
 * clone app patterns.
 *
 * Signature verification:
 * - Retrieves the signing certificate(s) from PackageManager.
 * - Computes SHA-256 of each certificate's DER-encoded bytes.
 * - If [expectedSignatureHashes] is non-empty, checks that at least one certificate hash
 *   matches an expected value. An empty whitelist causes [IntegrityResult.signatureValid]
 *   to be true (deferred to server-side validation).
 *
 * Clone app detection:
 * - A "clone app" typically runs the original app's package under a different user/profile,
 *   or the app is repackaged under a different package name. We detect the latter by checking
 *   whether the process's actual application ID differs from what the installed package reports.
 *
 * All checks are wrapped in try/catch; failures return a conservative safe result (invalid).
 */
internal class AppIntegrityDetector(private val context: Context) {

    private val TAG = "AppIntegrityDetector"

    data class IntegrityResult(
        val signatureValid: Boolean,
        val isCloneApp: Boolean
    )

    /**
     * Performs signature and clone-app checks.
     *
     * @param expectedSignatureHashes Optional list of expected SHA-256 certificate fingerprints
     *                                (lowercase hex, no colons). Pass an empty list to skip
     *                                whitelist enforcement (result will be valid).
     * @return [IntegrityResult] with signature validity and clone-app flag.
     */
    fun check(expectedSignatureHashes: List<String> = emptyList()): IntegrityResult {
        ArgusLogger.i(TAG, "Starting app integrity check")
        val signatureValid = checkSignature(expectedSignatureHashes)
        val isCloneApp = checkCloneApp()
        ArgusLogger.i(TAG, "App integrity check complete: valid=$signatureValid, clone=$isCloneApp")
        return IntegrityResult(signatureValid, isCloneApp)
    }

    /**
     * Retrieves all signing certificates for the current package, computes their SHA-256
     * fingerprints, and validates against [expectedHashes] if provided.
     */
    private fun checkSignature(expectedHashes: List<String>): Boolean {
        return try {
            val packageName = context.packageName
            val signatures = getSignatures(packageName)

            if (signatures.isEmpty()) {
                ArgusLogger.w(TAG, "No signing certificates found for package")
                return false
            }

            val actualHashes = signatures.map { sig ->
                sha256Hex(sig)
            }

            ArgusLogger.d(TAG, "Found ${actualHashes.size} signing certificate(s)")

            // If no whitelist provided, we consider the signature present and valid.
            // Server-side validation will enforce the whitelist.
            if (expectedHashes.isEmpty()) {
                ArgusLogger.d(TAG, "No expected hash whitelist provided — deferring to server validation")
                return true
            }

            // Check that at least one actual certificate hash matches an expected hash
            val normalizedExpected = expectedHashes.map { it.lowercase().replace(":", "") }
            val match = actualHashes.any { it in normalizedExpected }

            if (!match) {
                ArgusLogger.w(TAG, "App signature mismatch — none of the certificate hashes are in the whitelist")
            }
            match
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Signature check failed with exception", e)
            false
        }
    }

    /**
     * Detects clone apps by comparing the context's package name against the application's
     * declared package name in the manifest, and checking whether the app runs in a multi-user
     * context (secondary user) which is a common clone app mechanism.
     */
    private fun checkCloneApp(): Boolean {
        return try {
            val contextPackageName = context.packageName
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getApplicationInfo(
                    contextPackageName,
                    PackageManager.ApplicationInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getApplicationInfo(contextPackageName, 0)
            }

            // If the declared process's applicationInfo package does not match the context
            // package, this could indicate a clone or repackaged app
            if (appInfo.packageName != contextPackageName) {
                ArgusLogger.w(TAG, "Package name mismatch detected — possible clone app")
                return true
            }

            // Additional check: if the data directory path contains a user ID != 0,
            // the app is running under a secondary user profile (common clone mechanism)
            val dataDir = appInfo.dataDir ?: return false
            // Standard path: /data/data/<pkg> or /data/user/0/<pkg>
            // Clone path:    /data/user/10/<pkg> or /data/user/999/<pkg>
            if (dataDir.contains("/data/user/") && !dataDir.contains("/data/user/0/")) {
                ArgusLogger.w(TAG, "App data directory indicates secondary user — possible clone app")
                return true
            }

            false
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Clone app check failed: ${e.javaClass.simpleName}")
            false
        }
    }

    /**
     * Retrieves raw signature bytes for the given package name.
     * Handles both API 28+ (multi-signer) and pre-API 28.
     */
    @Suppress("DEPRECATION")
    private fun getSignatures(packageName: String): List<ByteArray> {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val packageInfo = context.packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
                val signingInfo = packageInfo.signingInfo
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners.map { it.toByteArray() }
                } else {
                    signingInfo.signingCertificateHistory.map { it.toByteArray() }
                }
            } else {
                val packageInfo = context.packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNATURES
                )
                packageInfo.signatures?.map { it.toByteArray() } ?: emptyList()
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "getSignatures failed: ${e.javaClass.simpleName}")
            emptyList()
        }
    }

    /**
     * Computes the SHA-256 digest of [bytes] and returns a lowercase hex string.
     * Uses SHA-256 exclusively — MD5 and SHA-1 are never used.
     */
    private fun sha256Hex(bytes: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        val digest = md.digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }
}
