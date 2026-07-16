// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/collectors/DeviceCollector.kt
package com.argus.fraud.sdk.collectors

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.provider.Settings
import android.util.DisplayMetrics
import android.view.WindowManager
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.DeviceSignal
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.MessageDigest
import java.util.Locale
import java.util.TimeZone
import java.util.UUID

/**
 * Collects device hardware and software signals for the event payload.
 *
 * Device ID Strategy:
 * - Primary: SHA-256(ANDROID_ID + Build.MANUFACTURER + Build.MODEL)
 * - Fallback: If ANDROID_ID is unavailable, all-zeros, or the known emulator ID,
 *             a random UUID is generated and stored in EncryptedSharedPreferences.
 *             This fallback ID is stable across launches for the same installation.
 *
 * PII guarantees:
 * - IMEI is never read or stored.
 * - ANDROID_ID is only used as input to SHA-256; the raw value is never transmitted.
 * - All hashes use SHA-256 exclusively.
 */
internal class DeviceCollector(private val context: Context) {

    private val TAG = "DeviceCollector"

    companion object {
        private const val PREFS_FILE = "argus_device_prefs"
        private const val KEY_DEVICE_SALT = "device_id_salt"
        // Known all-zeros ANDROID_ID from emulators
        private const val EMULATOR_ANDROID_ID = "9774d56d682e549c"
    }

    suspend fun collect(): DeviceSignal = withContext(Dispatchers.IO) {
        ArgusLogger.i(TAG, "Collecting device signal")

        val deviceIdHash = buildDeviceIdHash()
        val displayMetrics = getDisplayMetrics()
        val battery = getBatteryInfo()
        val storage = getStorageInfo()
        val totalRamGb = getTotalRam()
        val appVersionInfo = getAppVersionInfo()
        val formFactor = determineFormFactor(displayMetrics)
        val timeSinceLastBootMs = SystemClock.elapsedRealtime()
        val appInstallSource = getAppInstallSource()

        DeviceSignal(
            deviceIdHash = deviceIdHash,
            platform = "android",
            formFactor = formFactor,
            manufacturer = Build.MANUFACTURER ?: "unknown",
            model = Build.MODEL ?: "unknown",
            osVersion = Build.VERSION.RELEASE ?: "unknown",
            appVersion = appVersionInfo.first,
            appBuild = appVersionInfo.second,
            screenWidthPx = displayMetrics.widthPixels,
            screenHeightPx = displayMetrics.heightPixels,
            timezone = TimeZone.getDefault().id,
            language = Locale.getDefault().toLanguageTag(),
            batteryLevelPct = battery.first,
            isCharging = battery.second,
            totalStorageGb = storage.first,
            freeStorageGb = storage.second,
            totalRamGb = totalRamGb,
            timeSinceLastBootMs = timeSinceLastBootMs,
            appInstallSource = appInstallSource
        ).also {
            ArgusLogger.i(TAG, "Device signal collected, deviceId=${ArgusLogger.correlationToken(deviceIdHash)}")
        }
    }

    /**
     * Builds a stable, privacy-preserving device ID hash.
     *
     * 1. Reads ANDROID_ID from Settings.Secure.
     * 2. If it's unavailable, null, blank, all-zeros, or the known emulator ID,
     *    falls back to a random UUID stored in EncryptedSharedPreferences.
     * 3. Computes SHA-256(androidId + Build.MANUFACTURER + Build.MODEL).
     */
    private fun buildDeviceIdHash(): String {
        return try {
            var androidId = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ANDROID_ID
            )

            // Validate ANDROID_ID; fall back to stable random ID if invalid
            if (androidId.isNullOrBlank() ||
                androidId == "0000000000000000" ||
                androidId == EMULATOR_ANDROID_ID
            ) {
                ArgusLogger.d(TAG, "ANDROID_ID invalid or emulator — using fallback salt")
                androidId = getOrCreateDeviceSalt()
            }

            val input = "$androidId${Build.MANUFACTURER}${Build.MODEL}"
            sha256Hex(input.toByteArray(Charsets.UTF_8))
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Failed to build device ID hash", e)
            // Last resort: random ID that is NOT stored (will differ per launch)
            sha256Hex(UUID.randomUUID().toString().toByteArray(Charsets.UTF_8))
        }
    }

    /**
     * Retrieves a stable random salt from EncryptedSharedPreferences, creating one if
     * it does not yet exist.
     */
    private fun getOrCreateDeviceSalt(): String {
        return try {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val prefs = EncryptedSharedPreferences.create(
                context,
                PREFS_FILE,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )

            prefs.getString(KEY_DEVICE_SALT, null) ?: run {
                val newSalt = UUID.randomUUID().toString()
                prefs.edit().putString(KEY_DEVICE_SALT, newSalt).apply()
                ArgusLogger.d(TAG, "New device salt created and stored")
                newSalt
            }
        } catch (e: Exception) {
            ArgusLogger.w(TAG, "Could not access EncryptedSharedPreferences for device salt", e)
            // Non-fatal fallback: random value (won't be stable across launches)
            UUID.randomUUID().toString()
        }
    }

    @Suppress("DEPRECATION")
    private fun getDisplayMetrics(): DisplayMetrics {
        val metrics = DisplayMetrics()
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val windowMetrics = (context.getSystemService(Context.WINDOW_SERVICE) as WindowManager)
                    .currentWindowMetrics
                metrics.widthPixels = windowMetrics.bounds.width()
                metrics.heightPixels = windowMetrics.bounds.height()
                // Density still needed from resources
                val dm = context.resources.displayMetrics
                metrics.density = dm.density
                metrics.densityDpi = dm.densityDpi
                metrics
            } else {
                val wm = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
                wm.defaultDisplay.getMetrics(metrics)
                metrics
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "DisplayMetrics collection failed: ${e.javaClass.simpleName}")
            context.resources.displayMetrics
        }
    }

    /** Returns (batteryLevelPct, isCharging). */
    private fun getBatteryInfo(): Pair<Int, Boolean> {
        return try {
            val batteryIntent = context.registerReceiver(
                null,
                IntentFilter(Intent.ACTION_BATTERY_CHANGED)
            )

            val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
            val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
            val levelPct = if (level >= 0 && scale > 0) (level * 100 / scale) else -1

            val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
            val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                    status == BatteryManager.BATTERY_STATUS_FULL

            Pair(levelPct, isCharging)
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Battery info collection failed: ${e.javaClass.simpleName}")
            Pair(-1, false)
        }
    }

    /** Returns (totalStorageGb, freeStorageGb). */
    private fun getStorageInfo(): Pair<Double, Double> {
        return try {
            val stat = StatFs(Environment.getDataDirectory().path)
            val blockSize = stat.blockSizeLong
            val totalBlocks = stat.blockCountLong
            val availableBlocks = stat.availableBlocksLong
            val totalGb = (totalBlocks * blockSize).toDouble() / (1024.0 * 1024.0 * 1024.0)
            val freeGb = (availableBlocks * blockSize).toDouble() / (1024.0 * 1024.0 * 1024.0)
            Pair(
                Math.round(totalGb * 10.0) / 10.0,
                Math.round(freeGb * 10.0) / 10.0
            )
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Storage info collection failed: ${e.javaClass.simpleName}")
            Pair(0.0, 0.0)
        }
    }

    /** Returns total RAM in GB. */
    private fun getTotalRam(): Double {
        return try {
            val activityManager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val memInfo = ActivityManager.MemoryInfo()
            activityManager.getMemoryInfo(memInfo)
            Math.round(memInfo.totalMem.toDouble() / (1024.0 * 1024.0 * 1024.0) * 10.0) / 10.0
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "RAM info collection failed: ${e.javaClass.simpleName}")
            0.0
        }
    }

    /** Returns (versionName, versionCode). */
    private fun getAppVersionInfo(): Pair<String, String> {
        return try {
            val packageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    android.content.pm.PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(context.packageName, 0)
            }
            val versionName = packageInfo.versionName ?: "unknown"
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                packageInfo.longVersionCode.toString()
            } else {
                @Suppress("DEPRECATION")
                packageInfo.versionCode.toString()
            }
            Pair(versionName, versionCode)
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "App version collection failed: ${e.javaClass.simpleName}")
            Pair("unknown", "0")
        }
    }

    /** Determines whether the device is a phone or tablet based on smallest screen width. */
    private fun determineFormFactor(metrics: DisplayMetrics): String {
        return try {
            val smallestWidthDp = minOf(metrics.widthPixels, metrics.heightPixels) / metrics.density
            if (smallestWidthDp >= 600) "tablet" else "phone"
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Form factor determination failed: ${e.javaClass.simpleName}")
            "phone"
        }
    }

    /**
     * Determines how the host app was installed.
     * API 30+: PackageManager.getInstallSourceInfo(); pre-30: getInstallerPackageName().
     * Returns: play_store | sideloaded | adb | unknown
     */
    private fun getAppInstallSource(): String {
        return try {
            val pm = context.packageManager
            val packageName = context.packageName
            val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
            when (installer) {
                "com.android.vending",
                "com.google.android.feedback" -> "play_store"
                null, "" -> "sideloaded"
                else -> if (installer.contains("adb", ignoreCase = true)) "adb" else "sideloaded"
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "App install source detection failed: ${e.javaClass.simpleName}")
            "unknown"
        }
    }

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
