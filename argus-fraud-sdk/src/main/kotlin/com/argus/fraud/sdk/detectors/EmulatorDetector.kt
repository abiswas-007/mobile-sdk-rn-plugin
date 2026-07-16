// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/detectors/EmulatorDetector.kt
package com.argus.fraud.sdk.detectors

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Build
import android.telephony.TelephonyManager
import com.argus.fraud.sdk.logging.ArgusLogger
import java.io.File

/**
 * Performs comprehensive emulator detection using Build property heuristics,
 * file system checks, telephony checks, and sensor counts.
 *
 * Each check is individually wrapped in try/catch so a failing check never
 * propagates exceptions to the caller. Failed checks are treated as "not detected".
 *
 * Detection methods:
 * 1. Build.HARDWARE in known emulator values
 * 2. Build.MODEL contains emulator keywords
 * 3. Build.MANUFACTURER/PRODUCT emulator combo
 * 4. Build.PRODUCT in known emulator product names
 * 5. Build.BRAND in known emulator brands
 * 6. Build.DEVICE in known emulator device names
 * 7. Build.FINGERPRINT starts with "generic" or contains "emulator"
 * 8. Telephony device ID == all zeros (pre-M devices)
 * 9. Genymotion socket files
 * 10. Sensor count < 3
 */
internal class EmulatorDetector(private val context: Context) {

    private val TAG = "EmulatorDetector"

    data class EmulatorCheckResult(
        val isEmulator: Boolean,
        val methodsDetected: List<String>
    )

    fun detect(): EmulatorCheckResult {
        ArgusLogger.i(TAG, "Starting emulator detection")
        val detectedMethods = mutableListOf<String>()

        checkBuildHardware(detectedMethods)
        checkBuildModel(detectedMethods)
        checkBuildManufacturerProduct(detectedMethods)
        checkBuildProduct(detectedMethods)
        checkBuildBrand(detectedMethods)
        checkBuildDevice(detectedMethods)
        checkBuildFingerprint(detectedMethods)
        checkTelephonyDeviceId(detectedMethods)
        checkGenymotionSockets(detectedMethods)
        checkSensorCount(detectedMethods)

        val isEmulator = detectedMethods.isNotEmpty()
        ArgusLogger.i(TAG, "Emulator detection complete: isEmulator=$isEmulator, methods=${detectedMethods.size}")
        return EmulatorCheckResult(isEmulator, detectedMethods)
    }

    // Check 1: Build.HARDWARE in known emulator hardware names
    private fun checkBuildHardware(methods: MutableList<String>) {
        try {
            val hardware = Build.HARDWARE?.lowercase() ?: return
            val emulatorHardware = setOf("goldfish", "ranchu", "vbox86")
            if (hardware in emulatorHardware) {
                ArgusLogger.d(TAG, "Emulator hardware detected via Build.HARDWARE")
                methods.add("build_hardware_emulator")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.HARDWARE check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 2: Build.MODEL contains emulator keywords
    private fun checkBuildModel(methods: MutableList<String>) {
        try {
            val model = Build.MODEL?.lowercase() ?: return
            val emulatorModelKeywords = listOf("emulator", "android sdk built for")
            for (keyword in emulatorModelKeywords) {
                if (model.contains(keyword)) {
                    ArgusLogger.d(TAG, "Emulator model keyword detected in Build.MODEL")
                    methods.add("build_model_emulator")
                    return
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.MODEL check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 3: Build.MANUFACTURER is Genymotion/"unknown", or Google + PRODUCT contains "sdk"
    private fun checkBuildManufacturerProduct(methods: MutableList<String>) {
        try {
            val manufacturer = Build.MANUFACTURER?.lowercase() ?: ""
            val product = Build.PRODUCT?.lowercase() ?: ""

            if (manufacturer == "genymotion" || manufacturer == "unknown") {
                ArgusLogger.d(TAG, "Emulator manufacturer detected: $manufacturer")
                methods.add("build_manufacturer_emulator")
                return
            }

            if (manufacturer.contains("google") && product.contains("sdk")) {
                ArgusLogger.d(TAG, "Google+SDK product combo detected (emulator)")
                methods.add("build_manufacturer_google_sdk")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Manufacturer/product check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 4: Build.PRODUCT in known emulator product names
    private fun checkBuildProduct(methods: MutableList<String>) {
        try {
            val product = Build.PRODUCT?.lowercase() ?: return
            val emulatorProducts = setOf(
                "sdk", "sdk_x86", "sdk_google", "vbox86p", "emulator", "simulator",
                "google_sdk", "sdk_x86_64", "sdk_gphone64_x86_64"
            )
            if (product in emulatorProducts) {
                ArgusLogger.d(TAG, "Emulator product detected via Build.PRODUCT")
                methods.add("build_product_emulator")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.PRODUCT check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 5: Build.BRAND in known emulator brands
    private fun checkBuildBrand(methods: MutableList<String>) {
        try {
            val brand = Build.BRAND?.lowercase() ?: return
            val emulatorBrands = setOf("generic", "generic_x86", "generic_x86_64", "android")
            if (brand in emulatorBrands) {
                ArgusLogger.d(TAG, "Emulator brand detected via Build.BRAND")
                methods.add("build_brand_generic")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.BRAND check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 6: Build.DEVICE in known emulator device names
    private fun checkBuildDevice(methods: MutableList<String>) {
        try {
            val device = Build.DEVICE?.lowercase() ?: return
            val emulatorDevices = setOf("generic", "generic_x86", "generic_x86_64", "vbox86p")
            if (device in emulatorDevices) {
                ArgusLogger.d(TAG, "Emulator device detected via Build.DEVICE")
                methods.add("build_device_emulator")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.DEVICE check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 7: Build.FINGERPRINT starts with "generic" or contains "emulator"
    private fun checkBuildFingerprint(methods: MutableList<String>) {
        try {
            val fingerprint = Build.FINGERPRINT?.lowercase() ?: return
            if (fingerprint.startsWith("generic") || fingerprint.contains("emulator")) {
                ArgusLogger.d(TAG, "Emulator fingerprint detected via Build.FINGERPRINT")
                methods.add("build_fingerprint_emulator")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.FINGERPRINT check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 8: Telephony device ID == all zeros (pre-M, requires READ_PHONE_STATE)
    @Suppress("DEPRECATION")
    private fun checkTelephonyDeviceId(methods: MutableList<String>) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            // On API 23+, getDeviceId is deprecated and requires runtime permission;
            // skip this check to avoid SecurityException and unnecessary permission request
            return
        }
        try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager ?: return
            val deviceId = tm.deviceId
            if (!deviceId.isNullOrBlank() && deviceId == "000000000000000") {
                ArgusLogger.d(TAG, "Emulator telephony IMEI (all zeros) detected")
                methods.add("telephony_device_id_zeros")
            }
        } catch (e: SecurityException) {
            ArgusLogger.d(TAG, "READ_PHONE_STATE not granted for IMEI check")
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Telephony device ID check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 9: Genymotion-specific socket files
    private fun checkGenymotionSockets(methods: MutableList<String>) {
        val genymotionSockets = listOf(
            "/dev/socket/genyd",
            "/dev/socket/baseband_genyd"
        )
        try {
            for (path in genymotionSockets) {
                try {
                    if (File(path).exists()) {
                        ArgusLogger.d(TAG, "Genymotion socket file detected")
                        methods.add("genymotion_socket_present")
                        return
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "Genymotion socket check for path failed: ${e.javaClass.simpleName}")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Genymotion socket sweep failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 10: Sensor count < 3 (real devices have many sensors)
    private fun checkSensorCount(methods: MutableList<String>) {
        try {
            val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return
            val sensors = sensorManager.getSensorList(Sensor.TYPE_ALL)
            if (sensors.size < 3) {
                ArgusLogger.d(TAG, "Low sensor count detected: ${sensors.size}")
                methods.add("low_sensor_count")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Sensor count check failed: ${e.javaClass.simpleName}")
        }
    }
}
