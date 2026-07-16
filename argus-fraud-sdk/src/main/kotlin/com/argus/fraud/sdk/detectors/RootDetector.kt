// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/detectors/RootDetector.kt
package com.argus.fraud.sdk.detectors

import android.os.Build
import com.argus.fraud.sdk.logging.ArgusLogger
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Performs comprehensive root detection across multiple heuristics.
 *
 * Each check is individually wrapped in try/catch so that a failing check never propagates
 * exceptions to the caller. A failed check is treated as "not detected" and logged at DEBUG.
 *
 * Detection methods:
 * 1. su binary presence in common paths
 * 2. Build.TAGS contains "test-keys"
 * 3. Build.FINGERPRINT contains suspicious tokens
 * 4. System property ro.debuggable=1 or ro.secure=0 via getprop
 * 5. Known root manager package names (Superuser, SuperSU, Magisk)
 * 6. /system partition writable
 * 7. busybox binary presence
 */
internal class RootDetector {

    private val TAG = "RootDetector"

    data class RootCheckResult(
        val isRooted: Boolean,
        val methodsDetected: List<String>
    )

    private val suPaths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
        "/dev/com.koushikdutta.superuser.daemon/"
    )

    private val busyboxPaths = listOf(
        "/system/bin/busybox",
        "/system/xbin/busybox",
        "/sbin/busybox",
        "/data/local/busybox"
    )

    private val knownRootPackages = listOf(
        "com.noshufou.android.su",
        "com.noshufou.android.su.elite",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.thirdparty.superuser",
        "com.yellowes.su",
        "com.topjohnwu.magisk",
        "com.kingroot.kinguser",
        "com.kingo.root",
        "com.smedialink.oneclickroot",
        "com.zhiqupk.root.global",
        "com.alephzain.framaroot"
    )

    /**
     * Runs all root detection checks and returns an aggregated result.
     * This method is safe to call from any thread.
     */
    fun detect(): RootCheckResult {
        ArgusLogger.i(TAG, "Starting root detection")
        val detectedMethods = mutableListOf<String>()

        // Check 1: su binary presence
        checkSuBinaries(detectedMethods)

        // Check 2: Build.TAGS test-keys
        checkBuildTags(detectedMethods)

        // Check 3: Build.FINGERPRINT suspicious tokens
        checkBuildFingerprint(detectedMethods)

        // Check 4: system properties via getprop
        checkSystemProperties(detectedMethods)

        // Check 5: root manager packages
        checkRootPackages(detectedMethods)

        // Check 6: /system writable
        checkSystemWritable(detectedMethods)

        // Check 7: busybox presence
        checkBusybox(detectedMethods)

        val isRooted = detectedMethods.isNotEmpty()
        ArgusLogger.i(TAG, "Root detection complete: isRooted=$isRooted, methods=${detectedMethods.size}")
        return RootCheckResult(isRooted, detectedMethods)
    }

    private fun checkSuBinaries(methods: MutableList<String>) {
        try {
            for (path in suPaths) {
                try {
                    if (File(path).exists()) {
                        ArgusLogger.d(TAG, "su binary detected at path")
                        methods.add("su_binary_present")
                        return // Only report once even if multiple found
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "su binary check exception for a path: ${e.javaClass.simpleName}")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "su binary sweep failed: ${e.javaClass.simpleName}")
        }
    }

    private fun checkBuildTags(methods: MutableList<String>) {
        try {
            val tags = Build.TAGS ?: return
            if (tags.contains("test-keys")) {
                ArgusLogger.d(TAG, "Build.TAGS contains test-keys")
                methods.add("build_tags_test_keys")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.TAGS check failed: ${e.javaClass.simpleName}")
        }
    }

    private fun checkBuildFingerprint(methods: MutableList<String>) {
        try {
            val fingerprint = Build.FINGERPRINT?.lowercase() ?: return
            val suspiciousTokens = listOf("generic", "unknown", "emulator", "test-keys")
            for (token in suspiciousTokens) {
                if (fingerprint.contains(token)) {
                    ArgusLogger.d(TAG, "Build.FINGERPRINT contains suspicious token")
                    methods.add("build_fingerprint_suspicious")
                    return
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Build.FINGERPRINT check failed: ${e.javaClass.simpleName}")
        }
    }

    private fun checkSystemProperties(methods: MutableList<String>) {
        try {
            val process = Runtime.getRuntime().exec(arrayOf("getprop"))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            var line: String?
            var debuggableFound = false
            var secureFound = false

            while (reader.readLine().also { line = it } != null) {
                val l = line ?: continue
                if (!debuggableFound && l.contains("ro.debuggable") && l.contains("]:[1]")) {
                    ArgusLogger.d(TAG, "ro.debuggable=1 detected via getprop")
                    methods.add("ro_debuggable_1")
                    debuggableFound = true
                }
                if (!secureFound && l.contains("ro.secure") && l.contains("]:[0]")) {
                    ArgusLogger.d(TAG, "ro.secure=0 detected via getprop")
                    methods.add("ro_secure_0")
                    secureFound = true
                }
                if (debuggableFound && secureFound) break
            }

            reader.close()
            process.destroy()
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "getprop check failed: ${e.javaClass.simpleName}")
        }
    }

    private fun checkRootPackages(methods: MutableList<String>) {
        try {
            // Check for root packages via known file system paths (avoid PackageManager usage
            // in detector to keep dependency minimal and avoid SecurityException)
            val packagePaths = knownRootPackages.flatMap { pkg ->
                listOf(
                    "/data/app/$pkg",
                    "/data/data/$pkg",
                    "/system/app/$pkg.apk"
                )
            }
            for (path in packagePaths) {
                try {
                    if (File(path).exists()) {
                        ArgusLogger.d(TAG, "Root package directory found")
                        methods.add("root_manager_package_present")
                        return
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "Package path check failed: ${e.javaClass.simpleName}")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Root package check failed: ${e.javaClass.simpleName}")
        }
    }

    private fun checkSystemWritable(methods: MutableList<String>) {
        try {
            val systemDir = File("/system")
            if (systemDir.exists() && systemDir.canWrite()) {
                ArgusLogger.d(TAG, "/system is writable")
                methods.add("system_partition_writable")
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "/system writable check failed: ${e.javaClass.simpleName}")
        }
    }

    private fun checkBusybox(methods: MutableList<String>) {
        try {
            for (path in busyboxPaths) {
                try {
                    if (File(path).exists()) {
                        ArgusLogger.d(TAG, "busybox binary detected")
                        methods.add("busybox_present")
                        return
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "busybox path check failed: ${e.javaClass.simpleName}")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "busybox check failed: ${e.javaClass.simpleName}")
        }
    }
}
