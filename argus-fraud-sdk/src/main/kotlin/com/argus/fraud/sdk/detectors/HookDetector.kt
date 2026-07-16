// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/detectors/HookDetector.kt
package com.argus.fraud.sdk.detectors

import com.argus.fraud.sdk.logging.ArgusLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Detects dynamic instrumentation frameworks (Frida, Xposed, Substrate).
 *
 * This is a suspend function because the Frida TCP port check must not run on the main thread.
 * All checks are individually wrapped in try/catch; failures are treated as "not detected".
 *
 * Detection methods:
 * FRIDA:
 *   - TCP connection attempt to localhost:27042 (Frida Server default port)
 *   - "frida" or "FRIDA" strings in /proc/self/maps
 *   - libfrida-gadget.so in /proc/self/maps
 * XPOSED:
 *   - Class.forName("de.robv.android.xposed.XposedBridge")
 *   - /data/data/de.robv.android.xposed.installer existence
 *   - "xposed" in /proc/self/maps
 * SUBSTRATE:
 *   - /data/app/com.saurik.substrate directory
 *   - "libsubstrate" in /proc/self/maps
 */
internal class HookDetector {

    private val TAG = "HookDetector"

    data class HookCheckResult(
        val detected: Boolean,
        val methodsDetected: List<String>
    )

    /**
     * Runs all hook detection checks. Must be called from a coroutine (not the main thread)
     * because the Frida TCP probe performs a blocking network operation.
     */
    suspend fun detect(): HookCheckResult = withContext(Dispatchers.IO) {
        ArgusLogger.i(TAG, "Starting hook framework detection")
        val detectedMethods = mutableListOf<String>()

        checkFridaTcpPort(detectedMethods)
        checkProcMaps(detectedMethods)
        checkXposedClass(detectedMethods)
        checkXposedFiles(detectedMethods)
        checkSubstrateFiles(detectedMethods)

        val detected = detectedMethods.isNotEmpty()
        ArgusLogger.i(TAG, "Hook detection complete: detected=$detected, methods=${detectedMethods.size}")
        HookCheckResult(detected, detectedMethods)
    }

    // Frida Check 1: Attempt TCP connection to localhost:27042 (Frida Server default port)
    private fun checkFridaTcpPort(methods: MutableList<String>) {
        try {
            val socket = Socket()
            socket.connect(InetSocketAddress("127.0.0.1", 27042), 100) // 100ms timeout
            socket.close()
            // If we reach here, the connection succeeded — Frida Server is likely running
            ArgusLogger.d(TAG, "Frida TCP port 27042 is open — Frida Server possibly active")
            methods.add("frida_tcp_port_open")
        } catch (e: Exception) {
            // Connection refused or timed out — expected on clean devices
            ArgusLogger.d(TAG, "Frida TCP port check: not open (${e.javaClass.simpleName})")
        }
    }

    // Frida Check 2 + Xposed Check 3 + Substrate Check 2: scan /proc/self/maps
    private fun checkProcMaps(methods: MutableList<String>) {
        try {
            val mapsFile = File("/proc/self/maps")
            if (!mapsFile.exists() || !mapsFile.canRead()) return

            var fridaMapFound = false
            var xposedMapFound = false
            var substrateMapFound = false

            BufferedReader(InputStreamReader(mapsFile.inputStream())).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val l = line?.lowercase() ?: continue
                    if (!fridaMapFound && (l.contains("frida") || l.contains("gum-js-loop"))) {
                        ArgusLogger.d(TAG, "Frida-related entry detected in /proc/self/maps")
                        methods.add("frida_proc_maps")
                        fridaMapFound = true
                    }
                    if (!xposedMapFound && l.contains("xposed")) {
                        ArgusLogger.d(TAG, "Xposed-related entry detected in /proc/self/maps")
                        methods.add("xposed_proc_maps")
                        xposedMapFound = true
                    }
                    if (!substrateMapFound && l.contains("libsubstrate")) {
                        ArgusLogger.d(TAG, "Substrate library detected in /proc/self/maps")
                        methods.add("substrate_proc_maps")
                        substrateMapFound = true
                    }
                    if (fridaMapFound && xposedMapFound && substrateMapFound) break
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "/proc/self/maps check failed: ${e.javaClass.simpleName}")
        }
    }

    // Xposed Check 1: Try to load XposedBridge class
    private fun checkXposedClass(methods: MutableList<String>) {
        try {
            Class.forName("de.robv.android.xposed.XposedBridge")
            // Class found — Xposed is active
            ArgusLogger.d(TAG, "XposedBridge class found in ClassLoader")
            methods.add("xposed_bridge_class_loaded")
        } catch (e: ClassNotFoundException) {
            // Expected on clean devices
            ArgusLogger.d(TAG, "XposedBridge class not found (clean)")
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "XposedBridge class check failed: ${e.javaClass.simpleName}")
        }
    }

    // Xposed Check 2 + Substrate Check 1: file system checks for known hook framework paths
    private fun checkXposedFiles(methods: MutableList<String>) {
        val xposedPaths = listOf(
            "/data/data/de.robv.android.xposed.installer",
            "/data/app/de.robv.android.xposed.installer",
            "/system/framework/XposedBridge.jar",
            "/system/bin/app_process_xposed",
            "/data/user/0/de.robv.android.xposed.installer"
        )
        try {
            for (path in xposedPaths) {
                try {
                    if (File(path).exists()) {
                        ArgusLogger.d(TAG, "Xposed file/directory detected")
                        methods.add("xposed_file_present")
                        return
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "Xposed path check failed: ${e.javaClass.simpleName}")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Xposed file sweep failed: ${e.javaClass.simpleName}")
        }
    }

    // Substrate Check 1: Cydia Substrate directory/file checks
    private fun checkSubstrateFiles(methods: MutableList<String>) {
        val substratePaths = listOf(
            "/data/app/com.saurik.substrate",
            "/data/data/com.saurik.substrate",
            "/system/lib/libsubstrate.so",
            "/system/lib64/libsubstrate.so"
        )
        try {
            for (path in substratePaths) {
                try {
                    if (File(path).exists()) {
                        ArgusLogger.d(TAG, "Substrate file/directory detected")
                        methods.add("substrate_file_present")
                        return
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "Substrate path check failed: ${e.javaClass.simpleName}")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Substrate file sweep failed: ${e.javaClass.simpleName}")
        }
    }
}
