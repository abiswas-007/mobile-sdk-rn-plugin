// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/collectors/SecurityCollector.kt
package com.argus.fraud.sdk.collectors

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.argus.fraud.sdk.detectors.AppIntegrityDetector
import com.argus.fraud.sdk.detectors.EmulatorDetector
import com.argus.fraud.sdk.detectors.HookDetector
import com.argus.fraud.sdk.detectors.RootDetector
import com.argus.fraud.sdk.detectors.ScreenShareDetector
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.RiskSignal
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Aggregates all security detectors into a single [RiskSignal].
 *
 * Runs all detectors concurrently where possible. All detectors are individually wrapped
 * in try/catch so that any single detector failure does not affect the overall signal.
 *
 * Collected signals:
 * - Root detection (RootDetector)
 * - Emulator detection (EmulatorDetector)
 * - Developer mode / USB debugging / unknown sources (Settings.Global / Settings.Secure)
 * - Hook framework detection (HookDetector — suspend)
 * - App signature integrity (AppIntegrityDetector)
 * - Screen sharing / remote access (ScreenShareDetector)
 *
 * Android (not iOS), so jailbreak fields are always false/empty.
 */
internal class SecurityCollector(private val context: Context) {

    private val TAG = "SecurityCollector"

    suspend fun collect(): RiskSignal = withContext(Dispatchers.IO) {
        ArgusLogger.i(TAG, "Collecting security/risk signal")

        val rootResult = safeRunRoot()
        val emulatorResult = safeRunEmulator()
        val developerModeEnabled = checkDeveloperMode()
        val usbDebuggingEnabled = checkUsbDebugging()
        val unknownSourcesEnabled = checkUnknownSources()
        val hookResult = safeRunHookDetector()
        val integrityResult = safeRunAppIntegrity()
        val screenShareResult = safeRunScreenShare()
        val thirdPartyKeyboardActive = checkThirdPartyKeyboard()

        RiskSignal(
            isRooted = rootResult.isRooted,
            rootMethodsDetected = rootResult.methodsDetected,
            isJailbroken = false,          // Android only — not applicable
            jailbreakMethodsDetected = emptyList(),
            isEmulator = emulatorResult.isEmulator,
            emulatorMethodsDetected = emulatorResult.methodsDetected,
            developerModeEnabled = developerModeEnabled,
            usbDebuggingEnabled = usbDebuggingEnabled,
            unknownSourcesEnabled = unknownSourcesEnabled,
            hookFrameworkDetected = hookResult.detected,
            hookMethodsDetected = hookResult.methodsDetected,
            appSignatureValid = integrityResult.signatureValid,
            screenSharingActive = screenShareResult.screenSharingActive,
            screenRecordingActive = screenShareResult.screenRecordingActive,
            remoteAccessActive = screenShareResult.remoteAccessActive,
            remoteAccessAppsDetected = screenShareResult.remoteAccessApps,
            accessibilityServicesActive = screenShareResult.accessibilityServicesActive,
            screenshotCountInSession = 0,   // Counter managed by SessionManager
            externalDisplayConnected = screenShareResult.externalDisplayConnected,
            isCloneApp = integrityResult.isCloneApp,
            multiAccountsOnDevice = false,  // Requires MANAGE_USERS; not available to SDKs
            thirdPartyKeyboardActive = thirdPartyKeyboardActive
        ).also {
            ArgusLogger.i(
                TAG,
                "Risk signal collected: rooted=${it.isRooted}, emulator=${it.isEmulator}, " +
                        "hook=${it.hookFrameworkDetected}, sigValid=${it.appSignatureValid}"
            )
        }
    }

    private fun safeRunRoot(): RootDetector.RootCheckResult {
        return try {
            RootDetector().detect()
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "RootDetector threw uncaught exception", e)
            RootDetector.RootCheckResult(false, emptyList())
        }
    }

    private fun safeRunEmulator(): EmulatorDetector.EmulatorCheckResult {
        return try {
            EmulatorDetector(context).detect()
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "EmulatorDetector threw uncaught exception", e)
            EmulatorDetector.EmulatorCheckResult(false, emptyList())
        }
    }

    private suspend fun safeRunHookDetector(): HookDetector.HookCheckResult {
        return try {
            HookDetector().detect()
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "HookDetector threw uncaught exception", e)
            HookDetector.HookCheckResult(false, emptyList())
        }
    }

    private fun safeRunAppIntegrity(): AppIntegrityDetector.IntegrityResult {
        return try {
            AppIntegrityDetector(context).check()
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "AppIntegrityDetector threw uncaught exception", e)
            AppIntegrityDetector.IntegrityResult(signatureValid = false, isCloneApp = false)
        }
    }

    private fun safeRunScreenShare(): ScreenShareDetector.ScreenShareResult {
        return try {
            ScreenShareDetector(context).detect()
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "ScreenShareDetector threw uncaught exception", e)
            ScreenShareDetector.ScreenShareResult(
                screenSharingActive = false,
                screenRecordingActive = false,
                remoteAccessActive = false,
                remoteAccessApps = emptyList(),
                accessibilityServicesActive = emptyList(),
                externalDisplayConnected = false
            )
        }
    }

    /**
     * Developer mode is enabled when Settings.Global.DEVELOPMENT_SETTINGS_ENABLED == 1.
     * On API < 17 (pre-Android 4.2), developer mode does not exist as a separate toggle.
     */
    private fun checkDeveloperMode(): Boolean {
        return try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.JELLY_BEAN_MR1) {
                false
            } else {
                Settings.Global.getInt(
                    context.contentResolver,
                    Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                    0
                ) == 1
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Developer mode check failed: ${e.javaClass.simpleName}")
            false
        }
    }

    /**
     * USB debugging is enabled when Settings.Global.ADB_ENABLED == 1.
     */
    private fun checkUsbDebugging(): Boolean {
        return try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED,
                0
            ) == 1
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "USB debugging check failed: ${e.javaClass.simpleName}")
            false
        }
    }

    /**
     * Returns true if the currently active IME is not a known system keyboard.
     * Third-party keyboards can intercept keystrokes silently (keylogger risk).
     * Returns null on failure — null means unknown, not "system keyboard".
     */
    private fun checkThirdPartyKeyboard(): Boolean? {
        return try {
            val currentImeId = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.DEFAULT_INPUT_METHOD
            ) ?: return null

            val packageName = currentImeId.substringBefore("/")

            val systemKeyboards = setOf(
                "com.google.android.inputmethod.latin",  // Gboard
                "com.android.inputmethod.latin",          // AOSP keyboard
                "com.samsung.android.honeyboard",         // Samsung keyboard
                "com.huawei.inputmethod.hwAInputMethod",  // Huawei
                "com.motorola.keyboardtheme",             // Motorola
                context.packageName
            )

            packageName !in systemKeyboards
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Third-party keyboard check failed: ${e.javaClass.simpleName}")
            null
        }
    }

    /**
     * Unknown sources / install from unknown sources check.
     *
     * - Pre-API 26: Settings.Secure.INSTALL_NON_MARKET_APPS == 1.
     * - API 26+: The setting is per-package; we check if the host app has
     *   REQUEST_INSTALL_PACKAGES permission (the capability is controlled per-app
     *   but the global setting no longer exists).
     */
    private fun checkUnknownSources(): Boolean {
        return try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                @Suppress("DEPRECATION")
                Settings.Secure.getInt(
                    context.contentResolver,
                    Settings.Secure.INSTALL_NON_MARKET_APPS,
                    0
                ) == 1
            } else {
                // API 26+: check if the current package can request installs
                context.packageManager.canRequestPackageInstalls()
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Unknown sources check failed: ${e.javaClass.simpleName}")
            false
        }
    }
}
