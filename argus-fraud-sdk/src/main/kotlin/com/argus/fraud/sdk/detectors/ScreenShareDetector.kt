// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/detectors/ScreenShareDetector.kt
package com.argus.fraud.sdk.detectors

import android.content.Context
import android.hardware.display.DisplayManager
import android.provider.Settings
import android.view.Display
import com.argus.fraud.sdk.logging.ArgusLogger

/**
 * Detects screen sharing, screen recording, remote access apps, external displays,
 * and suspicious accessibility services.
 *
 * Detection methods:
 * 1. DisplayManager virtual/presentation displays (MediaProjection/external screen indicators)
 * 2. Known remote access app packages (TeamViewer, AnyDesk, AirDroid, Vysor, etc.)
 * 3. Enabled accessibility services via Settings.Secure
 * 4. External display connected (FLAG_PRESENTATION set on a display)
 *
 * All checks are individually wrapped in try/catch. Failures are treated as "not detected".
 */
internal class ScreenShareDetector(private val context: Context) {

    private val TAG = "ScreenShareDetector"

    data class ScreenShareResult(
        val screenSharingActive: Boolean,
        val screenRecordingActive: Boolean,
        val remoteAccessActive: Boolean,
        val remoteAccessApps: List<String>,
        val accessibilityServicesActive: List<String>,
        val externalDisplayConnected: Boolean
    )

    /** Known remote access / screen mirroring application package names. */
    private val remoteAccessPackages = listOf(
        "com.teamviewer.teamviewer",
        "com.teamviewer.host",
        "com.teamviewer.quicksupport.host",
        "com.anydesk.anydeskandroid",
        "com.sand.airdroid",
        "com.koushikdutta.vysor",
        "com.anysupport.android",
        "net.rustdesk",
        "com.screenlocker.secure",
        "com.logmein.rescuemobile",
        "com.splashtop.remote.phone",
        "com.splashtop.remote.pad",
        "com.citrix.receiver.enterprise",
        "net.christianbeier.droidvnc_ng",
        "org.breezeproject.androidvncserver"
    )

    /**
     * Accessibility service component keywords considered suspicious
     * (auto-clicker, bot, remote control patterns).
     */
    private val suspiciousAccessibilityKeywords = listOf(
        "remote", "control", "autoclicker", "autoclick", "bot",
        "teamviewer", "anydesk", "vysor", "airdroid"
    )

    fun detect(): ScreenShareResult {
        ArgusLogger.i(TAG, "Starting screen share/remote access detection")

        val externalDisplay = checkExternalDisplay()
        val screenRecording = checkScreenRecording(externalDisplay)
        val remoteApps = checkRemoteAccessApps()
        val accessibilityServices = checkAccessibilityServices()
        val remoteAccessActive = remoteApps.isNotEmpty()
        // Screen sharing is inferred from virtual display presence OR remote app running
        val screenSharingActive = screenRecording || remoteAccessActive

        ArgusLogger.i(
            TAG,
            "Screen share detection complete: sharing=$screenSharingActive, recording=$screenRecording, " +
                    "remoteAccess=$remoteAccessActive, externalDisplay=$externalDisplay"
        )
        return ScreenShareResult(
            screenSharingActive = screenSharingActive,
            screenRecordingActive = screenRecording,
            remoteAccessActive = remoteAccessActive,
            remoteAccessApps = remoteApps,
            accessibilityServicesActive = accessibilityServices,
            externalDisplayConnected = externalDisplay
        )
    }

    /**
     * Checks for external/presentation displays connected via DisplayManager.
     * FLAG_PRESENTATION is set on displays that are connected for presentation purposes
     * (e.g., cast targets, external monitors).
     */
    private fun checkExternalDisplay(): Boolean {
        return try {
            val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
                ?: return false
            val displays = displayManager.displays
            // Display 0 is the built-in; check any display with the PRESENTATION flag
            for (display in displays) {
                try {
                    if (display.displayId != Display.DEFAULT_DISPLAY &&
                        (display.flags and Display.FLAG_PRESENTATION) != 0
                    ) {
                        ArgusLogger.d(TAG, "Presentation/external display detected")
                        return true
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "Display flag check failed: ${e.javaClass.simpleName}")
                }
            }
            false
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "External display check failed: ${e.javaClass.simpleName}")
            false
        }
    }

    /**
     * Screen recording is detected indirectly:
     * - More than 1 non-default display present (virtual display created by MediaProjection)
     * - Combined with the external display check
     *
     * Note: There is no Android API that directly reports whether MediaProjection is currently
     * active; we use display count as the best available heuristic.
     */
    private fun checkScreenRecording(externalDisplayConnected: Boolean): Boolean {
        return try {
            val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
                ?: return false
            val displays = displayManager.displays
            // If there are non-default displays beyond the primary, a virtual display may be active
            val nonDefaultDisplayCount = displays.count { it.displayId != Display.DEFAULT_DISPLAY }
            if (nonDefaultDisplayCount > 0 && !externalDisplayConnected) {
                ArgusLogger.d(TAG, "Non-default virtual display present — possible screen recording")
                true
            } else {
                false
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Screen recording check failed: ${e.javaClass.simpleName}")
            false
        }
    }

    /**
     * Checks installed (and potentially running) remote access packages using the file system
     * approach (avoids needing GET_RUNNING_TASKS permission which is restricted).
     */
    private fun checkRemoteAccessApps(): List<String> {
        val found = mutableListOf<String>()
        try {
            val pm = context.packageManager
            for (pkg in remoteAccessPackages) {
                try {
                    pm.getPackageInfo(pkg, 0)
                    ArgusLogger.d(TAG, "Remote access app detected: ${ArgusLogger.correlationToken(pkg)}")
                    found.add(pkg)
                } catch (e: Exception) {
                    // Package not installed — expected for most packages; not an error
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Remote access app check failed: ${e.javaClass.simpleName}")
        }
        return found
    }

    /**
     * Returns the list of enabled accessibility services, filtered to suspicious ones
     * based on keyword matching against service component names.
     */
    private fun checkAccessibilityServices(): List<String> {
        val suspicious = mutableListOf<String>()
        try {
            val enabled = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            ) ?: return emptyList()

            if (enabled.isBlank()) return emptyList()

            // Services are separated by colons
            val services = enabled.split(":")
            for (service in services) {
                val serviceLower = service.lowercase()
                for (keyword in suspiciousAccessibilityKeywords) {
                    if (serviceLower.contains(keyword)) {
                        ArgusLogger.d(TAG, "Suspicious accessibility service detected")
                        suspicious.add(service)
                        break
                    }
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Accessibility services check failed: ${e.javaClass.simpleName}")
        }
        return suspicious
    }
}
