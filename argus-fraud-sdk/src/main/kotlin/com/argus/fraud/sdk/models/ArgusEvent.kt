// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/models/ArgusEvent.kt
package com.argus.fraud.sdk.models

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * All supported event types in the Argus event schema.
 */
@Serializable
enum class EventType {
    @SerialName("session_start")        SESSION_START,
    @SerialName("session_end")          SESSION_END,
    @SerialName("login_attempt")        LOGIN_ATTEMPT,
    @SerialName("login_success")        LOGIN_SUCCESS,
    @SerialName("login_failure")        LOGIN_FAILURE,
    @SerialName("transaction_initiated") TRANSACTION_INITIATED,
    @SerialName("transaction_confirmed") TRANSACTION_CONFIRMED,
    @SerialName("screen_change")        SCREEN_CHANGE,
    @SerialName("heartbeat")            HEARTBEAT
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class DeviceSignal(
    @SerialName("device_id_hash")       val deviceIdHash: String,
    @SerialName("platform")
    @EncodeDefault                      val platform: String = "android",
    @SerialName("form_factor")          val formFactor: String,
    @SerialName("manufacturer")         val manufacturer: String,
    @SerialName("model")                val model: String,
    @SerialName("os_version")           val osVersion: String,
    @SerialName("app_version")          val appVersion: String,
    @SerialName("app_build")            val appBuild: String,
    @SerialName("screen_width_px")      val screenWidthPx: Int,
    @SerialName("screen_height_px")     val screenHeightPx: Int,
    @SerialName("timezone")             val timezone: String,
    @SerialName("language")             val language: String,
    @SerialName("battery_level_pct")    val batteryLevelPct: Int,
    @SerialName("is_charging")          val isCharging: Boolean,
    @SerialName("total_storage_gb")         val totalStorageGb: Double,
    @SerialName("free_storage_gb")          val freeStorageGb: Double,
    @SerialName("total_ram_gb")             val totalRamGb: Double,
    @SerialName("time_since_last_boot_ms")  val timeSinceLastBootMs: Long,
    @SerialName("app_install_source")       val appInstallSource: String
)

@Serializable
data class NetworkSignal(
    @SerialName("connection_type")       val connectionType: String,
    @SerialName("carrier_name")          val carrierName: String? = null,
    @SerialName("mcc")                   val mcc: String? = null,
    @SerialName("mnc")                   val mnc: String? = null,
    @SerialName("sim_count")             val simCount: Int,
    @SerialName("sim_serial_hash")       val simSerialHash: String? = null,
    @SerialName("is_roaming")            val isRoaming: Boolean,
    @SerialName("ip_hash")               val ipHash: String? = null,
    @SerialName("vpn_active")            val vpnActive: Boolean,
    @SerialName("vpn_detection_methods") val vpnDetectionMethods: List<String>,
    @SerialName("proxy_active")          val proxyActive: Boolean,
    @SerialName("tor_active")            val torActive: Boolean,
    @SerialName("wifi_ssid_hash")        val wifiSsidHash: String? = null,
    @SerialName("is_open_wifi")          val isOpenWifi: Boolean? = null,
    @SerialName("call_active")           val callActive: Boolean? = null
)

@Serializable
data class LocationSignal(
    @SerialName("latitude")         val latitude: Double,
    @SerialName("longitude")        val longitude: Double,
    @SerialName("accuracy_meters")  val accuracyMeters: Double,
    @SerialName("method")           val method: String,
    @SerialName("is_mocked")        val isMocked: Boolean
)

@Serializable
data class RiskSignal(
    @SerialName("is_rooted")                    val isRooted: Boolean,
    @SerialName("root_methods_detected")         val rootMethodsDetected: List<String>,
    @SerialName("is_jailbroken")                 val isJailbroken: Boolean,
    @SerialName("jailbreak_methods_detected")    val jailbreakMethodsDetected: List<String>,
    @SerialName("is_emulator")                   val isEmulator: Boolean,
    @SerialName("emulator_methods_detected")     val emulatorMethodsDetected: List<String>,
    @SerialName("developer_mode_enabled")        val developerModeEnabled: Boolean,
    @SerialName("usb_debugging_enabled")         val usbDebuggingEnabled: Boolean,
    @SerialName("unknown_sources_enabled")       val unknownSourcesEnabled: Boolean,
    @SerialName("hook_framework_detected")       val hookFrameworkDetected: Boolean,
    @SerialName("hook_methods_detected")         val hookMethodsDetected: List<String>,
    @SerialName("app_signature_valid")           val appSignatureValid: Boolean,
    @SerialName("screen_sharing_active")         val screenSharingActive: Boolean,
    @SerialName("screen_recording_active")       val screenRecordingActive: Boolean,
    @SerialName("remote_access_active")          val remoteAccessActive: Boolean,
    @SerialName("remote_access_apps_detected")   val remoteAccessAppsDetected: List<String>,
    @SerialName("accessibility_services_active") val accessibilityServicesActive: List<String>,
    @SerialName("screenshot_count_in_session")   val screenshotCountInSession: Int,
    @SerialName("external_display_connected")    val externalDisplayConnected: Boolean,
    @SerialName("is_clone_app")                  val isCloneApp: Boolean,
    @SerialName("multi_accounts_on_device")      val multiAccountsOnDevice: Boolean,
    @SerialName("third_party_keyboard_active")   val thirdPartyKeyboardActive: Boolean? = null
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class BehaviorSignal(
    @SerialName("session_duration_ms")
    @EncodeDefault                               val sessionDurationMs: Long = 0L,
    @SerialName("tap_count")
    @EncodeDefault                               val tapCount: Int = 0,
    @SerialName("avg_touch_pressure_normalized")
    @EncodeDefault                               val avgTouchPressureNormalized: Double = 0.0,
    @SerialName("avg_swipe_velocity_dp_per_ms")
    @EncodeDefault                               val avgSwipeVelocityDpPerMs: Double = 0.0,
    @SerialName("avg_keystroke_interval_ms")
    @EncodeDefault                               val avgKeystrokeIntervalMs: Double = 0.0,
    @SerialName("paste_used_in_sensitive_field")
    @EncodeDefault                               val pasteUsedInSensitiveField: Boolean = false,
    @SerialName("clipboard_matched_sensitive_pattern")
    @EncodeDefault                               val clipboardMatchedSensitivePattern: Boolean = false,
    @SerialName("autofill_used")
    @EncodeDefault                               val autofillUsed: Boolean = false,
    @SerialName("copy_used_in_sensitive_field")
    @EncodeDefault                               val copyUsedInSensitiveField: Boolean = false,
    @SerialName("backspace_count_in_sensitive_fields")
    @EncodeDefault                               val backspaceCountInSensitiveFields: Int = 0,
    @SerialName("background_transitions")
    @EncodeDefault                               val backgroundTransitions: Int = 0,
    @SerialName("active_screen_name")
    @EncodeDefault                               val activeScreenName: String = ""
)

@Serializable
data class AuthContext(
    @SerialName("auth_method")                  val authMethod: String,
    @SerialName("biometric_available")          val biometricAvailable: Boolean,
    @SerialName("biometric_enrolled")           val biometricEnrolled: Boolean,
    @SerialName("failed_attempts_before_success") val failedAttemptsBeforeSuccess: Int,
    @SerialName("time_to_auth_ms")              val timeToAuthMs: Long
)

/**
 * Top-level event envelope matching the Argus event schema v2.
 *
 * eventType is now a free-form String — SDK v2 accepts any value from track().
 * sequence_number, time_since_last_event_ms, previous_event_type, is_pre_auth,
 * is_heartbeat and metadata are new in v2.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class ArgusEvent(
    @SerialName("event_id")         val eventId: String,
    @SerialName("timestamp")        val timestamp: String,
    @SerialName("sdk_version")
    @EncodeDefault                  val sdkVersion: String = "2.0.0",
    @SerialName("bank_id")          val bankId: String,
    @SerialName("session_id")       val sessionId: String,
    @SerialName("customer_id")      val customerIdHash: String? = null,
    @SerialName("event_type")       val eventType: String,
    @SerialName("device")           val device: DeviceSignal,
    @SerialName("network")          val network: NetworkSignal,
    @SerialName("location")         val location: LocationSignal? = null,
    @SerialName("risk")             val risk: RiskSignal,
    @SerialName("behavior")         val behavior: BehaviorSignal,
    @SerialName("auth")             val auth: AuthContext? = null,
    @SerialName("metadata")         val metadata: Map<String, String>? = null,
    @SerialName("sequence_number")  val sequenceNumber: Int? = null,
    @SerialName("time_since_last_event_ms") val timeSinceLastEventMs: Long? = null,
    @SerialName("previous_event_type")      val previousEventType: String? = null,
    @SerialName("is_pre_auth")      val isPreAuth: Boolean = false,
    @SerialName("is_heartbeat")     val isHeartbeat: Boolean = false
)
