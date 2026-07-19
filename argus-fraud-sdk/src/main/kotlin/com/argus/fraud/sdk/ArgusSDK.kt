// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/ArgusSDK.kt
package com.argus.fraud.sdk

import android.content.Context
import com.argus.fraud.sdk.collectors.BehaviorTracker
import com.argus.fraud.sdk.config.ArgusConfig
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.EventType
import com.argus.fraud.sdk.network.ArgusApiClient
import com.argus.fraud.sdk.network.EventQueue
import com.argus.fraud.sdk.security.CryptoManager
import com.argus.fraud.sdk.session.SessionManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

/**
 * Public-facing singleton entry point for the Argus Fraud Detection SDK.
 *
 * ## Initialization
 * Call [initialize] once from [android.app.Application.onCreate]:
 * ```kotlin
 * ArgusSDK.initialize(this, ArgusConfig(
 *     bankId  = "HDFC_BANK",
 *     apiKey  = BuildConfig.ARGUS_API_KEY,
 *     baseUrl = "https://argus.hdfc.com"
 * ))
 * ```
 *
 * ## Session management
 * ```kotlin
 * lifecycleScope.launch {
 *     ArgusSDK.startSession(customerIdHash = sha256(userId))
 *     ArgusSDK.trackLogin(success = true, authMethod = "biometric")
 * }
 * ```
 *
 * ## Behavior tracking
 * In Activity.dispatchTouchEvent():
 * ```kotlin
 * ArgusSDK.behaviorTracker.recordTouchEvent(ev)
 * ```
 *
 * ## Lifecycle integration
 * In ProcessLifecycleOwner observer:
 * ```kotlin
 * override fun onStart(owner: LifecycleOwner) = ArgusSDK.onAppForeground()
 * override fun onStop(owner: LifecycleOwner)  = ArgusSDK.onAppBackground()
 * ```
 *
 * ## Security notes
 * - The API key is stored in EncryptedSharedPreferences via [CryptoManager].
 * - Every event is HMAC-SHA256 signed with the api_secret.
 * - All device/network identifiers are SHA-256 hashed; no PII is transmitted in plaintext.
 * - SDK operations never throw checked exceptions to the host app.
 */
object ArgusSDK {

    private const val TAG = "ArgusSDK"

    @Volatile
    private var initialized = false

    private lateinit var _sessionManager: SessionManager
    private lateinit var _behaviorTracker: BehaviorTracker
    private lateinit var _cryptoManager: CryptoManager
    private lateinit var _scope: CoroutineScope

    /**
     * Provides access to the [BehaviorTracker] for integrating touch/keystroke signals.
     * Must be called after [initialize].
     */
    val behaviorTracker: BehaviorTracker
        get() {
            checkInitialized()
            return _behaviorTracker
        }

    // =====================================================================================
    // Initialization
    // =====================================================================================

    /**
     * Initializes the SDK. Must be called once from [android.app.Application.onCreate].
     *
     * Subsequent calls are no-ops (idempotent). Use [reset] in tests to re-initialize.
     *
     * @param context The application context.
     * @param config  SDK configuration. See [ArgusConfig] for required/optional parameters.
     */
    @Synchronized
    fun initialize(context: Context, config: ArgusConfig) {
        if (initialized) {
            ArgusLogger.w(TAG, "initialize() called more than once — ignoring duplicate call")
            return
        }

        ArgusLogger.level = config.logLevel
        ArgusLogger.i(TAG, "Initializing Argus SDK v1.0.0 for bank=${config.bankId}")

        val appContext = context.applicationContext

        // Store API key securely
        val cryptoManager = CryptoManager(appContext)
        try {
            cryptoManager.storeApiKey(config.apiKey)
        } catch (e: Exception) {
            // Non-fatal: key will still be in-memory from config; storage failure is logged
            ArgusLogger.e(TAG, "Failed to store API key in secure storage — using in-memory only", e)
        }

        val behaviorTracker = BehaviorTracker(appContext)
        val queue = EventQueue(config.maxQueueSize)
        val apiClient = ArgusApiClient(config)

        val sessionManager = SessionManager(
            context = appContext,
            config = config,
            queue = queue,
            apiClient = apiClient,
            behaviorTracker = behaviorTracker
        )

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        _cryptoManager = cryptoManager
        _behaviorTracker = behaviorTracker
        _sessionManager = sessionManager
        _scope = scope

        // Start periodic flush background job
        sessionManager.startPeriodicFlush(scope)

        initialized = true
        ArgusLogger.i(TAG, "Argus SDK initialized successfully. Periodic flush: ${config.flushIntervalSeconds}s")
    }

    // =====================================================================================
    // Session management
    // =====================================================================================

    /**
     * Starts a new fraud detection session.
     * Customer identity is set separately via [identifyCustomer].
     * @return The new session ID (UUID v4) for host-app reference.
     */
    suspend fun startSession(): String {
        checkInitialized()
        ArgusLogger.i(TAG, "startSession called")
        return _sessionManager.startSession(_scope)
    }

    /**
     * Ends the current session, emits a SESSION_END event, and flushes remaining events.
     * Safe to call even if no session is active.
     */
    suspend fun endSession() {
        checkInitialized()
        ArgusLogger.i(TAG, "endSession called")
        _sessionManager.endSession()
    }

    // =====================================================================================
    // App lifecycle
    // =====================================================================================

    /**
     * Call when the app moves to the background (from ProcessLifecycleOwner.onStop).
     * Increments background transition counter used in behavior signals.
     */
    fun onAppBackground() {
        if (!initialized) return
        _sessionManager.onAppBackground()
    }

    /**
     * Call when the app returns to the foreground (from ProcessLifecycleOwner.onStart).
     */
    fun onAppForeground() {
        if (!initialized) return
        _sessionManager.onAppForeground()
    }

    // =====================================================================================
    // Customer identity (v2)
    // =====================================================================================

    /**
     * Sets the customer identity for all subsequent events in this session.
     * Call after the user successfully authenticates. Clears the is_pre_auth flag.
     * @param rawId The plaintext customer identifier (e.g. user ID from your auth system).
     */
    fun identifyCustomer(rawId: String) {
        checkInitialized()
        ArgusLogger.i(TAG, "identifyCustomer called")
        _sessionManager.identifyCustomer(rawId)
    }

    /**
     * Clears the current customer identity and resets the sequence counter.
     * Call on logout or when the user context changes within a session.
     */
    fun resetCustomer() {
        checkInitialized()
        ArgusLogger.i(TAG, "resetCustomer called")
        _sessionManager.resetCustomer()
    }

    // =====================================================================================
    // Event tracking (v2)
    // =====================================================================================

    /**
     * Tracks any app event with an optional metadata map.
     *
     * Replace old rigid methods with this:
     *   trackLogin(true, "biometric")  →  track("login_success", mapOf("auth_method" to "biometric"))
     *   trackTransaction(true)         →  track("transaction_initiated")
     *   trackScreenChange("Home")      →  track("screen_change", mapOf("screen" to "Home"))
     *
     * @param event    Free-form event name. Can be any string.
     * @param metadata Optional key-value pairs providing app context (non-PII only).
     */
    suspend fun track(event: String, metadata: Map<String, String>? = null) {
        checkInitialized()
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.KITKAT) {
            // PII guard: warn in debug builds if metadata looks like it contains sensitive data
            if (com.argus.fraud.sdk.BuildConfig.DEBUG) {
                warnIfPiiInMetadata(metadata)
            }
        }
        ArgusLogger.d(TAG, "track: $event")
        _sessionManager.track(event, metadata, _scope)
    }

    // ── REMOVED in v2.0.0 ────────────────────────────────────────────────────────────────
    // trackLogin(), trackTransaction(), trackScreenChange() are replaced by track().
    //
    // Use track() instead:
    //   trackLogin(true, "biometric", 0)   →  track("login_success", mapOf("auth_method" to "biometric"))
    //   trackTransaction(true)             →  track("transaction_initiated")
    //   trackScreenChange("Home")          →  track("screen_change", mapOf("screen" to "Home"))
    //
    // @Deprecated — kept for reference only, NOT compiled:
    //
    // suspend fun trackLogin(success: Boolean, authMethod: String? = null, failedAttempts: Int = 0) { ... }
    // suspend fun trackTransaction(initiated: Boolean) { ... }
    // suspend fun trackScreenChange(screenName: String) { ... }

    /**
     * Immediately flushes all pending events to the API.
     * Useful before app termination or on critical user actions.
     */
    suspend fun flush() {
        checkInitialized()
        ArgusLogger.i(TAG, "Manual flush requested")
        _sessionManager.flush()
    }

    // =====================================================================================
    // Internal / testing
    // =====================================================================================

    /**
     * Resets all SDK state. For use in unit tests only; never call in production code.
     */
    @Synchronized
    internal fun reset() {
        if (initialized) {
            try {
                _sessionManager.stopPeriodicFlush()
                _sessionManager.stopHeartbeat()
                _scope.cancel()
            } catch (e: Exception) {
                ArgusLogger.d(TAG, "Exception during reset cleanup: ${e.javaClass.simpleName}")
            }
        }
        initialized = false
        ArgusLogger.i(TAG, "SDK reset complete")
    }

    // =====================================================================================
    // Private helpers
    // =====================================================================================

    private fun checkInitialized() {
        check(initialized) {
            "ArgusSDK is not initialized. Call ArgusSDK.initialize(context, config) first."
        }
    }

    private val PII_PATTERNS = listOf(
        Regex("[A-Z]{2}\\d{2}[A-Z0-9]{4}\\d{7,}"),                      // IBAN
        Regex("\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}"),         // Card number
        Regex("\\b\\d{6,8}\\b")                                           // OTP
    )

    private fun warnIfPiiInMetadata(metadata: Map<String, String>?) {
        metadata?.forEach { (key, value) ->
            if (PII_PATTERNS.any { it.containsMatchIn(value) }) {
                ArgusLogger.w(TAG, "⚠ Possible PII in metadata key '$key' — never pass raw IBANs, card numbers or OTPs")
            }
        }
    }

}
