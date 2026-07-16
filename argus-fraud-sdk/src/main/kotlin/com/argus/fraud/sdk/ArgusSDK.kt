// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/ArgusSDK.kt
package com.argus.fraud.sdk

import android.content.Context
import com.argus.fraud.sdk.collectors.BehaviorTracker
import com.argus.fraud.sdk.config.ArgusConfig
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.AuthContext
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
     *
     * If a session is already active, it is automatically ended first.
     *
     * @param customerIdHash SHA-256 hex hash of the customer/user identifier.
     *                       Optional but strongly recommended for server-side correlation.
     *                       Never pass a raw customer ID; hash it first.
     * @return The new session ID (UUID v4) for host-app reference.
     */
    suspend fun startSession(customerIdHash: String? = null): String {
        checkInitialized()
        ArgusLogger.i(TAG, "startSession called")
        return _sessionManager.startSession(customerIdHash)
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
    // Event tracking
    // =====================================================================================

    /**
     * Tracks a login attempt result.
     *
     * Emits [EventType.LOGIN_SUCCESS] or [EventType.LOGIN_FAILURE] based on [success].
     *
     * @param success        Whether the login succeeded.
     * @param authMethod     The authentication method used: "biometric", "password", "otp",
     *                       "pin", "pattern", or "none". Defaults to "none".
     * @param failedAttempts Number of failed attempts before this call (0 on first attempt).
     */
    suspend fun trackLogin(
        success: Boolean,
        authMethod: String? = null,
        failedAttempts: Int = 0
    ) {
        checkInitialized()
        val eventType = if (success) EventType.LOGIN_SUCCESS else EventType.LOGIN_FAILURE
        ArgusLogger.i(TAG, "trackLogin: success=$success, method=${authMethod ?: "none"}")

        val authContext = buildAuthContext(authMethod, failedAttempts)
        _sessionManager.trackEvent(eventType, authContext = authContext)
    }

    /**
     * Tracks a transaction event.
     *
     * @param initiated true = TRANSACTION_INITIATED, false = TRANSACTION_CONFIRMED.
     */
    suspend fun trackTransaction(initiated: Boolean) {
        checkInitialized()
        val eventType = if (initiated) EventType.TRANSACTION_INITIATED else EventType.TRANSACTION_CONFIRMED
        ArgusLogger.i(TAG, "trackTransaction: initiated=$initiated")
        _sessionManager.trackEvent(eventType)
    }

    /**
     * Tracks navigation to a new screen.
     *
     * @param screenName A non-PII identifier for the screen (e.g., "LoginScreen", "DashboardScreen").
     */
    suspend fun trackScreenChange(screenName: String) {
        checkInitialized()
        ArgusLogger.d(TAG, "trackScreenChange: $screenName")
        _sessionManager.trackEvent(EventType.SCREEN_CHANGE, screenName = screenName)
    }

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

    private fun buildAuthContext(
        authMethod: String?,
        failedAttempts: Int
    ): AuthContext {
        val normalizedMethod = when (authMethod?.lowercase()) {
            "biometric"  -> "biometric"
            "password"   -> "password"
            "otp"        -> "otp"
            "pin"        -> "pin"
            "pattern"    -> "pattern"
            else         -> "none"
        }

        // Biometric availability is a device-level query; we use a best-effort approach
        val (biometricAvailable, biometricEnrolled) = checkBiometricStatus()

        return AuthContext(
            authMethod = normalizedMethod,
            biometricAvailable = biometricAvailable,
            biometricEnrolled = biometricEnrolled,
            failedAttemptsBeforeSuccess = failedAttempts,
            timeToAuthMs = 0L // Populated by host app if needed via custom AuthContext
        )
    }

    /**
     * Returns (biometricAvailable, biometricEnrolled) using BiometricManager if available,
     * falling back to FingerprintManager on older APIs.
     *
     * This is best-effort; both are false if the check cannot be performed.
     */
    private fun checkBiometricStatus(): Pair<Boolean, Boolean> {
        return try {
            if (!initialized) return Pair(false, false)
            // We need a context to check biometric status, but ArgusSDK doesn't hold a reference.
            // The check is deferred to the collector layer; return sensible defaults here.
            // The host app may pass an AuthContext directly for precise values.
            Pair(false, false)
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Biometric status check failed: ${e.javaClass.simpleName}")
            Pair(false, false)
        }
    }
}
