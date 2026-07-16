// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/session/SessionManager.kt
package com.argus.fraud.sdk.session

import android.content.Context
import com.argus.fraud.sdk.collectors.BehaviorTracker
import com.argus.fraud.sdk.collectors.DeviceCollector
import com.argus.fraud.sdk.collectors.LocationCollector
import com.argus.fraud.sdk.collectors.NetworkCollector
import com.argus.fraud.sdk.collectors.SecurityCollector
import com.argus.fraud.sdk.config.ArgusConfig
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.ArgusEvent
import com.argus.fraud.sdk.models.AuthContext
import com.argus.fraud.sdk.models.EventType
import com.argus.fraud.sdk.network.ArgusApiClient
import com.argus.fraud.sdk.network.ClientException
import com.argus.fraud.sdk.network.EventQueue
import com.argus.fraud.sdk.network.RateLimitException
import com.argus.fraud.sdk.network.ServerException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID

/**
 * Manages the lifecycle of a fraud detection session and orchestrates event building,
 * queuing, and delivery.
 *
 * Responsibilities:
 * - Session start/end with automatic event generation.
 * - Building fully-populated [ArgusEvent] payloads by collecting device, network, security,
 *   and behavior signals from their respective collectors.
 * - HMAC-SHA256 signing of every event.
 * - Queue management: enqueue events, drain and send on flush.
 * - Periodic flush via a coroutine job.
 * - App foreground/background tracking for behavior signal accuracy.
 *
 * Thread safety:
 * - All event-building and state mutations occur on coroutine-dispatched (IO) threads.
 * - [backgroundTransitions] is accessed from the main thread (lifecycle callbacks)
 *   and written to [behaviorTracker] which is internally thread-safe.
 */
internal class SessionManager(
    private val context: Context,
    private val config: ArgusConfig,
    private val queue: EventQueue,
    private val apiClient: ArgusApiClient,
    private val behaviorTracker: BehaviorTracker
) {

    private val TAG = "SessionManager"

    var currentSessionId: String? = null
        private set

    var sessionStartTime: Long = 0L
        private set

    private var currentCustomerIdHash: String? = null
    private var backgroundTransitions: Int = 0
    private var periodicFlushJob: Job? = null

    private val deviceCollector = DeviceCollector(context)
    private val networkCollector = NetworkCollector(context)
    private val securityCollector = SecurityCollector(context)
    private val locationCollector: LocationCollector? =
        if (config.enableLocationCollection) LocationCollector(context) else null

    private val isoFormatter = DateTimeFormatter
        .ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
        .withZone(ZoneOffset.UTC)

    // =====================================================================================
    // Session lifecycle
    // =====================================================================================

    /**
     * Starts a new session. If a session is already active, it is ended first.
     *
     * @param customerIdHash Optional SHA-256 hash of the customer identifier. If provided,
     *                       it is included in every event for server-side correlation.
     * @return The new session ID (UUID v4).
     */
    suspend fun startSession(customerIdHash: String? = null): String {
        if (currentSessionId != null) {
            ArgusLogger.w(TAG, "startSession called while session active — ending previous session")
            endSession()
        }

        val sessionId = UUID.randomUUID().toString()
        currentSessionId = sessionId
        sessionStartTime = System.currentTimeMillis()
        currentCustomerIdHash = customerIdHash
        backgroundTransitions = 0

        behaviorTracker.setSessionStartTime(sessionStartTime)
        behaviorTracker.setBackgroundTransitions(0)

        ArgusLogger.i(TAG, "Session started: ${ArgusLogger.correlationToken(sessionId)}")
        trackEvent(EventType.SESSION_START, customerIdHash)
        return sessionId
    }

    /**
     * Ends the current session, emits a SESSION_END event, resets tracking state, and
     * flushes remaining events.
     */
    suspend fun endSession() {
        val sessionId = currentSessionId ?: run {
            ArgusLogger.w(TAG, "endSession called but no active session")
            return
        }

        ArgusLogger.i(TAG, "Ending session: ${ArgusLogger.correlationToken(sessionId)}")
        trackEvent(EventType.SESSION_END, currentCustomerIdHash)

        currentSessionId = null
        sessionStartTime = 0L
        currentCustomerIdHash = null
        backgroundTransitions = 0
        behaviorTracker.reset()

        // Flush remaining events
        flush()
        ArgusLogger.i(TAG, "Session ended and queue flushed")
    }

    // =====================================================================================
    // App foreground/background
    // =====================================================================================

    /**
     * Call from Application lifecycle observer when the app moves to background.
     * Increments the background transition counter.
     */
    fun onAppBackground() {
        backgroundTransitions++
        behaviorTracker.setBackgroundTransitions(backgroundTransitions)
        ArgusLogger.d(TAG, "App moved to background (transition #$backgroundTransitions)")
    }

    /**
     * Call from Application lifecycle observer when the app returns to foreground.
     */
    fun onAppForeground() {
        ArgusLogger.d(TAG, "App returned to foreground")
    }

    // =====================================================================================
    // Event tracking
    // =====================================================================================

    /**
     * Builds a fully-populated [ArgusEvent] and enqueues it for delivery.
     *
     * Collects device, network, security, and behavior signals for every event. While this
     * adds latency to individual event building, it ensures signals reflect the exact device
     * state at the time of the event (not a stale snapshot).
     *
     * @param eventType       The type of event to record.
     * @param customerIdHash  SHA-256 hash of the customer ID (overrides session-level hash).
     * @param authContext     Optional authentication context (for login/auth events).
     * @param screenName      Optional screen name override (recorded in behavior signal).
     */
    suspend fun trackEvent(
        eventType: EventType,
        customerIdHash: String? = null,
        authContext: AuthContext? = null,
        screenName: String? = null
    ) {
        val sessionId = currentSessionId
        if (sessionId == null && eventType != EventType.SESSION_START) {
            ArgusLogger.w(TAG, "trackEvent called with no active session for event type: $eventType")
            return
        }

        val effectiveSessionId = sessionId ?: UUID.randomUUID().toString().also {
            ArgusLogger.w(TAG, "No session active for SESSION_START — using ephemeral ID")
        }

        ArgusLogger.i(TAG, "Building event: $eventType [session=${ArgusLogger.correlationToken(effectiveSessionId)}]")

        try {
            if (screenName != null) behaviorTracker.recordScreenChange(screenName)

            val deviceSignal = deviceCollector.collect()
            val networkSignal = networkCollector.collect()
            val riskSignal = securityCollector.collect()
            val behaviorSignal = behaviorTracker.collect()

            val eventId = UUID.randomUUID().toString()
            val timestamp = isoFormatter.format(Instant.now())
            val effectiveCustomerIdHash = customerIdHash ?: currentCustomerIdHash

            val event = ArgusEvent(
                eventId = eventId,
                timestamp = timestamp,
                bankId = config.bankId,
                sessionId = effectiveSessionId,
                customerIdHash = effectiveCustomerIdHash,
                eventType = eventType,
                device = deviceSignal,
                network = networkSignal,
                location = locationCollector?.collect(),
                risk = riskSignal,
                behavior = behaviorSignal,
                auth = authContext
            )

            queue.enqueue(event)
            ArgusLogger.i(TAG, "Event enqueued: $eventType [${ArgusLogger.correlationToken(eventId)}], queue size=${queue.size}")

        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Failed to build/enqueue event: $eventType", e)
        }
    }

    // =====================================================================================
    // Flush
    // =====================================================================================

    /**
     * Drains the event queue and delivers events to the API.
     *
     * Delivery strategy:
     * - Attempt batch delivery of all pending events.
     * - On ServerException: wait 2 seconds and retry once.
     * - On RateLimitException or ClientException: do not retry; log and discard.
     * - On final failure: events are discarded (not re-queued to prevent unbounded growth).
     */
    suspend fun flush() {
        val events = queue.drainAll()
        if (events.isEmpty()) {
            ArgusLogger.d(TAG, "flush: queue empty, nothing to send")
            return
        }

        ArgusLogger.i(TAG, "Flushing ${events.size} events")

        val result = apiClient.sendBatch(events)

        result.fold(
            onSuccess = {
                ArgusLogger.i(TAG, "Batch of ${events.size} events delivered successfully")
            },
            onFailure = { error ->
                when (error) {
                    is ServerException -> {
                        ArgusLogger.w(TAG, "Server error on flush, retrying once after 2s: ${error.statusCode}")
                        delay(2_000L)
                        val retryResult = apiClient.sendBatch(events)
                        retryResult.fold(
                            onSuccess = {
                                ArgusLogger.i(TAG, "Retry successful for ${events.size} events")
                            },
                            onFailure = { retryError ->
                                ArgusLogger.e(TAG, "Retry failed — ${events.size} events discarded", retryError)
                                // Re-enqueue on retry failure to avoid total data loss on transient errors
                                // Only re-enqueue if the queue has room (avoid infinite growth)
                                if (queue.size < config.maxQueueSize / 2) {
                                    events.forEach { queue.enqueue(it) }
                                    ArgusLogger.i(TAG, "Re-enqueued ${events.size} events after retry failure")
                                } else {
                                    ArgusLogger.w(TAG, "Queue too full to re-enqueue — ${events.size} events dropped")
                                }
                            }
                        )
                    }
                    is RateLimitException -> {
                        ArgusLogger.w(TAG, "Rate limited — ${events.size} events discarded. Backing off.")
                        // Re-enqueue at reduced capacity to avoid permanent data loss on rate limit
                        if (queue.size < config.maxQueueSize / 2) {
                            events.takeLast(events.size / 2).forEach { queue.enqueue(it) } // Keep only half
                            ArgusLogger.i(TAG, "Re-enqueued ${events.size / 2} most recent events after rate limit")
                        }
                    }
                    is ClientException -> {
                        ArgusLogger.e(TAG, "Client error (HTTP ${error.statusCode}) — ${events.size} events discarded. Check API key/config.")
                        // Do NOT re-enqueue: bad request or auth failure won't succeed on retry
                    }
                    else -> {
                        ArgusLogger.e(TAG, "Unknown error during flush — ${events.size} events discarded", error)
                    }
                }
            }
        )
    }

    // =====================================================================================
    // Periodic flush
    // =====================================================================================

    /**
     * Starts a periodic coroutine that flushes the event queue every
     * [config.flushIntervalSeconds] seconds.
     *
     * Calling this method while a flush job is already running will cancel the existing job
     * and start a new one.
     */
    fun startPeriodicFlush(scope: CoroutineScope) {
        stopPeriodicFlush()
        periodicFlushJob = scope.launch {
            ArgusLogger.i(TAG, "Periodic flush started: interval=${config.flushIntervalSeconds}s")
            while (isActive) {
                delay(config.flushIntervalSeconds * 1_000L)
                if (queue.isEmpty) {
                    ArgusLogger.d(TAG, "Periodic flush: queue empty, skipping")
                } else {
                    ArgusLogger.d(TAG, "Periodic flush triggered")
                    flush()
                }
            }
            ArgusLogger.i(TAG, "Periodic flush coroutine ended")
        }
    }

    /**
     * Cancels the periodic flush coroutine job if it is running.
     */
    fun stopPeriodicFlush() {
        periodicFlushJob?.cancel()
        periodicFlushJob = null
        ArgusLogger.d(TAG, "Periodic flush stopped")
    }
}
