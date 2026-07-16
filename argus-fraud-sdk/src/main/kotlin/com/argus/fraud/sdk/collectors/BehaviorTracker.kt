// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/collectors/BehaviorTracker.kt
package com.argus.fraud.sdk.collectors

import android.content.ClipboardManager
import android.content.Context
import android.view.MotionEvent
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.BehaviorSignal
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Tracks behavioral biometrics and user interaction signals within a session.
 *
 * This class is thread-safe: all mutable state is managed via atomic types or
 * synchronized blocks.
 *
 * The host app integrates this tracker by:
 * 1. Passing touch events from Activity.dispatchTouchEvent()
 * 2. Calling recordKeystroke() from TextWatcher callbacks in sensitive fields
 * 3. Calling recordPaste()/recordCopy()/recordBackspace()/recordAutofill() from
 *    appropriate input event handlers
 * 4. Calling recordScreenChange() from Fragment lifecycle callbacks
 *
 * Internal usage:
 * - The SDK calls collect() at event-building time to snapshot and reset all counters.
 * - setSessionStartTime() is called by SessionManager when a session starts.
 * - setBackgroundTransitions() is called by SessionManager when app moves to background.
 */
class BehaviorTracker(private val context: Context) {

    private val TAG = "BehaviorTracker"

    companion object {
        // Only check clipboard at paste time — never in background (Android 12+ shows a toast).
        // Boolean only — never store clipboard content itself.
        private val SENSITIVE_PATTERNS = listOf(
            Regex("[A-Z]{2}\\d{2}[A-Z0-9]{4}\\d{7,}"),               // IBAN
            Regex("\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}"), // Card number
            Regex("\\b\\d{6,8}\\b")                                    // OTP (6-8 digits)
        )
    }

    // --- Atomic counters ---
    private val tapCount = AtomicInteger(0)
    private val backspaceCount = AtomicInteger(0)
    private val backgroundTransitions = AtomicInteger(0)

    // --- Atomic flags ---
    private val pasteUsed = AtomicBoolean(false)
    private val copyUsed = AtomicBoolean(false)
    private val autofillUsed = AtomicBoolean(false)
    private val clipboardMatchedPattern = AtomicBoolean(false)

    // --- Timing ---
    private val sessionStartTimeMs = AtomicLong(0L)
    private val activeScreenName = AtomicReference("")

    // --- Running averages (synchronized on lock) ---
    private val lock = Any()
    private var pressureSum = 0.0
    private var pressureCount = 0

    private var swipeVelocitySum = 0.0
    private var swipeVelocityCount = 0

    private var keystrokeIntervalSum = 0.0
    private var keystrokeIntervalCount = 0

    // --- Swipe tracking (raw) ---
    private var swipeStartX = 0f
    private var swipeStartY = 0f
    private var swipeStartTimeMs = 0L

    // =====================================================================================
    // Public API for host app integration
    // =====================================================================================

    /**
     * Record a touch event from Activity.dispatchTouchEvent() or View.onTouchEvent().
     * Handles tap counting, pressure averaging, and swipe velocity estimation.
     *
     * @param event The MotionEvent from the Android input system.
     */
    fun recordTouchEvent(event: MotionEvent) {
        try {
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    // Record start of touch for swipe tracking
                    swipeStartX = event.x
                    swipeStartY = event.y
                    swipeStartTimeMs = System.currentTimeMillis()

                    // Record pressure
                    val pressure = event.pressure.toDouble().coerceIn(0.0, 1.0)
                    synchronized(lock) {
                        pressureSum += pressure
                        pressureCount++
                    }
                }

                MotionEvent.ACTION_UP -> {
                    tapCount.incrementAndGet()

                    // Compute swipe velocity if the finger moved significantly
                    val dx = event.x - swipeStartX
                    val dy = event.y - swipeStartY
                    val distancePx = Math.sqrt((dx * dx + dy * dy).toDouble())
                    val elapsedMs = System.currentTimeMillis() - swipeStartTimeMs

                    // Only count as a swipe if distance > 20px and duration > 0
                    if (distancePx > 20.0 && elapsedMs > 0) {
                        // Velocity in dp/ms — approximation: 1px ≈ 1dp at baseline density
                        // Host app should scale if needed; we record raw px/ms which is sufficient
                        val velocityPxPerMs = distancePx / elapsedMs
                        synchronized(lock) {
                            swipeVelocitySum += velocityPxPerMs
                            swipeVelocityCount++
                        }
                    }
                }

                MotionEvent.ACTION_MOVE -> {
                    // Pressure update during move
                    val pressure = event.pressure.toDouble().coerceIn(0.0, 1.0)
                    synchronized(lock) {
                        pressureSum += pressure
                        pressureCount++
                    }
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "recordTouchEvent exception: ${e.javaClass.simpleName}")
        }
    }

    /**
     * Record a keystroke in a sensitive field (e.g., password, OTP, account number).
     *
     * @param intervalMs Time in milliseconds since the last keystroke. Pass 0 for the first
     *                   keystroke in a sequence.
     */
    fun recordKeystroke(intervalMs: Long) {
        try {
            if (intervalMs > 0) {
                synchronized(lock) {
                    keystrokeIntervalSum += intervalMs.toDouble()
                    keystrokeIntervalCount++
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "recordKeystroke exception: ${e.javaClass.simpleName}")
        }
    }

    /**
     * Call when the user pastes text into a sensitive field.
     * This flag is a strong fraud indicator (bots/scripts often use paste).
     */
    fun recordPaste() {
        pasteUsed.set(true)
        // Check clipboard only at paste time — never proactively (Android 12+ shows a toast)
        if (checkClipboardForSensitivePattern()) {
            clipboardMatchedPattern.set(true)
            ArgusLogger.d(TAG, "Clipboard matched sensitive pattern at paste time")
        }
        ArgusLogger.d(TAG, "Paste recorded in sensitive field")
    }

    /**
     * Call when the user copies text from a sensitive field (e.g., copying an account number).
     */
    fun recordCopy() {
        copyUsed.set(true)
        ArgusLogger.d(TAG, "Copy recorded in sensitive field")
    }

    /**
     * Call when the user presses backspace in a sensitive field.
     * High backspace counts can indicate data entry hesitation or script-driven re-entry.
     */
    fun recordBackspace() {
        backspaceCount.incrementAndGet()
    }

    /**
     * Call when the system autofills a sensitive field (from Android Autofill Framework
     * or accessibility-based fill).
     */
    fun recordAutofill() {
        autofillUsed.set(true)
        ArgusLogger.d(TAG, "Autofill recorded")
    }

    /**
     * Call when the user navigates to a new screen/fragment.
     *
     * @param screenName A non-PII screen identifier, e.g. "LoginScreen", "TransferScreen".
     */
    fun recordScreenChange(screenName: String) {
        activeScreenName.set(screenName)
        ArgusLogger.d(TAG, "Screen change recorded: $screenName")
    }

    // =====================================================================================
    // Internal SDK API
    // =====================================================================================

    /**
     * Sets the session start time. Called by SessionManager when a session begins.
     */
    internal fun setSessionStartTime(startTimeMs: Long) {
        sessionStartTimeMs.set(startTimeMs)
    }

    /**
     * Updates the background transition counter. Called by SessionManager.
     */
    internal fun setBackgroundTransitions(count: Int) {
        backgroundTransitions.set(count)
    }

    /**
     * Snapshots the current behavioral metrics into a [BehaviorSignal] and resets all counters
     * for the next measurement window.
     *
     * This method is thread-safe; it acquires [lock] for all averaged metrics.
     */
    internal fun collect(): BehaviorSignal {
        ArgusLogger.i(TAG, "Collecting behavior signal snapshot")

        val now = System.currentTimeMillis()
        val sessionStart = sessionStartTimeMs.get()
        val sessionDurationMs = if (sessionStart > 0) now - sessionStart else 0L

        // Snapshot and reset all counters atomically
        val taps = tapCount.getAndSet(0)
        val backspaces = backspaceCount.getAndSet(0)
        val backgroundTrans = backgroundTransitions.get() // Not reset — cumulative for session
        val paste = pasteUsed.getAndSet(false)
        val clipboardMatched = clipboardMatchedPattern.getAndSet(false)
        val copy = copyUsed.getAndSet(false)
        val autofill = autofillUsed.getAndSet(false)
        val screenName = activeScreenName.get()

        val (avgPressure, avgSwipeVelocity, avgKeystrokeInterval) = synchronized(lock) {
            val p = if (pressureCount > 0) pressureSum / pressureCount else 0.0
            val s = if (swipeVelocityCount > 0) swipeVelocitySum / swipeVelocityCount else 0.0
            val k = if (keystrokeIntervalCount > 0) keystrokeIntervalSum / keystrokeIntervalCount else 0.0

            // Reset running averages
            pressureSum = 0.0
            pressureCount = 0
            swipeVelocitySum = 0.0
            swipeVelocityCount = 0
            keystrokeIntervalSum = 0.0
            keystrokeIntervalCount = 0

            Triple(p, s, k)
        }

        return BehaviorSignal(
            sessionDurationMs = sessionDurationMs,
            tapCount = taps,
            avgTouchPressureNormalized = Math.round(avgPressure * 1000.0) / 1000.0,
            avgSwipeVelocityDpPerMs = Math.round(avgSwipeVelocity * 10000.0) / 10000.0,
            avgKeystrokeIntervalMs = Math.round(avgKeystrokeInterval * 10.0) / 10.0,
            pasteUsedInSensitiveField = paste,
            clipboardMatchedSensitivePattern = clipboardMatched,
            autofillUsed = autofill,
            copyUsedInSensitiveField = copy,
            backspaceCountInSensitiveFields = backspaces,
            backgroundTransitions = backgroundTrans,
            activeScreenName = screenName
        ).also {
            ArgusLogger.i(TAG, "Behavior signal: taps=${it.tapCount}, paste=${it.pasteUsedInSensitiveField}, " +
                    "bgTransitions=${it.backgroundTransitions}, screen=${it.activeScreenName}")
        }
    }

    /**
     * Checks if the clipboard contains an IBAN, card number, or OTP pattern.
     * Only called from [recordPaste] — never proactively.
     * Returns false on any failure; never throws.
     */
    private fun checkClipboardForSensitivePattern(): Boolean {
        return try {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return false
            val clip = cm.primaryClip ?: return false
            if (clip.itemCount == 0) return false
            val text = clip.getItemAt(0).coerceToText(context).toString()
            if (text.isBlank()) return false
            SENSITIVE_PATTERNS.any { it.containsMatchIn(text) }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Clipboard pattern check failed: ${e.javaClass.simpleName}")
            false
        }
    }

    /**
     * Fully resets all tracking state. Called by SessionManager on session end.
     */
    internal fun reset() {
        tapCount.set(0)
        backspaceCount.set(0)
        backgroundTransitions.set(0)
        pasteUsed.set(false)
        clipboardMatchedPattern.set(false)
        copyUsed.set(false)
        autofillUsed.set(false)
        sessionStartTimeMs.set(0L)
        activeScreenName.set("")
        synchronized(lock) {
            pressureSum = 0.0
            pressureCount = 0
            swipeVelocitySum = 0.0
            swipeVelocityCount = 0
            keystrokeIntervalSum = 0.0
            keystrokeIntervalCount = 0
        }
        ArgusLogger.d(TAG, "BehaviorTracker reset")
    }
}
