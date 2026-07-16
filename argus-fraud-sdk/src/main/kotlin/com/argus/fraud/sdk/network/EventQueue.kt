// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/network/EventQueue.kt
package com.argus.fraud.sdk.network

import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.ArgusEvent
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Thread-safe, bounded in-memory event queue backed by an [ArrayDeque].
 *
 * When the queue reaches [maxSize], the oldest event is dropped to make room for the
 * incoming event. This ensures recent events (which carry higher fraud signal value)
 * are always preserved.
 *
 * Thread safety:
 * - All mutations and reads are serialized through a [ReentrantLock].
 * - [drainAll] is atomic: it takes all pending events and clears the queue in a single
 *   locked operation, preventing any event from being processed twice.
 *
 * @param maxSize Maximum number of events held in memory. Range: 10–1000.
 */
internal class EventQueue(private val maxSize: Int) {

    private val TAG = "EventQueue"

    private val lock = ReentrantLock()
    private val deque = ArrayDeque<ArgusEvent>(maxSize)

    init {
        require(maxSize in 10..1000) { "maxSize must be 10–1000, got $maxSize" }
    }

    /**
     * Adds an event to the tail of the queue.
     *
     * If the queue is at capacity, the oldest event (head) is removed first.
     * The incoming event is always enqueued regardless of capacity.
     */
    fun enqueue(event: ArgusEvent) {
        lock.withLock {
            if (deque.size >= maxSize) {
                val dropped = deque.removeFirst()
                ArgusLogger.w(
                    TAG,
                    "Queue at capacity ($maxSize). Dropped oldest event: " +
                            ArgusLogger.correlationToken(dropped.eventId)
                )
            }
            deque.addLast(event)
            ArgusLogger.d(TAG, "Enqueued event ${ArgusLogger.correlationToken(event.eventId)}, queue size=${deque.size}")
        }
    }

    /**
     * Atomically removes and returns all pending events, leaving the queue empty.
     *
     * Callers (typically the flush operation) must handle the returned events fully;
     * any processing failure should re-enqueue if needed (not done here — caller's responsibility).
     *
     * @return An immutable snapshot of all events that were in the queue.
     */
    fun drainAll(): List<ArgusEvent> {
        return lock.withLock {
            if (deque.isEmpty()) {
                ArgusLogger.d(TAG, "drainAll: queue is empty")
                emptyList()
            } else {
                val drained = deque.toList()
                deque.clear()
                ArgusLogger.i(TAG, "Drained ${drained.size} events from queue")
                drained
            }
        }
    }

    /**
     * Returns a non-destructive snapshot of the current queue contents.
     * The queue is not modified. Useful for debugging or monitoring queue depth.
     *
     * @return An immutable copy of the current queue contents (head to tail order).
     */
    fun peek(): List<ArgusEvent> {
        return lock.withLock {
            deque.toList()
        }
    }

    /**
     * Current number of events in the queue. Thread-safe.
     */
    val size: Int
        get() = lock.withLock { deque.size }

    /**
     * Returns true if the queue contains no events.
     */
    val isEmpty: Boolean
        get() = lock.withLock { deque.isEmpty() }
}
