// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/logging/ArgusLogger.kt
package com.argus.fraud.sdk.logging

import android.util.Log

// The object itself stays internal, but LogLevel is publicly exposed via
// ArgusConfig so it must be public too.
object ArgusLogger {
    private const val TAG = "ArgusSDK"
    var level: LogLevel = LogLevel.WARN

    enum class LogLevel { DEBUG, INFO, WARN, ERROR, NONE }

    fun d(tag: String, msg: String) {
        if (level <= LogLevel.DEBUG) Log.d("$TAG/$tag", msg)
    }

    fun i(tag: String, msg: String) {
        if (level <= LogLevel.INFO) Log.i("$TAG/$tag", msg)
    }

    fun w(tag: String, msg: String, t: Throwable? = null) {
        if (level <= LogLevel.WARN) {
            if (t != null) Log.w("$TAG/$tag", msg, t) else Log.w("$TAG/$tag", msg)
        }
    }

    fun e(tag: String, msg: String, t: Throwable? = null) {
        if (level <= LogLevel.ERROR) {
            if (t != null) Log.e("$TAG/$tag", msg, t) else Log.e("$TAG/$tag", msg)
        }
    }

    /**
     * Never log PII — use this helper to get a safe correlation token from a hash.
     * Returns the first 8 characters of a hash followed by "..." for safe log correlation.
     */
    fun correlationToken(hash: String): String =
        if (hash.length >= 8) hash.substring(0, 8) + "..." else "???"
}
