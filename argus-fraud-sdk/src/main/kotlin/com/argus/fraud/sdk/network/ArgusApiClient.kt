// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/network/ArgusApiClient.kt
package com.argus.fraud.sdk.network

import com.argus.fraud.sdk.BuildConfig
import com.argus.fraud.sdk.config.ArgusConfig
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.ArgusEvent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

// =====================================================================================
// Custom exception hierarchy for HTTP error classification
// =====================================================================================

/** Thrown when the server responds with HTTP 429 (rate limit exceeded). */
class RateLimitException(message: String) : Exception(message)

/** Thrown on HTTP 4xx errors other than 429 (e.g., 400 Bad Request, 401 Unauthorized). */
class ClientException(val statusCode: Int, message: String) : Exception(message)

/** Thrown on HTTP 5xx errors or IOException (network failures). Eligible for retry. */
class ServerException(val statusCode: Int?, message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * OkHttp-based HTTP client for delivering events to the Argus backend.
 *
 * Security:
 * - Enforces HTTPS (validated by ArgusConfig).
 * - Supports TLS certificate pinning via [config.certificatePins].
 * - API key is sent in the X-Argus-Api-Key header. The raw key comes from the
 *   in-memory config; never stored in this class.
 * - No logging interceptors in release builds (added conditionally in debug).
 *
 * Retry policy:
 * - HTTP 429 → RateLimitException (caller should back off).
 * - HTTP 4xx → ClientException (do not retry; bad request or auth failure).
 * - HTTP 5xx or IOException → ServerException (caller may retry once).
 */
internal class ArgusApiClient(
    private val config: ArgusConfig,
    private val httpClient: OkHttpClient = buildOkHttpClient(config)
) {

    private val TAG = "ArgusApiClient"
    private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

    private val json = Json {
        encodeDefaults = false
        ignoreUnknownKeys = true
    }

    // =====================================================================================
    // Public API
    // =====================================================================================

    /**
     * Sends a single event. Wraps the event in a JSON array (batch of 1) for consistency.
     *
     * @return [Result.success] on HTTP 2xx; [Result.failure] with a typed exception otherwise.
     */
    suspend fun sendEvent(event: ArgusEvent): Result<Unit> = withContext(Dispatchers.IO) {
        ArgusLogger.i(TAG, "Sending event ${ArgusLogger.correlationToken(event.eventId)}")
        val body = json.encodeToString(event)
        executeRequest(buildRequest(body, config.eventsUrl))
    }

    suspend fun sendBatch(events: List<ArgusEvent>): Result<Unit> = withContext(Dispatchers.IO) {
        if (events.isEmpty()) return@withContext Result.success(Unit)
        ArgusLogger.i(TAG, "Sending batch of ${events.size} events")
        // Backend expects {"events": [...]}
        val body = """{"events":${json.encodeToString(events)}}"""
        executeRequest(buildRequest(body, config.batchUrl))
    }

    // =====================================================================================
    // Private helpers
    // =====================================================================================

    /**
     * Executes an [OkHttp Request] and maps the response to a typed [Result].
     * Always closes the response body regardless of outcome.
     */
    private fun executeRequest(request: Request): Result<Unit> {
        return try {
            val response = httpClient.newCall(request).execute()
            response.use { resp ->
                val code = resp.code
                ArgusLogger.i(TAG, "HTTP response: $code")
                when {
                    code in 200..299 -> {
                        ArgusLogger.i(TAG, "Event(s) delivered successfully (HTTP $code)")
                        Result.success(Unit)
                    }
                    code == 429 -> {
                        ArgusLogger.w(TAG, "Rate limited (HTTP 429) — caller should back off")
                        Result.failure(RateLimitException("HTTP 429: rate limit exceeded"))
                    }
                    code in 400..499 -> {
                        ArgusLogger.e(TAG, "Client error HTTP $code — do not retry")
                        Result.failure(ClientException(code, "HTTP $code: client error"))
                    }
                    code in 500..599 -> {
                        ArgusLogger.e(TAG, "Server error HTTP $code — eligible for retry")
                        Result.failure(ServerException(code, "HTTP $code: server error"))
                    }
                    else -> {
                        ArgusLogger.w(TAG, "Unexpected HTTP status $code")
                        Result.failure(ServerException(code, "HTTP $code: unexpected status"))
                    }
                }
            }
        } catch (e: IOException) {
            ArgusLogger.e(TAG, "Network IOException — eligible for retry")
            Result.failure(ServerException(null, "Network error", e))
        } catch (e: Exception) {
            ArgusLogger.e(TAG, "Unexpected exception during HTTP call")
            Result.failure(ServerException(null, "Unexpected error", e))
        }
    }

    /**
     * Builds an authenticated OkHttp [Request] with required headers.
     */
    private fun buildRequest(body: String, url: String): Request {
        val requestBody = body.toRequestBody(JSON_MEDIA_TYPE)
        return Request.Builder()
            .url(url)
            .post(requestBody)
            .header("X-Api-Key", config.apiKey)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .build()
    }

    // =====================================================================================
    // Companion: OkHttpClient factory
    // =====================================================================================

    companion object {

        /**
         * Constructs an [OkHttpClient] with:
         * - Conservative timeouts (10s connect, 15s read, 10s write).
         * - Certificate pinning if [config.certificatePins] is non-empty.
         * - Logging interceptor only in debug builds.
         */
        fun buildOkHttpClient(config: ArgusConfig): OkHttpClient {
            val builder = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .writeTimeout(10, TimeUnit.SECONDS)
                .retryOnConnectionFailure(false) // We handle retry logic ourselves

            // Certificate pinning
            if (config.certificatePins.isNotEmpty()) {
                val hostname = extractHostname(config.baseUrl)
                val pinner = CertificatePinner.Builder().apply {
                    for (pin in config.certificatePins) {
                        add(hostname, pin)
                    }
                }.build()
                builder.certificatePinner(pinner)
                ArgusLogger.i("ArgusApiClient", "Certificate pinning configured for $hostname with ${config.certificatePins.size} pin(s)")
            }

            // Debug-only: HTTP logging interceptor
            if (BuildConfig.DEBUG) {
                try {
                    val loggingInterceptor = okhttp3.logging.HttpLoggingInterceptor { message ->
                        ArgusLogger.d("OkHttp", message)
                    }.apply {
                        level = okhttp3.logging.HttpLoggingInterceptor.Level.HEADERS
                    }
                    builder.addInterceptor(loggingInterceptor)
                } catch (e: NoClassDefFoundError) {
                    // okhttp3-logging-interceptor not on classpath in this build — safe to ignore
                }
            }

            return builder.build()
        }

        /**
         * Extracts the hostname from a URL string for use in [CertificatePinner].
         * e.g., "https://argus.bank.com/api/events" → "argus.bank.com"
         */
        private fun extractHostname(url: String): String {
            return try {
                java.net.URL(url).host
            } catch (e: Exception) {
                url.removePrefix("https://").removePrefix("http://").substringBefore("/")
            }
        }
    }
}
