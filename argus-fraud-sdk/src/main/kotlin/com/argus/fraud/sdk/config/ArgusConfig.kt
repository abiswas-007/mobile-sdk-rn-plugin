// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/config/ArgusConfig.kt
package com.argus.fraud.sdk.config

import com.argus.fraud.sdk.logging.ArgusLogger

/**
 * Configuration for the Argus Fraud Detection SDK.
 *
 * @param bankId           Unique bank identifier, used in every event payload.
 * @param apiKey           Pre-shared secret given by the bank's backend team. Store in CI — never in source.
 * @param baseUrl          HTTPS base URL of the deployed backend, e.g. "https://fraud-api.yourbank.com".
 * @param flushIntervalSeconds How often (in seconds) the SDK auto-flushes its event queue.
 *                             Range: 5–3600. Default: 30.
 * @param maxQueueSize     Maximum in-memory events before oldest are dropped. Range: 10–1000.
 *                         Default: 200.
 * @param enableLocationCollection Whether to include GPS/network location in signals.
 *                                 Requires the host app to have been granted location permissions.
 *                                 Default: false.
 * @param logLevel         Minimum log level emitted by the SDK. Default: WARN (production safe).
 * @param certificatePins  Optional list of SHA-256 certificate pins for TLS certificate pinning,
 *                         e.g. ["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]. When
 *                         non-empty, OkHttp's CertificatePinner is configured. Provide at least
 *                         two pins (primary + backup) to avoid bricking the SDK on cert rotation.
 */
data class ArgusConfig(
    val bankId: String,
    val apiKey: String,        // pre-shared secret given by the bank's backend team
    val baseUrl: String,       // e.g. "https://fraud-sdk.yourbank.com" (no trailing slash)
    val flushIntervalSeconds: Long = 30,
    val maxQueueSize: Int = 200,
    val enableLocationCollection: Boolean = false,
    val logLevel: ArgusLogger.LogLevel = ArgusLogger.LogLevel.WARN,
    val certificatePins: List<String> = emptyList()
) {
    init {
        require(bankId.isNotBlank()) { "bankId must not be blank" }
        require(apiKey.isNotBlank()) { "apiKey must not be blank" }
        require(isAllowedBaseUrl(baseUrl)) { "baseUrl must use HTTPS (or HTTP for localhost/LAN dev hosts)" }
        require(flushIntervalSeconds in 5..3600) { "flushIntervalSeconds must be 5–3600" }
        require(maxQueueSize in 10..1000) { "maxQueueSize must be 10–1000" }
    }

    private companion object {
        // Allow HTTP only for loopback/emulator host/private LAN ranges so local dev works.
        // Anything else must be HTTPS.
        fun isAllowedBaseUrl(url: String): Boolean {
            if (url.startsWith("https://")) return true
            if (!url.startsWith("http://")) return false
            val host = url.removePrefix("http://").substringBefore('/').substringBefore(':').lowercase()
            if (host == "localhost" || host == "127.0.0.1" || host == "10.0.2.2" || host == "10.0.3.2") return true
            // Private RFC1918 ranges (LAN testing on a physical device)
            if (host.startsWith("192.168.") || host.startsWith("10.")) return true
            if (host.startsWith("172.")) {
                val second = host.split('.').getOrNull(1)?.toIntOrNull() ?: return false
                if (second in 16..31) return true
            }
            return false
        }
    }

    internal val eventsUrl: String get() = "$baseUrl/events"
    internal val batchUrl: String  get() = "$baseUrl/events/batch"
}
