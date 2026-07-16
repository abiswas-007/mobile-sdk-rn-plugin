// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/security/HmacSigner.kt
package com.argus.fraud.sdk.security

import com.argus.fraud.sdk.logging.ArgusLogger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Produces HMAC-SHA256 signatures for Argus events.
 *
 * The signing message format is: "$eventId|$timestamp|$bankId|$sessionId"
 * The key is the api_secret (last segment of the apiKey).
 *
 * Security properties:
 * - Uses SHA-256 exclusively (never MD5 or SHA-1).
 * - Secret is passed as a parameter, never stored in this object.
 * - Output is a lowercase hex string of exactly 64 characters.
 */
internal object HmacSigner {

    private const val TAG = "HmacSigner"
    private const val ALGORITHM = "HmacSHA256"

    /**
     * Compute HMAC-SHA256 of "$eventId|$timestamp|$bankId|$sessionId" with [secret] as the key.
     *
     * @param eventId   UUID v4 of the event.
     * @param timestamp ISO-8601 UTC timestamp string.
     * @param bankId    Bank identifier from config.
     * @param sessionId Current session UUID v4.
     * @param secret    Signing secret (third segment of apiKey). Never log this value.
     * @return Lowercase hex string of the HMAC-SHA256 digest (64 characters).
     * @throws IllegalStateException if the HMAC algorithm is unavailable on this platform.
     */
    fun sign(
        eventId: String,
        timestamp: String,
        bankId: String,
        sessionId: String,
        secret: String
    ): String {
        ArgusLogger.d(TAG, "Signing event [correlationId=${ArgusLogger.correlationToken(eventId)}]")
        val message = "$eventId|$timestamp|$bankId|$sessionId"
        val keyBytes = secret.toByteArray(Charsets.UTF_8)
        val messageBytes = message.toByteArray(Charsets.UTF_8)

        val mac = Mac.getInstance(ALGORITHM)
        val keySpec = SecretKeySpec(keyBytes, ALGORITHM)
        mac.init(keySpec)
        val digest = mac.doFinal(messageBytes)

        return bytesToHex(digest).also {
            ArgusLogger.d(TAG, "Event signed successfully, sig prefix=${it.take(8)}...")
        }
    }

    /**
     * Converts a byte array to a lowercase hexadecimal string.
     */
    private fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }
}
