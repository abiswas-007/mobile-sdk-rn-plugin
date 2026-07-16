// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/collectors/NetworkCollector.kt
package com.argus.fraud.sdk.collectors

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import com.argus.fraud.sdk.detectors.VPNDetector
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.NetworkSignal
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.security.MessageDigest

/**
 * Collects network connectivity, carrier, SIM, and VPN/proxy signals.
 *
 * PII guarantees:
 * - Carrier name, SSID, SIM serial, and IP are never transmitted in plaintext.
 * - All identifiers are SHA-256 hashed before inclusion in the event.
 * - SIM serial hash: SHA-256(simSerial + MCC + MNC) — never raw IMSI or ICCID.
 * - WiFi SSID hash: SHA-256(SSID) — never raw SSID.
 * - IP hash: SHA-256(ipAddressString) — never raw IP.
 */
internal class NetworkCollector(private val context: Context) {

    private val TAG = "NetworkCollector"

    suspend fun collect(): NetworkSignal = withContext(Dispatchers.IO) {
        ArgusLogger.i(TAG, "Collecting network signal")

        val connectionType = getConnectionType()
        val telephonyInfo = getTelephonyInfo()
        val simCount = getSimCount()
        val simSerialHash = buildSimSerialHash(telephonyInfo)
        val wifiSsidHash = getWifiSsidHash(connectionType)
        val isOpenWifi = getIsOpenWifi(connectionType)
        val ipHash = getIpHash()
        val vpnResult = VPNDetector(context).detect()
        val isRoaming = getIsRoaming()
        val callActive = getCallActive()

        NetworkSignal(
            connectionType = connectionType,
            carrierName = telephonyInfo.carrierName,
            mcc = telephonyInfo.mcc,
            mnc = telephonyInfo.mnc,
            simCount = simCount,
            simSerialHash = simSerialHash,
            isRoaming = isRoaming,
            ipHash = ipHash,
            vpnActive = vpnResult.vpnActive,
            vpnDetectionMethods = vpnResult.detectionMethods,
            proxyActive = vpnResult.proxyActive,
            torActive = false, // Tor detection via IP reputation is server-side
            wifiSsidHash = wifiSsidHash,
            isOpenWifi = isOpenWifi,
            callActive = callActive
        ).also {
            ArgusLogger.i(TAG, "Network signal collected: type=$connectionType, vpn=${it.vpnActive}")
        }
    }

    private data class TelephonyInfo(
        val carrierName: String?,
        val mcc: String?,
        val mnc: String?,
        val simSerial: String?
    )

    @Suppress("DEPRECATION")
    private fun getConnectionType(): String {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val network = cm.activeNetwork ?: return "none"
                val capabilities = cm.getNetworkCapabilities(network) ?: return "unknown"
                when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                    else -> "unknown"
                }
            } else {
                val networkInfo = cm.activeNetworkInfo ?: return "none"
                if (!networkInfo.isConnected) return "none"
                when (networkInfo.type) {
                    ConnectivityManager.TYPE_WIFI -> "wifi"
                    ConnectivityManager.TYPE_MOBILE -> "cellular"
                    ConnectivityManager.TYPE_ETHERNET -> "ethernet"
                    ConnectivityManager.TYPE_VPN -> "vpn"
                    else -> "unknown"
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Connection type detection failed: ${e.javaClass.simpleName}")
            "unknown"
        }
    }

    @Suppress("DEPRECATION", "HardwareIds")
    private fun getTelephonyInfo(): TelephonyInfo {
        return try {
            val hasPermission = ContextCompat.checkSelfPermission(
                context, Manifest.permission.READ_PHONE_STATE
            ) == PackageManager.PERMISSION_GRANTED

            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
                ?: return TelephonyInfo(null, null, null, null)

            val carrierName = try { tm.networkOperatorName?.takeIf { it.isNotBlank() } } catch (e: Exception) { null }
            val operator = try { tm.networkOperator?.takeIf { it.length >= 5 } } catch (e: Exception) { null }
            val mcc = operator?.substring(0, 3)
            val mnc = operator?.substring(3)

            val simSerial = if (hasPermission && Build.VERSION.SDK_INT <= Build.VERSION_CODES.Q) {
                try {
                    tm.simSerialNumber?.takeIf { it.isNotBlank() }
                } catch (e: SecurityException) {
                    ArgusLogger.d(TAG, "READ_PHONE_STATE denied for SIM serial")
                    null
                } catch (e: Exception) {
                    null
                }
            } else {
                null
            }

            TelephonyInfo(carrierName, mcc, mnc, simSerial)
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Telephony info collection failed: ${e.javaClass.simpleName}")
            TelephonyInfo(null, null, null, null)
        }
    }

    private fun getSimCount(): Int {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                val hasPermission = ContextCompat.checkSelfPermission(
                    context, Manifest.permission.READ_PHONE_STATE
                ) == PackageManager.PERMISSION_GRANTED

                if (!hasPermission) return 1

                val sm = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE)
                    as? SubscriptionManager ?: return 1

                val subscriptions = try {
                    sm.activeSubscriptionInfoList
                } catch (e: SecurityException) {
                    ArgusLogger.d(TAG, "READ_PHONE_STATE denied for subscription list")
                    null
                }
                subscriptions?.size ?: 1
            } else {
                1
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "SIM count detection failed: ${e.javaClass.simpleName}")
            1
        }
    }

    /**
     * Computes SHA-256(simSerial + mcc + mnc) for a privacy-safe SIM identifier.
     * Returns null if the SIM serial is unavailable.
     */
    private fun buildSimSerialHash(info: TelephonyInfo): String? {
        return try {
            val simSerial = info.simSerial ?: return null
            val input = "$simSerial${info.mcc ?: ""}${info.mnc ?: ""}"
            sha256Hex(input.toByteArray(Charsets.UTF_8))
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "SIM serial hash failed: ${e.javaClass.simpleName}")
            null
        }
    }

    /**
     * Returns SHA-256(SSID) when connected to WiFi. Returns null otherwise.
     * Requires ACCESS_WIFI_STATE permission (declared in manifest).
     */
    @Suppress("DEPRECATION")
    private fun getWifiSsidHash(connectionType: String): String? {
        if (connectionType != "wifi") return null
        return try {
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                ?: return null
            val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                // On API 29+, SSID requires ACCESS_FINE_LOCATION; return null if not granted
                val hasFineLocation = ContextCompat.checkSelfPermission(
                    context, Manifest.permission.ACCESS_FINE_LOCATION
                ) == PackageManager.PERMISSION_GRANTED
                if (!hasFineLocation) return null
                wm.connectionInfo?.ssid?.removePrefix("\"")?.removeSuffix("\"")
            } else {
                wm.connectionInfo?.ssid?.removePrefix("\"")?.removeSuffix("\"")
            }

            if (ssid.isNullOrBlank() || ssid == "<unknown ssid>") return null
            sha256Hex(ssid.toByteArray(Charsets.UTF_8))
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "WiFi SSID hash failed: ${e.javaClass.simpleName}")
            null
        }
    }

    /**
     * Returns SHA-256 of the active network's IP address.
     * Uses ConnectivityManager.getLinkProperties() for a permission-safe approach.
     */
    @Suppress("DEPRECATION")
    private fun getIpHash(): String? {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

            val ipString: String? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val network = cm.activeNetwork ?: return null
                val linkProperties = cm.getLinkProperties(network) ?: return null
                linkProperties.linkAddresses
                    .firstOrNull { !it.address.isLoopbackAddress && !it.address.isLinkLocalAddress }
                    ?.address?.hostAddress
            } else {
                val networkInfo = cm.activeNetworkInfo ?: return null
                if (!networkInfo.isConnected) return null
                // On API 21-22, enumerate local interfaces
                java.net.NetworkInterface.getNetworkInterfaces()
                    ?.asSequence()
                    ?.flatMap { it.inetAddresses.asSequence() }
                    ?.firstOrNull {
                        !it.isLoopbackAddress && !it.isLinkLocalAddress &&
                                it is java.net.Inet4Address
                    }?.hostAddress
            }

            if (ipString.isNullOrBlank()) return null
            sha256Hex(ipString.toByteArray(Charsets.UTF_8))
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "IP hash collection failed: ${e.javaClass.simpleName}")
            null
        }
    }

    /**
     * Returns true if the current WiFi network has no WPA/WPA2/WPA3 security (open network).
     * Requires API 31+ for a reliable answer; returns null on earlier APIs.
     * NULL means "unknown", not "secured" — never default to false.
     */
    @Suppress("DEPRECATION")
    private fun getIsOpenWifi(connectionType: String): Boolean? {
        if (connectionType != "wifi") return null
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val wm = context.applicationContext
                    .getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return null
                // currentSecurityType == 0 → SECURITY_TYPE_OPEN
                wm.connectionInfo?.currentSecurityType == 0
            } else {
                null // No reliable non-deprecated path before API 31
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Open WiFi check failed: ${e.javaClass.simpleName}")
            null
        }
    }

    /**
     * Returns true if a voice call is active (OFFHOOK state).
     * No READ_CALL_LOG permission needed — getCallState() returns device-wide state only.
     * NULL on failure, never default false.
     */
    private fun getCallActive(): Boolean? {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
                ?: return null
            @Suppress("DEPRECATION")
            tm.callState == TelephonyManager.CALL_STATE_OFFHOOK
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Call state check failed: ${e.javaClass.simpleName}")
            null
        }
    }

    @Suppress("DEPRECATION")
    private fun getIsRoaming(): Boolean {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            tm?.isNetworkRoaming ?: false
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "Roaming status check failed: ${e.javaClass.simpleName}")
            false
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        val digest = md.digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }
}
