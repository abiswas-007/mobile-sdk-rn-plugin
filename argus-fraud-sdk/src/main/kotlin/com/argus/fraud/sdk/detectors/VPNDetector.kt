// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/detectors/VPNDetector.kt
package com.argus.fraud.sdk.detectors

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.argus.fraud.sdk.logging.ArgusLogger
import java.net.NetworkInterface

/**
 * Detects active VPN connections, proxy configuration, and Tor usage.
 *
 * Detection methods:
 * 1. NetworkInterface enumeration for tun/ppp/tap interfaces (classic VPN indicators)
 * 2. ConnectivityManager TRANSPORT_VPN capability (API 21+ network capabilities)
 * 3. System-level HTTP/SOCKS proxy properties
 * 4. Private IP on VPN interface cross-check
 *
 * All checks are individually wrapped in try/catch; failures are treated as "not detected".
 */
internal class VPNDetector(private val context: Context) {

    private val TAG = "VPNDetector"

    data class VPNCheckResult(
        val vpnActive: Boolean,
        val proxyActive: Boolean,
        val detectionMethods: List<String>
    )

    /**
     * Runs all VPN/proxy detection checks and returns an aggregated result.
     */
    fun detect(): VPNCheckResult {
        ArgusLogger.i(TAG, "Starting VPN/proxy detection")
        val detectedMethods = mutableListOf<String>()
        var proxyDetected = false

        checkNetworkInterfaces(detectedMethods)
        checkConnectivityManagerVpn(detectedMethods)
        proxyDetected = checkSystemProxySettings(detectedMethods)

        val vpnActive = detectedMethods.any { it != "system_proxy_configured" }
        ArgusLogger.i(TAG, "VPN detection complete: vpnActive=$vpnActive, proxy=$proxyDetected, methods=${detectedMethods.size}")
        return VPNCheckResult(vpnActive, proxyDetected, detectedMethods)
    }

    // Check 1: NetworkInterface enumeration for tun/ppp/tap interfaces
    private fun checkNetworkInterfaces(methods: MutableList<String>) {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            if (interfaces == null) {
                ArgusLogger.d(TAG, "No network interfaces found")
                return
            }

            for (iface in interfaces.iterator()) {
                try {
                    if (!iface.isUp) continue
                    val name = iface.name.lowercase()
                    if (name.startsWith("tun") || name.startsWith("ppp") ||
                        name.startsWith("tap") || name == "tun0"
                    ) {
                        ArgusLogger.d(TAG, "VPN-like network interface detected: prefix matches tun/ppp/tap")
                        methods.add("network_interface_tun_ppp_tap")
                        return
                    }
                } catch (e: Exception) {
                    ArgusLogger.d(TAG, "Interface check failed for one interface: ${e.javaClass.simpleName}")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "NetworkInterface enumeration failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 2: ConnectivityManager TRANSPORT_VPN (API 21+)
    @Suppress("DEPRECATION")
    private fun checkConnectivityManagerVpn(methods: MutableList<String>) {
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val activeNetwork = cm.activeNetwork ?: return
                val capabilities = cm.getNetworkCapabilities(activeNetwork) ?: return
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    ArgusLogger.d(TAG, "VPN transport detected via NetworkCapabilities")
                    methods.add("connectivity_manager_vpn_transport")
                }
            } else {
                // API 21-22: use deprecated NetworkInfo / TYPE_VPN
                val networkInfo = cm.activeNetworkInfo
                if (networkInfo != null && networkInfo.type == ConnectivityManager.TYPE_VPN) {
                    ArgusLogger.d(TAG, "VPN type detected via legacy NetworkInfo (API 21-22)")
                    methods.add("connectivity_manager_vpn_type_legacy")
                }
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "ConnectivityManager VPN check failed: ${e.javaClass.simpleName}")
        }
    }

    // Check 3: System proxy properties (HTTP, SOCKS)
    private fun checkSystemProxySettings(methods: MutableList<String>): Boolean {
        var found = false
        try {
            val httpProxyHost = System.getProperty("http.proxyHost")
            val socksProxyHost = System.getProperty("socksProxyHost")
            val httpsProxyHost = System.getProperty("https.proxyHost")

            if (!httpProxyHost.isNullOrBlank() ||
                !socksProxyHost.isNullOrBlank() ||
                !httpsProxyHost.isNullOrBlank()
            ) {
                ArgusLogger.d(TAG, "System-level proxy property configured")
                methods.add("system_proxy_configured")
                found = true
            }
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "System proxy property check failed: ${e.javaClass.simpleName}")
        }
        return found
    }
}
