// android/argus-fraud-sdk/src/main/kotlin/com/argus/fraud/sdk/collectors/LocationCollector.kt
package com.argus.fraud.sdk.collectors

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.argus.fraud.sdk.logging.ArgusLogger
import com.argus.fraud.sdk.models.LocationSignal

/**
 * Collects a single location fix for inclusion in an ArgusEvent.
 *
 * Strategy: read the freshest cached fix from every enabled provider
 * (gps / network / passive / fused) and return the most recent one.
 * We deliberately avoid requesting a fresh fix because it requires a
 * Looper + callback dance and can hang the event-build path for seconds.
 *
 * Returns null if:
 *  - Neither ACCESS_FINE_LOCATION nor ACCESS_COARSE_LOCATION is granted.
 *  - No provider has produced a cached fix yet.
 *
 * The host app is responsible for prompting the user for the runtime
 * location permission (Android API 23+). See README.
 */
internal class LocationCollector(private val context: Context) {

    private val TAG = "LocationCollector"

    fun collect(): LocationSignal? {
        if (!hasAnyLocationPermission()) {
            ArgusLogger.d(TAG, "Location permission not granted — skipping")
            return null
        }

        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        if (lm == null) {
            ArgusLogger.d(TAG, "LocationManager unavailable")
            return null
        }

        val best = pickFreshestLastKnownFix(lm) ?: run {
            ArgusLogger.d(TAG, "No cached location fix from any provider")
            return null
        }

        val method = when (best.provider) {
            LocationManager.GPS_PROVIDER     -> "gps"
            LocationManager.NETWORK_PROVIDER -> "network"
            LocationManager.PASSIVE_PROVIDER -> "passive"
            "fused"                          -> "fused"
            else                             -> best.provider ?: "unknown"
        }

        val mocked = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            best.isMock
        } else {
            @Suppress("DEPRECATION")
            best.isFromMockProvider
        }

        ArgusLogger.d(TAG, "Location fix: provider=$method accuracy=${best.accuracy}m age=${System.currentTimeMillis() - best.time}ms")

        return LocationSignal(
            latitude       = best.latitude,
            longitude      = best.longitude,
            accuracyMeters = best.accuracy.toDouble(),
            method         = method,
            isMocked       = mocked
        )
    }

    private fun hasAnyLocationPermission(): Boolean {
        val fine   = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val coarse = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        return fine || coarse
    }

    private fun pickFreshestLastKnownFix(lm: LocationManager): Location? {
        val providers = try {
            lm.allProviders
        } catch (e: Exception) {
            ArgusLogger.d(TAG, "getAllProviders failed: ${e.javaClass.simpleName}")
            return null
        }

        var best: Location? = null
        for (p in providers) {
            val enabled = try { lm.isProviderEnabled(p) } catch (_: SecurityException) { false }
            if (!enabled) continue
            val fix = try {
                @Suppress("MissingPermission") // checked in hasAnyLocationPermission()
                lm.getLastKnownLocation(p)
            } catch (_: SecurityException) {
                // permission revoked between check and use — bail
                return null
            } catch (_: Exception) {
                null
            } ?: continue
            if (best == null || fix.time > best.time) best = fix
        }
        return best
    }
}
