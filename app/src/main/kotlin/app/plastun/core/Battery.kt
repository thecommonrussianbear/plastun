package app.plastun.core

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import androidx.core.net.toUri
import android.os.PowerManager
import android.provider.Settings

/**
 * "No battery restrictions" (Doze whitelist). Without it Android may freeze
 * the app's background work on a sleeping phone: tor loses its circuits and
 * the VPN looks connected but nothing loads.
 */
object Battery {
    fun isUnrestricted(context: Context): Boolean =
        context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)

    /** The system dialog "Allow Plastun to always run in the background?". */
    @SuppressLint("BatteryLife") // A VPN must keep running; this is the exemption's intended use.
    fun requestIntent(context: Context): Intent =
        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, "package:${context.packageName}".toUri())

    /** App info page: vendor switches (autostart, "no restrictions") live there or next to it. */
    fun appSettingsIntent(context: Context): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:${context.packageName}".toUri())
}
