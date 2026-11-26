package app.plastun.vpn

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import app.plastun.MainActivity

/** Quick Settings tile: one tap turns Tor proxying on or off. */
class ToggleTileService : TileService() {

    private var status = CoreStatus()
    private var listening = false

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            status = CoreStatus.fromIntent(intent)
            render()
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        ContextCompat.registerReceiver(
            this, receiver, IntentFilter(CoreStatus.ACTION_STATUS), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        listening = true
        status = CoreStatus()
        render()
        sendBroadcast(Intent(CoreStatus.ACTION_QUERY).setPackage(packageName))
    }

    override fun onStopListening() {
        if (listening) runCatching { unregisterReceiver(receiver) }
        listening = false
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        when (StatusView.of(status).action) {
            StatusView.Action.STOP -> CoreService.stop(this, "quick settings tile")
            StatusView.Action.NONE -> {}
            StatusView.Action.CONNECT ->
                if (VpnService.prepare(this) == null) {
                    CoreService.start(this)
                } else {
                    // The VPN permission dialog needs an activity.
                    openApp()
                }
        }
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
            startActivityAndCollapse(intent)
        }
    }

    private fun render() {
        val tile = qsTile ?: return
        tile.state = if (status.phase.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= 29) tile.subtitle = StatusView.of(status).tileSubtitle
        tile.updateTile()
    }
}
