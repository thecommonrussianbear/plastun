package app.plastun.probe

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import java.net.HttpURLConnection
import java.net.URI
import kotlin.concurrent.thread

private const val TAG = "PlastunProbe"

// The activity can become cached as soon as the display sleeps. Only the
// independent test client owns this short service. Do not hold a wake lock.
class ScreenProbeService : Service() {
    override fun onBind(intent: Intent?) = null

    override fun onCreate() {
        super.onCreate()
        val channel = NotificationChannel("probe", "VPN check", NotificationManager.IMPORTANCE_LOW)
        requireNotNull(getSystemService(NotificationManager::class.java)).createNotificationChannel(channel)
        startForeground(1, Notification.Builder(this, channel.id)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("Проверка VPN при выключенном экране").build())
        thread {
            try {
                ColdProbe(applicationContext).run(true)
            } finally {
                stopSelf()
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) = START_NOT_STICKY
}

internal class ColdProbe(context: Context) {
    private val cm = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
    private val power = requireNotNull(context.getSystemService(PowerManager::class.java))
    private val url = URI("https://api64.ipify.org?format=json").toURL()

    private fun vpn() = cm.activeNetwork?.takeIf {
        cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    fun run(screenOff: Boolean) {
        val clock = SystemClock::elapsedRealtime
        val until = clock() + 150_000
        var sleepingSince = 0L
        var previous = ""
        fun state(reason: String) {
            if (previous != reason) Log.i(TAG, "VPN_CHECK $reason")
            previous = reason
        }
        state(if (screenOff) "screen_ready" else "cold_ready")
        while (clock() < until) {
            if (screenOff) {
                if (power.isInteractive) sleepingSince = 0L
                else if (sleepingSince == 0L) sleepingSince = clock()
                if (sleepingSince == 0L || clock() - sleepingSince < 15_000) {
                    Thread.sleep(250)
                    continue
                }
            }
            val network = vpn()
            if (network == null) {
                state("waiting_for_vpn")
            } else {
                try {
                    val c = network.openConnection(url) as HttpURLConnection
                    val result = try {
                        c.useCaches = false
                        c.instanceFollowRedirects = false
                        c.connectTimeout = 4000
                        c.readTimeout = 4000
                        c.setRequestProperty("Connection", "close")
                        c.setRequestProperty("User-Agent", "PlastunProbe/1.0")
                        val status = c.responseCode
                        if (status != 200) "http_$status"
                        else c.inputStream.bufferedReader().useLines { rows ->
                            val ip = org.json.JSONObject(rows.take(64).joinToString("")).getString("ip")
                            val literal = ip.matches(Regex("[0-9]{1,3}([.][0-9]{1,3}){3}")) ||
                                (':' in ip && ip.matches(Regex("[a-fA-F0-9:]+")))
                            val addr = if (literal) java.net.InetAddress.getByName(ip) else null
                            if (addr != null && !addr.isLoopbackAddress && !addr.isAnyLocalAddress &&
                                !addr.isLinkLocalAddress && !addr.isSiteLocalAddress && !addr.isMulticastAddress) "ok"
                            else "missing_ip"
                        }
                    } finally {
                        c.disconnect()
                    }
                    if (result != "ok") state(result)
                    else if (vpn() != network) state("vpn_changed")
                    else if (screenOff && power.isInteractive) sleepingSince = 0L
                    else if (clock() < until) {
                        Log.i(TAG, if (screenOff) "SCREEN_OFF_VPN_OK" else "COLD_OK ${clock()}")
                        return
                    }
                } catch (e: Exception) {
                    // Do not log an address, an exit IP or a server supplied body.
                    state(e.javaClass.simpleName)
                }
            }
            Thread.sleep(150)
        }
        state("deadline")
    }
}
