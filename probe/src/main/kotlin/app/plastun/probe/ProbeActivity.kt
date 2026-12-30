package app.plastun.probe

import android.app.Activity
import android.os.Bundle
import android.util.Log
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/**
 * Fetches each URL through the device's network (the Plastun VPN) and logs
 * one line per URL: "PROBE <name> OK <body>" or "PROBE <name> FAIL <error>".
 */
class ProbeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent.getBooleanExtra("cold", false)) {
            val screenOff = intent.getBooleanExtra("screen_off", false)
            thread {
                coldStart(screenOff)
                runOnUiThread { finish() }
            }
            return
        }
        thread {
            for ((name, url) in URLS) Log.i(TAG, "PROBE $name ${fetch(url)}")
            // Addresses a browser would try for a Russian site (must be IPv4 only).
            val ruAddrs = runCatching { java.net.InetAddress.getAllByName("ya.ru").map { it.hostAddress } }
            Log.i(TAG, "PROBE ru-dns ${ruAddrs.getOrElse { "FAIL $it" }}")
            Log.i(TAG, "PROBE DONE")
            runOnUiThread { finish() }
        }
    }

    private fun coldStart(screenOff: Boolean) {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
        val clock = android.os.SystemClock::elapsedRealtime
        val until = clock() + 150_000
        val power = getSystemService(android.os.PowerManager::class.java) ?: return
        var sleepingSince = 0L
        while (clock() < until) {
            if (screenOff) {
                if (power.isInteractive) sleepingSince = 0L
                else if (sleepingSince == 0L) sleepingSince = clock()
                if (sleepingSince == 0L || clock() - sleepingSince < 15_000) {
                    Thread.sleep(250)
                    continue
                }
            }
            val network = cm.activeNetwork
            if (network != null && cm.getNetworkCapabilities(network)
                    ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true) {
                val ok = runCatching {
                    val c = network.openConnection(URL("https://www.cloudflare.com/cdn-cgi/trace")) as HttpURLConnection
                    try {
                        c.useCaches = false
                        c.instanceFollowRedirects = false
                        c.connectTimeout = 4000
                        c.readTimeout = 4000
                        c.responseCode == 200 && c.inputStream.bufferedReader().useLines { rows ->
                            rows.take(64).any { it.startsWith("ip=") }
                        }
                    } finally {
                        c.disconnect()
                    }
                }.getOrDefault(false)
                if (ok && (!screenOff || !power.isInteractive)) {
                    Log.i(TAG, if (screenOff) "SCREEN_OFF_VPN_OK" else "COLD_OK ${clock()}")
                    return
                }
            }
            Thread.sleep(150)
        }
    }

    private fun fetch(url: String): String {
        var last = ""
        repeat(3) {
            try {
                val c = URL(url).openConnection() as HttpURLConnection
                c.connectTimeout = 30_000
                c.readTimeout = 30_000
                c.setRequestProperty("User-Agent", "curl/8")
                val body = c.inputStream.bufferedReader().use { it.readText() }
                return "OK ${c.responseCode} ${body.replace('\n', ' ').take(300)}"
            } catch (e: Exception) {
                last = "FAIL $e"
            }
        }
        return last
    }

    private companion object {
        const val TAG = "PlastunProbe"
        val URLS = listOf(
            // Foreign: must go through Tor.
            "tor" to "https://check.torproject.org/api/ip",
            // Russian (.ru, geoip-ru): must go direct and show the real IP.
            "ru" to "https://yandex.ru/internet/api/v0/ip",
        )
    }
}
