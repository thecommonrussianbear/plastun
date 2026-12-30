package app.plastun.probe

import android.app.Activity
import android.content.Intent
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
            if (screenOff) {
                startForegroundService(Intent(this, ScreenProbeService::class.java))
                finish()
                return
            }
            thread {
                ColdProbe(applicationContext).run(false)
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
