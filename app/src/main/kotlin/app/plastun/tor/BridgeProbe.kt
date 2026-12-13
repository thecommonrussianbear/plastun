package app.plastun.tor

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.IBinder
import android.os.SystemClock
import app.plastun.core.Paths
import app.plastun.core.SharedPolicy
import app.plastun.core.libbox.Libbox
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

internal class BridgeProbe(
    private val context: Context,
    private val geoip: File,
    private val exitCountry: String,
) {
    suspend fun measure(
        candidate: Bridge,
        transports: Map<String, String>,
        stillCurrent: () -> Boolean,
    ): Long? = withContext(Dispatchers.IO) {
        val root = context.getDir(BridgeProbeService.DIRECTORY, Context.MODE_PRIVATE)
        val socks = File(root, Paths.TOR_SOCKS_NAME)
        val control = root.resolve("data/ControlSocket")
        socks.delete()
        control.delete()
        root.resolve("torrc").writeText(TorConfig.build(
            socks, transports, geoip, listOf(candidate), root.resolve("probe.log"), exitCountry,
        ))
        val bound = CompletableDeferred<Boolean>()
        val alive = AtomicBoolean(true)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                bound.complete(true)
            }
            override fun onServiceDisconnected(name: ComponentName) {
                alive.set(false)
                bound.complete(false)
            }
            override fun onBindingDied(name: ComponentName) = onServiceDisconnected(name)
            override fun onNullBinding(name: ComponentName) = onServiceDisconnected(name)
        }
        val intent = Intent(context, BridgeProbeService::class.java)
        if (!context.bindService(intent, conn, Context.BIND_AUTO_CREATE)) {
            runCatching { context.unbindService(conn) }
            return@withContext null
        }
        try {
            val bootstrapped = withTimeoutOrNull(75_000) {
                if (!bound.await()) return@withTimeoutOrNull false
                while (alive.get() && stillCurrent()) {
                    if (isBootstrapped(control)) return@withTimeoutOrNull true
                    delay(500)
                }
                false
            }
            if (bootstrapped != true || !stillCurrent()) return@withContext null
            val start = SystemClock.elapsedRealtime()
            val count = fetch(SharedPolicy.BRIDGE_DOWNLOAD_URL, socks, SharedPolicy.BRIDGE_DOWNLOAD_BYTES.toLong())
            (SystemClock.elapsedRealtime() - start).coerceAtLeast(1)
                .takeIf { count == SharedPolicy.BRIDGE_DOWNLOAD_BYTES && stillCurrent() }
        } finally {
            context.unbindService(conn)
        }
    }

    private fun isBootstrapped(control: File): Boolean {
        if (!control.exists()) return false
        return try {
            LocalSocket().use { socket ->
                socket.connect(LocalSocketAddress(control.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
                socket.soTimeout = 1_000
                val reader = socket.inputStream.bufferedReader(Charsets.US_ASCII)
                socket.outputStream.write("AUTHENTICATE\r\nGETINFO status/bootstrap-phase\r\n".toByteArray())
                if (reader.readLine() != "250 OK") return false
                reader.readLine()?.contains("PROGRESS=100 ") == true
            }
        } catch (_: IOException) {
            false
        }
    }

    companion object {
        internal suspend fun healthy(socks: File, stillCurrent: () -> Boolean): Boolean =
            withContext(Dispatchers.IO) {
                SharedPolicy.BRIDGE_HEALTH_URLS.any { stillCurrent() && fetch(it, socks, 16_384) != null }
            }

        private fun fetch(url: String, socks: File, limit: Long): Int? =
            runCatching { Libbox.plastunFetch(url, socks.absolutePath, 10, limit).size }.getOrNull()
    }
}
