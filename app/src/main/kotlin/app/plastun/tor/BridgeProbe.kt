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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

internal class BridgeProbe(
    private val context: Context,
    private val geoip: File,
    private val exitCountry: String,
    private val pin: ExitPin?,
    private val diagnostic: (String) -> Unit = {},
) {
    data class Sample(val elapsedMs: Long, val faster: Boolean)

    suspend fun measure(
        candidate: Bridge,
        transports: Map<String, String>,
        mainSocks: File?,
        stillCurrent: () -> Boolean,
    ): Sample? = isolated(listOf(candidate), transports, stillCurrent) { socks, _ ->
        compare(socks, mainSocks, stillCurrent)
    }

    // Only send test downloads after select() installs each candidate fingerprint.
    suspend fun exits(
        bridges: List<Bridge>, transports: Map<String, String>, ids: List<String>, baseline: String?,
        stillCurrent: () -> Boolean, report: (String) -> Unit,
    ): List<String>? = isolated(bridges, transports, stillCurrent, initial = null) { socks, control ->
        val samples = mutableListOf<ExitSample>()
        var leader = ""
        for ((index, id) in ids.withIndex()) {
            if (!stillCurrent()) return@isolated emptyList<String>()
            val region = exitCountry.uppercase().ifEmpty { "все страны" }
            val prefix = "Проверка нод · $region · ${index + 1}/${ids.size}"
            report(prefix + leader)
            if (!select(control, id)) continue
            val identity = java.util.UUID.randomUUID().toString()
            fun timed(url: String, size: Int): Long? {
                if (!stillCurrent()) return null
                val start = SystemClock.elapsedRealtime()
                val bytes = runCatching {
                    Libbox.plastunFetchWithIdentity(url, socks.absolutePath, 10,
                        if (size == 0) 16384L else size.toLong(), identity)
                }.getOrNull() ?: return null
                if (size != 0 && bytes.size != size) return null
                return (SystemClock.elapsedRealtime() - start).coerceAtLeast(1)
            }
            val latency = timed(SharedPolicy.BRIDGE_HEALTH_URLS.first(), 0) ?: continue
            val times = mutableListOf<Long>()
            for (attempt in 1..3) {
                val elapsed = timed(SharedPolicy.BRIDGE_DOWNLOAD_URL, SharedPolicy.BRIDGE_DOWNLOAD_BYTES) ?: break
                times.add(elapsed)
            }
            if (times.size == 3) {
                samples.add(ExitSample(id, latency, times))
                val best = ExitSample.rank(samples, null).first()
                val speed = SharedPolicy.BRIDGE_DOWNLOAD_BYTES * 0.008 / best.median
                leader = " · лидер ${"%.2f".format(speed)} Мбит/с · ${best.latency} мс"
                report(prefix + leader)
            }
        }
        if (stillCurrent()) ExitSample.rank(samples, baseline).map { it.id } else emptyList()
    }

    private fun select(control: File, id: String): Boolean = try {
        LocalSocket().use { socket ->
            socket.connect(LocalSocketAddress(control.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
            socket.soTimeout = 2000
            val reader = socket.inputStream.bufferedReader(Charsets.US_ASCII)
            val commands = listOf("AUTHENTICATE", "SETCONF ExitNodes=\$" + ExitPin.checked(id), "SIGNAL NEWNYM")
            commands.all { command ->
                socket.outputStream.write((command + "\r\n").toByteArray())
                reader.readLine() == "250 OK"
            }
        }
    } catch (_: IOException) { false }

    private suspend fun <T> isolated(
        bridges: List<Bridge>, transports: Map<String, String>, stillCurrent: () -> Boolean,
        initial: String? = pin?.configured,
        action: (File, File) -> T,
    ): T? = probeLock.withLock {
        withContext(Dispatchers.IO) {
            if (!stillCurrent()) return@withContext null
            val root = context.getDir(BridgeProbeService.DIRECTORY, Context.MODE_PRIVATE)
            val socks = File(root, Paths.TOR_SOCKS_NAME)
            val control = root.resolve("data/ControlSocket")
            socks.delete()
            control.delete()
            root.resolve("torrc").writeText(TorConfig.build(
                socks, transports, geoip, bridges, root.resolve("probe.log"), exitCountry, initial,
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
                var progress = -1
                val bootstrapped = withTimeoutOrNull(75_000) {
                    if (!bound.await()) return@withTimeoutOrNull false
                    while (alive.get() && stillCurrent()) {
                        val observed = bootstrapProgress(control)
                        if (observed != null) progress = observed
                        if (observed == 100) return@withTimeoutOrNull true
                        delay(500)
                    }
                    false
                }
                diagnostic("probe bootstrap=$progress control=${control.exists()} socks=${socks.exists()} bound=${bound.isCompleted}")
                if (bootstrapped != true || !stillCurrent()) return@withContext null
                action(socks, control)
            } finally {
                context.unbindService(conn)
            }
        }
    }

    private fun compare(socks: File, mainSocks: File?, stillCurrent: () -> Boolean): Sample? {
        if (mainSocks == null) return downloadTime(socks, stillCurrent)?.let { Sample(it, false) }
        val samples = ArrayList<Long>(3)
        val ratios = ArrayList<Double>(3)
        repeat(3) { index ->
            val (candidate, current) = if (index % 2 == 0) {
                downloadTime(socks, stillCurrent) to downloadTime(mainSocks, stillCurrent)
            } else {
                val active = downloadTime(mainSocks, stillCurrent)
                downloadTime(socks, stillCurrent) to active
            }
            if (candidate == null) return null
            samples += candidate
            if (current == null) return Sample(samples.sorted()[samples.size / 2], false)
            ratios += candidate.toDouble() / current
        }
        return Sample(samples.sorted()[1], wins(ratios.sorted()[1]))
    }

    private fun downloadTime(socks: File, stillCurrent: () -> Boolean): Long? {
        if (!stillCurrent()) return null
        val start = SystemClock.elapsedRealtime()
        val count = fetch(SharedPolicy.BRIDGE_DOWNLOAD_URL, socks, SharedPolicy.BRIDGE_DOWNLOAD_BYTES.toLong())
        return (SystemClock.elapsedRealtime() - start).coerceAtLeast(1)
            .takeIf { count == SharedPolicy.BRIDGE_DOWNLOAD_BYTES && stillCurrent() }
    }

    private fun bootstrapProgress(control: File): Int? {
        if (!control.exists()) return null
        return try {
            LocalSocket().use { socket ->
                socket.connect(LocalSocketAddress(control.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
                socket.soTimeout = 1_000
                val reader = socket.inputStream.bufferedReader(Charsets.US_ASCII)
                socket.outputStream.write("AUTHENTICATE\r\nGETINFO status/bootstrap-phase\r\n".toByteArray())
                if (reader.readLine() != "250 OK") return null
                reader.readLine()?.substringAfter("PROGRESS=", "")?.substringBefore(' ')?.toIntOrNull()
            }
        } catch (_: IOException) {
            null
        }
    }

    companion object {
        private val probeLock = Mutex()

        internal fun wins(medianRatio: Double): Boolean =
            medianRatio <= (100 - SharedPolicy.BRIDGE_PROMOTION_GAIN_PERCENT) / 100.0

        internal suspend fun healthy(socks: File, fresh: Boolean = false, stillCurrent: () -> Boolean): Boolean =
            withContext(Dispatchers.IO) {
                val identity = if (fresh) java.util.UUID.randomUUID().toString() else "plastun-check"
                SharedPolicy.BRIDGE_HEALTH_URLS.any { url ->
                    stillCurrent() && runCatching {
                        Libbox.plastunFetchWithIdentity(url, socks.absolutePath, 10, 16_384, identity)
                    }.isSuccess
                }
            }

        private fun fetch(url: String, socks: File, limit: Long): Int? =
            runCatching { Libbox.plastunFetchWithIdentity(url, socks.absolutePath, 10, limit, "plastun-check").size }.getOrNull()
    }
}
