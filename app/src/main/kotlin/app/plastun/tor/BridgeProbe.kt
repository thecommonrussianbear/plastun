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
        groups:Map<String,List<String>> = emptyMap(), eco:Boolean=false, pending:(Boolean)->Unit={},
    ): List<String>? = isolated(bridges, transports, stillCurrent, initial = null) { socks, control ->
        val targets=if(groups.isEmpty())ids else listOfNotNull(baseline)
        val samples = mutableListOf<ExitSample>()
        var leader = ""
        for ((index, id) in targets.withIndex()) {
            if (!stillCurrent()) return@isolated emptyList<String>()
            val region = exitCountry.uppercase().ifEmpty { "все страны" }
            val prefix = "Проверка нод · $region · ${index + 1}/${targets.size}"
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
            val times = TorPreview.downloads(::timed)
            if (times.size == 3) {
                samples.add(ExitSample(id, latency, times))
                val best = ExitSample.rank(samples, null).first()
                val speed = SharedPolicy.BRIDGE_DOWNLOAD_BYTES * 0.008 / best.median
                leader = " · лидер ${"%.2f".format(speed)} Мбит/с · ${best.latency} мс"
                report(prefix + leader)
                if(groups.isEmpty() && baseline==null)break
            }
        }
        if(groups.isNotEmpty() && stillCurrent()){
            scan(socks,control,groups,eco,stillCurrent,report,120000L,pending,samples,baseline==null)
        }
        if (stillCurrent()) ExitSample.rank(samples, baseline).map { it.id } else emptyList()
    }

    private fun consensus(control:File):String=LocalSocket().use { socket ->
        socket.connect(LocalSocketAddress(control.absolutePath,LocalSocketAddress.Namespace.FILESYSTEM))
        socket.soTimeout=8000
        val reader=socket.inputStream.bufferedReader(Charsets.US_ASCII)
        socket.outputStream.write("AUTHENTICATE\r\nGETINFO ns/all\r\n".toByteArray())
        if(reader.readLine()!="250 OK" || reader.readLine()?.startsWith("250+ns/all=")!=true)throw IOException("Tor consensus unavailable")
        val text=StringBuilder()
        while(true){
            val line=reader.readLine()?:throw IOException("Tor consensus incomplete")
            if(line==".")break
            require(text.length<32*1024*1024)
            text.appendLine(line)
        }
        if(reader.readLine()!="250 OK")throw IOException("Tor consensus incomplete")
        text.toString()
    }

    suspend fun countries(bridges:List<Bridge>,transports:Map<String,String>,eco:Boolean,
                          current:()->Boolean):Boolean =
        isolated(bridges,transports,current,preview=true){socks,control->
            val locations=mutableMapOf<String,String>()
            val directory=ExitPin(Paths(context).settings,exitCountry,geoip,false)
            val groups=directory.choices(consensus(control),locations).groupBy{locations.getValue(it)}
            diagnostic("eligible exits="+locations.size)
            scan(socks,control,groups,eco,current,{}).isNotEmpty()
        } ?: false

    private fun scan(socks:File,control:File,groups:Map<String,List<String>>,eco:Boolean,
                     current:()->Boolean,report:(String)->Unit,budget:Long=0L,pending:(Boolean)->Unit={},
                     samples:MutableList<ExitSample> = mutableListOf(),first:Boolean=false):List<String> {
        var identity=""
        return TorPreview.sweep(File(Paths(context).singBox,"profiles"),groups,current,report,if(eco)1000L else 150L,budget,pending,
            first=first,deep={id,ms->
                val times=TorPreview.downloads { url,size ->
                    if(!current())return@downloads null
                    val start=SystemClock.elapsedRealtime()
                    val bytes=runCatching { Libbox.plastunFetchWithIdentity(
                        url,socks.absolutePath,10,size.toLong(),identity)
                    }.getOrNull()?:return@downloads null
                    if(bytes.size!=size)return@downloads null
                    (SystemClock.elapsedRealtime()-start).coerceAtLeast(1)
                }
                if(times.size==3)samples.add(ExitSample(id,ms,times))
                times
            }){id->
            if(!select(control,id,false))return@sweep null
            identity=java.util.UUID.randomUUID().toString()
            TorPreview.traceUrls.firstNotNullOfOrNull { url ->
                if(!current())return@sweep null
                val start=SystemClock.elapsedRealtime()
                val bytes=runCatching{Libbox.plastunFetchWithIdentity(
                    url,socks.absolutePath,15,8192L,identity
                )}.getOrNull() ?: return@firstNotNullOfOrNull null
                TorPreview.location(bytes)?.let { it to (SystemClock.elapsedRealtime()-start).coerceAtLeast(1) }
            } ?: if(current())verifiedTrace(socks,control,identity) else null
        }
    }

    private fun verifiedTrace(socks:File,control:File,identity:String):Pair<String,Long>? = runCatching {
        val start=SystemClock.elapsedRealtime()
        val body=Libbox.plastunFetchWithIdentity(ExitRotation.URL,socks.absolutePath,12,4096L,identity)
        val ip=ExitRotation.parse(body) ?: return null
        val key="ip-to-country/$ip"
        LocalSocket().use { channel ->
            channel.connect(LocalSocketAddress(control.absolutePath,LocalSocketAddress.Namespace.FILESYSTEM))
            channel.soTimeout=3000
            val reader=channel.inputStream.bufferedReader(Charsets.US_ASCII)
            channel.outputStream.write("AUTHENTICATE\r\nGETINFO $key\r\n".toByteArray())
            if(reader.readLine()!="250 OK")return null
            val reply=reader.readLine() ?: return null
            val prefix="250-$key="
            if(!reply.startsWith(prefix) || reader.readLine()!="250 OK")return null
            val code=TorPreview.location(("ip=$ip\nloc="+reply.removePrefix(prefix)).toByteArray()) ?: return null
            code to (SystemClock.elapsedRealtime()-start).coerceAtLeast(1)
        }
    }.getOrNull()

    private fun select(control: File, id: String, renew:Boolean=true): Boolean = try {
        LocalSocket().use { socket ->
            socket.connect(LocalSocketAddress(control.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
            socket.soTimeout = 2000
            val reader = socket.inputStream.bufferedReader(Charsets.US_ASCII)
            val commands = listOf("AUTHENTICATE", "SETCONF ExitNodes=\$" + ExitPin.checked(id)) + if(renew)listOf("SIGNAL NEWNYM") else emptyList()
            commands.all { command ->
                socket.outputStream.write((command + "\r\n").toByteArray())
                reader.readLine() == "250 OK"
            }
        }
    } catch (_: IOException) { false }

    private suspend fun <T> isolated(
        bridges: List<Bridge>, transports: Map<String, String>, stillCurrent: () -> Boolean,
        initial: String? = pin?.configured,
        preview: Boolean = false,
        action: (File, File) -> T,
    ): T? = probeLock.withLock {
        withContext(Dispatchers.IO) {
            if (!stillCurrent()) return@withContext null
            val directory = if (preview) CountryProbeService.COUNTRY_DIRECTORY else BridgeProbeService.DIRECTORY
            val root = context.getDir(directory, Context.MODE_PRIVATE)
            // Context.getDir can grant group access. Tor refuses Unix sockets there.
            val sockets = privateDirectory(root.resolve("sockets"))
            val socks = File(sockets, Paths.TOR_SOCKS_NAME)
            val control = privateDirectory(root.resolve("data")).resolve("ControlSocket")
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
            val intent = Intent(context, if(preview) CountryProbeService::class.java else BridgeProbeService::class.java)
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
                if (bootstrapped != true || !stillCurrent() || !socks.exists()) return@withContext null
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

        internal fun privateDirectory(dir: File): File {
            if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory)
                throw IOException("Cannot create probe directory")
            java.nio.file.Files.setPosixFilePermissions(
                dir.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")
            )
            return dir
        }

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
