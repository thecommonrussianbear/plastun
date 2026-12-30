package app.plastun.tor

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.IBinder
import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import net.freehaven.tor.control.TorControlConnection
import org.torproject.jni.TorService
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class TorState(
    val running: Boolean = false,
    val bootstrap: Int = 0,
    val summary: String = "",
    /** elapsedRealtime of the last bootstrap progress (or of the last bridge change). */
    val lastProgressAt: Long = 0,
) {
    val ready: Boolean get() = running && bootstrap >= 100
}

/**
 * Runs tor through tor-android's TorService (tor inside this process) and
 * talks to it over its own control connection on tor's control unix socket.
 *
 * TorService's own control connection is not used: it is published before it
 * is authenticated, and sharing it with TorService's thread can hang both.
 * Every control call has a timeout, so a stuck tor never blocks the VPN.
 */
class TorController(private val context: Context, private val logFile: File) {
    private val _state = MutableStateFlow(TorState())
    val state: StateFlow<TorState> = _state.asStateFlow()

    private var connection: ServiceConnection? = null
    private var socket: LocalSocket? = null

    @Volatile
    private var control: TorControlConnection? = null
    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.ROOT)

    suspend fun start(torrc: String, bridges: List<Bridge>) {
        // The log is cleared by CoreService at the very start of a connection.
        require(bridges.isNotEmpty()) { "No Tor bridges available" }
        log("start, bridges: ${describe(bridges)}")
        TorService.getTorrc(context).writeText(torrc)
        val socketFile = controlSocketFile()
        socketFile.delete()

        val bound = CompletableDeferred<Unit>()
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                bound.complete(Unit)
            }

            override fun onServiceDisconnected(name: ComponentName) {
                log("TorService disconnected")
                _state.update { it.copy(running = false) }
            }
        }
        connection = conn
        check(context.bindService(Intent(context, TorService::class.java), conn, Context.BIND_AUTO_CREATE)) {
            "cannot bind TorService"
        }
        withTimeout(30_000) { bound.await() }
        log("TorService started, waiting for the control socket")

        withTimeout(90_000) { while (!socketFile.exists()) delay(200) }
        val ctl = connectControl(socketFile)
        control = ctl
        log("control connection ready")
        _state.value = TorState(running = true, summary = "tor запущен", lastProgressAt = SystemClock.elapsedRealtime())
        ctl.addRawEventListener { type, message -> onEvent(type, message) }
        call("SETEVENTS") { it.setEvents(EVENTS) }
        pollBootstrap()
    }

    private suspend fun connectControl(file: File): TorControlConnection = withContext(Dispatchers.IO) {
        var last: Throwable? = null
        repeat(30) {
            val sock = LocalSocket()
            try {
                sock.connect(LocalSocketAddress(file.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
                sock.soTimeout = 0
                val c = TorControlConnection(sock.inputStream, sock.outputStream)
                c.launchThread(true)
                // TorService runs tor with CookieAuthentication 0 on a private socket: null auth.
                withTimeout(10_000) { runInterruptible { c.authenticate(ByteArray(0)) } }
                socket = sock
                return@withContext c
            } catch (e: Throwable) {
                currentCoroutineContext().ensureActive()
                last = e
                runCatching { sock.close() }
                delay(500)
            }
        }
        throw IllegalStateException("нет связи с tor: $last")
    }

    fun stop() {
        log("stop")
        control = null
        socket?.let { runCatching { it.close() } }
        socket = null
        connection?.let { runCatching { context.unbindService(it) } }
        connection = null
        context.stopService(Intent(context, TorService::class.java))
        _state.value = TorState()
    }

    /** Returns whether tor accepted the new bridges. */
    suspend fun setBridges(bridges: List<Bridge>): Boolean {
        if (bridges.isEmpty() || bridges.any { it.line.isBlank() || it.line.trimStart().startsWith("#") }) return false
        log("switching bridges: ${describe(bridges)}")
        val applied = call("SETCONF Bridge") {
            it.setConf(listOf("UseBridges 1") + bridges.map { b -> "Bridge ${b.line}" })
            true
        } ?: false
        _state.update { it.copy(lastProgressAt = SystemClock.elapsedRealtime()) }
        return applied
    }

    /** Asks Tor to build new circuits; it does not guarantee a different exit or IP. */
    suspend fun newIdentity(): Boolean = call("SIGNAL NEWNYM") {
        it.signal("NEWNYM")
        true
    } ?: false

    internal suspend fun exitConsensus(): String = call("GETINFO ns/all") { it.getInfo("ns/all") }.orEmpty()

    internal suspend fun pinExit(id: String): Boolean = call("SETCONF ExitNodes") {
        it.setConf(listOf("ExitNodes \$" + ExitPin.checked(id)))
        it.signal("NEWNYM")
        true
    } ?: false

    internal suspend fun exitCountry(ip: String): String? =
        call("GETINFO exit country") { it.getInfo("ip-to-country/$ip") }

    /** Asks tor for its bootstrap phase directly, in case events were missed. */
    suspend fun pollBootstrap() {
        call("GETINFO status/bootstrap-phase") { it.getInfo("status/bootstrap-phase") }?.let { parseBootstrap(it) }
    }

    /** Records a failure of the surrounding start sequence in tor's log. */
    fun logError(message: String) = log("ERROR $message")

    /** Records a step of the surrounding start/stop sequence in tor's log. */
    fun note(message: String) = log(message)

    /** A control command with a timeout; failures are logged and return null. */
    private suspend fun <T> call(name: String, block: (TorControlConnection) -> T): T? {
        val ctl = control ?: return null
        return try {
            withTimeout(10_000) { runInterruptible(Dispatchers.IO) { block(ctl) } }
        } catch (e: Throwable) {
            // Command timeouts return null; cancellation of the VPN must still unwind immediately.
            currentCoroutineContext().ensureActive()
            log("$name failed: $e")
            null
        }
    }

    private fun controlSocketFile(): File {
        val method = TorService::class.java.getDeclaredMethod("getControlSocket", Context::class.java)
        method.isAccessible = true
        return method.invoke(null, context) as File
    }

    private fun onEvent(type: String, message: String) {
        when (type) {
            "STATUS_CLIENT" -> parseBootstrap(message)
            "WARN", "ERR" -> Log.w(TAG, message)
        }
        if (type != "STATUS_CLIENT" || message.contains("BOOTSTRAP")) log("$type $message")
    }

    private fun parseBootstrap(message: String) {
        if (!message.contains("BOOTSTRAP")) return
        val progress = PROGRESS.find(message)?.groupValues?.get(1)?.toIntOrNull() ?: return
        val summary = SUMMARY.find(message)?.groupValues?.get(1).orEmpty()
        _state.update {
            it.copy(
                bootstrap = progress,
                summary = summary,
                lastProgressAt = if (progress > it.bootstrap) SystemClock.elapsedRealtime() else it.lastProgressAt,
            )
        }
    }

    /** Trims this log (see [app.plastun.core.LogTail.trim]) without racing our own writes. */
    @Synchronized
    fun trimLog(): Boolean = app.plastun.core.LogTail.trim(logFile)

    @Synchronized
    private fun log(line: String) {
        runCatching { logFile.appendText("${timeFormat.format(Date())} $line\n") }
    }

    private fun describe(bridges: List<Bridge>) =
        bridges.groupingBy { it.transport }.eachCount().entries.joinToString { "${it.key}×${it.value}" }

    internal companion object {
        private const val TAG = "TorController"

        /** Must be names jtorctl knows (TorControlCommands.EVENT_NAMES), or setEvents throws. */
        val EVENTS = listOf("STATUS_CLIENT", "NOTICE", "WARN", "ERR", "TRANSPORT_LAUNCHED")
        private val PROGRESS = Regex("PROGRESS=(\\d+)")
        private val SUMMARY = Regex("SUMMARY=\"([^\"]*)\"")
    }
}
