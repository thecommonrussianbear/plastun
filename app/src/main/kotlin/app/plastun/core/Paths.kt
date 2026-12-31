package app.plastun.core

import android.content.Context
import java.io.File

internal fun elapsed(started: Long) = "${(System.nanoTime() - started) / 1_000_000} мс"

// The native fetcher may embed the full subscription URL in an error message.
// Use the message only to classify it, never to format arbitrary log content.
internal fun updateError(error: Throwable): String {
    val reason = error.message.orEmpty().lowercase()
    return when {
        reason.matches(Regex("http [1-5][0-9]{2}")) -> "HTTP ${reason.takeLast(3)}"
        reason.startsWith("larger than ") -> "ответ превышает допустимый размер"
        error is java.net.SocketTimeoutException || "timeout" in reason || "deadline exceeded" in reason -> "таймаут"
        error is java.net.UnknownHostException || "no such host" in reason -> "ошибка DNS"
        error is javax.net.ssl.SSLException || "tls" in reason || "x509" in reason -> "ошибка TLS"
        error is java.net.ConnectException || "connection refused" in reason -> "отказ в соединении"
        "connection reset" in reason || "eof" in reason -> "соединение прервано"
        "network is unreachable" in reason -> "сеть недоступна"
        error is org.json.JSONException || error is IllegalArgumentException -> "некорректные данные"
        error is java.io.IOException -> "ошибка ввода-вывода"
        else -> "не удалось выполнить операцию"
    }
}

/** File layout shared by the UI process and the :core process. */
class Paths(context: Context) {
    private val files: File = context.filesDir

    /** Runtime resources: starter copies from the APK, later replaced by updates. */
    val resources = File(files, "resources")

    /** sing-box base/working directory. */
    val singBox = File(files, "sing-box")

    /** Private directory for tor's unix sockets (tor requires it to be 0700). */
    val torSockets = File(files, "tor")
    /**
     * tor's SOCKS unix socket. The name must end in ":<digits>": tor-android's
     * TorService parses the port out of "net/listeners/socks" with
     * parseInt(after the last ':') and crashes the process on anything else.
     */
    val torSocks = File(torSockets, TOR_SOCKS_NAME)

    val logs = File(files, "logs")

    /** lyrebird's state (TOR_PT_STATE_LOCATION) and its log. */
    val lyrebirdState = File(files, "lyrebird")

    /** User settings shared by both processes (e.g. resource sources). */
    val settings = File(files, "settings")
    val singBoxLog = File(logs, "sing-box.log")
    val torLog = File(logs, "tor.log")
    val updatesLog = File(logs, "updates.log")
    internal val probeLogs = listOf("BridgeProbe", "CountryProbe").map {
        File(files.parentFile, "app_$it/probe.log")
    }

    /** tor's own log ("Log notice file"), independent of control-port events. */
    val torDaemonLog = File(logs, "tor-daemon.log")

    val tmp: File = context.cacheDir

    fun resource(name: String) = File(resources, name)

    internal fun updateNote(message: String) = LogTail.append(updatesLog, message)

    fun ensure() {
        for (dir in listOf(resources, singBox, torSockets, logs)) {
            dir.mkdirs()
            dir.setReadable(false, false); dir.setReadable(true, true)
            dir.setWritable(false, false); dir.setWritable(true, true)
            dir.setExecutable(false, false); dir.setExecutable(true, true)
        }
    }

    companion object {
        const val TOR_SOCKS_NAME = "s:0"
    }
}
