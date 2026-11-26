package app.plastun.tor

import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Runs lyrebird (obfs4, webtunnel, snowflake, meek) as a separate process,
 * speaking the pluggable-transport protocol to it ourselves.
 *
 * tor from tor-android runs inside the app process and cannot launch managed
 * transports reliably: on a Pixel it hit an internal assertion right after
 * start and aborted the whole process. So tor gets ready SOCKS addresses
 * instead ("ClientTransportPlugin obfs4 socks5 127.0.0.1:PORT").
 *
 * Those listeners accept only connections that carry valid bridge arguments
 * (cert etc.); lyrebird exits when our process dies (TOR_PT_EXIT_ON_STDIN_CLOSE).
 */
class Lyrebird(
    private val executable: File,
    private val stateDir: File,
    private val log: (String) -> Unit,
) {
    private var process: Process? = null

    /**
     * Starts lyrebird and returns transport → "127.0.0.1:port". Blocks until
     * lyrebird has reported its transports (up to 20 s).
     * [proxy]: upstream SOCKS5 URL for bridge connections (anti-DPI, white lists), or null for direct.
     */
    fun start(proxy: String? = null, transports: List<String> = Bridge.PLUGGABLE_TRANSPORTS): Map<String, String> {
        stateDir.mkdirs()
        val pb = ProcessBuilder(executable.absolutePath, "-enableLogging", "-logLevel", "INFO")
            .directory(stateDir)
            .redirectErrorStream(true)
        pb.environment().apply {
            put("TOR_PT_MANAGED_TRANSPORT_VER", "1")
            put("TOR_PT_STATE_LOCATION", stateDir.absolutePath)
            put("TOR_PT_CLIENT_TRANSPORTS", transports.joinToString(","))
            put("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
            if (proxy != null) put("TOR_PT_PROXY", proxy)
        }
        val p = pb.start()
        process = p

        val methods = LinkedHashMap<String, String>()
        val reader = p.inputStream.bufferedReader()
        // readLine() blocks; if lyrebird says nothing, kill it so the read ends.
        val done = java.util.concurrent.atomic.AtomicBoolean(false)
        Thread({
            Thread.sleep(20_000)
            if (!done.get()) p.destroy()
        }, "lyrebird-start-timeout").apply { isDaemon = true }.start()
        while (true) {
            val line = reader.readLine()
                ?: error("lyrebird завершился или не ответил: код ${runCatching { p.exitValue() }.getOrNull()}")
            val safeLine = redactProxyCredentials(line)
            log("lyrebird: $safeLine")
            val parts = line.split(' ')
            when (parts[0]) {
                "CMETHOD" -> if (parts.size >= 4 && parts[2] == "socks5") methods[parts[1]] = parts[3]
                "CMETHODS" -> break // "CMETHODS DONE"
                "VERSION-ERROR", "ENV-ERROR", "PROXY-ERROR" -> error("lyrebird: $safeLine")
            }
        }
        done.set(true)
        check(methods.isNotEmpty()) { "lyrebird не открыл ни одного транспорта" }
        // Keep draining its output so it never blocks on a full pipe.
        Thread({
            runCatching { reader.forEachLine { log("lyrebird: ${redactProxyCredentials(it)}") } }
        }, "lyrebird-output").apply { isDaemon = true }.start()
        return methods
    }

    fun stop() {
        process?.let { p ->
            runCatching { p.outputStream.close() }
            if (!p.waitFor(2, TimeUnit.SECONDS)) p.destroy()
        }
        process = null
    }
}

private val PROXY_CREDENTIALS = Regex("socks5://[^@ ]+@")

internal fun redactProxyCredentials(line: String): String =
    line.replace(PROXY_CREDENTIALS, "socks5://***@")
