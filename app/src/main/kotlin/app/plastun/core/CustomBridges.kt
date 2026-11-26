package app.plastun.core

import app.plastun.tor.Bridge
import java.io.File

/**
 * Bridges the user pasted by hand (from @GetBridgesBot, bridges.torproject.org,
 * friends). Tried before the downloaded ones; with [Options.customBridgesOnly]
 * they are the only ones. Kept as the text the user typed, in files/settings.
 */
class CustomBridges(settingsDir: File) {
    constructor(paths: Paths) : this(paths.settings)

    private val file = File(settingsDir, "bridges.txt")

    fun text(): String = runCatching { file.readText() }.getOrDefault("")

    fun bridges(): List<Bridge> = parse(text()).bridges

    /** Saves the text and returns what was recognized in it. */
    fun save(text: String): Parsed {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, "${file.name}.tmp")
        try {
            tmp.writeText(text.trim().let { if (it.isEmpty()) "" else "$it\n" })
            if (!tmp.renameTo(file)) throw java.io.IOException("cannot save custom bridges")
        } finally {
            tmp.delete()
        }
        return parse(text)
    }

    data class Parsed(val bridges: List<Bridge>, val rejected: List<String>)

    companion object {
        /**
         * Accepts "Bridge obfs4 …", "obfs4 …", "webtunnel …", "snowflake …",
         * plain "IP:port fingerprint" lines; blank lines and "#" comments are
         * skipped, anything else is reported back as not recognized.
         */
        fun parse(text: String): Parsed {
            val bridges = mutableListOf<Bridge>()
            val rejected = mutableListOf<String>()
            for (raw in text.lineSequence()) {
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#")) continue
                val bridge = Bridge.parse(line)
                if (bridge != null) bridges += bridge else rejected += line
            }
            return Parsed(bridges.distinct(), rejected)
        }
    }
}
