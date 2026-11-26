package app.plastun.tor

/**
 * One tor bridge line:
 *  - "obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0"
 *  - "webtunnel [2001:db8::1]:443 FINGERPRINT url=https://... ver=0.0.1"
 *  - "1.2.3.4:443 FINGERPRINT" (vanilla: plain tor protocol, no transport)
 */
data class Bridge(val transport: String, val line: String) {
    val isVanilla: Boolean get() = transport == VANILLA

    companion object {
        const val VANILLA = "vanilla"

        /** Transports lyrebird provides. */
        val PLUGGABLE_TRANSPORTS = listOf("obfs4", "webtunnel", "snowflake", "meek_lite")

        private val VANILLA_LINE =
            Regex("""^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+]):\d{1,5}( [0-9A-Fa-f]{40})?$""")

        /** Parses one line; returns null for comments, blanks and unsupported transports. */
        fun parse(raw: String): Bridge? {
            val line = raw.trim().removePrefix("Bridge ").trim()
            if (line.isEmpty() || line.startsWith("#")) return null
            if (VANILLA_LINE.matches(line)) return Bridge(VANILLA, line)
            val transport = line.substringBefore(' ')
            return if (transport in PLUGGABLE_TRANSPORTS && line.contains(' ')) Bridge(transport, line) else null
        }

        /** Parses a list, keeping its order (sources list the best bridges first). */
        fun parseAll(text: String): List<Bridge> = text.lineSequence().mapNotNull(::parse).distinct().toList()
    }
}

object BridgeSelector {
    /**
     * Splits the bridges into sets that tor tries one at a time. The order of
     * the source is kept: igareck's TOP100 list is ranked by tests from Russia.
     * Tor connects to every bridge of a set, so a set is kept small.
     */
    fun batches(all: List<Bridge>, size: Int = 12): List<List<Bridge>> =
        all.distinct().chunked(size).filter { it.isNotEmpty() }
}
