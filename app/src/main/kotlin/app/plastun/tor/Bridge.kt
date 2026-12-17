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

        private val ENDPOINT = Regex("""(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:.]+]):([0-9]{1,5})""")
        private val FINGERPRINT = Regex("[0-9a-fA-F]{40}")

        private fun validEndpoint(value: String): Boolean {
            val (host, port) = ENDPOINT.matchEntire(value)?.destructured ?: return false
            if (port.toInt() !in 1..65535) return false
            if (host.startsWith('[')) {
                // URI checks the IPv6 literal without resolving a hostname.
                return runCatching { java.net.URI("tcp://$value").host != null }.getOrDefault(false)
            }
            return host.split('.').all { it.toInt() <= 255 && (it.length == 1 || it.first() != '0') }
        }

        fun parse(raw: String): Bridge? {
            val line = raw.trim().removePrefix("Bridge ").trim()
            if (line.isEmpty() || line.startsWith("#") || line.any { it == '\\' || it.isISOControl() && it != '\t' }) return null
            val transport = line.substringBefore(' ')
            if (transport in PLUGGABLE_TRANSPORTS) {
                val endpoint = line.substringAfter(' ', "").trimStart().substringBefore(' ').substringBefore('\t')
                return if (validEndpoint(endpoint)) Bridge(transport, line) else null
            }
            if (!validEndpoint(transport)) return null
            if (' ' in line && !FINGERPRINT.matches(line.substringAfter(' '))) return null
            return Bridge(VANILLA, line)
        }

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
