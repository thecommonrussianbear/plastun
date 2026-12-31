package app.plastun.core

import java.io.File
import java.security.MessageDigest

/** Only changes that affect a preview may cancel its running sweep. */
internal class PreviewRevisions(settings: File) {
    data class Vpn(val country: String, val profiles: String)
    data class Tor(val vpn: Vpn, val customOnly: Boolean, val bridges: String)
    data class Keys(val vpn: Vpn, val tor: Tor?)

    private val options = Options(settings)
    private val profiles = ContentKey(File(settings, "profiles.json"))
    private val bridges = ContentKey(File(settings, "bridges.txt"))

    // Never start a direct preview using fallback values for unreadable policy.
    fun read(): Keys? = runCatching {
        val snapshot = options.snapshot()
        if (snapshot.strictPrivacy) return null
        val vpn = Vpn(snapshot.exitCountry, profiles.read())
        val tor = if (snapshot.whitelistMode) null else Tor(vpn, snapshot.customBridgesOnly, bridges.read())
        Keys(vpn, tor)
    }.getOrNull()

    /** Rewriting the same list must not restart the scan. A large imported
     * list is streamed only when its file metadata changes. */
    private class ContentKey(private val file: File) {
        private var stamp: Pair<Long, Long>? = null
        private var key = ""

        fun read(): String {
            val current = file.lastModified() to file.length()
            if (stamp != current) {
                val hash = MessageDigest.getInstance("SHA-256")
                if (file.exists()) file.inputStream().buffered().use { input ->
                    val buf = ByteArray(DEFAULT_BUFFER_SIZE)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        hash.update(buf, 0, n)
                    }
                }
                key = java.util.Base64.getEncoder().encodeToString(hash.digest())
                stamp = current
            }
            return key
        }
    }
}
