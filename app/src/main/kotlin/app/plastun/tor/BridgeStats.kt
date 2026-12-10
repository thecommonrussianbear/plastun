package app.plastun.tor

import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/**
 * Persistent outcomes of whole bridge batches. Successful Tor bootstrap is the
 * strongest signal: a listening TCP port alone does not mean a bridge works.
 * Damaged statistics are ignored; they must never prevent Tor from starting.
 */
internal class BridgeStats(
    private val file: File,
    private val now: () -> Long = System::currentTimeMillis,
) {
    @Synchronized
    fun prioritize(batches: List<List<Bridge>>, enabled: Boolean): List<List<Bridge>> {
        if (!enabled || batches.size < 2) return batches
        val stats = read()
        return batches.withIndex().sortedWith(
            compareBy<IndexedValue<List<Bridge>>> {
                val item = stats.optJSONObject(key(it.value))
                if (item?.optLong("successes", 0) ?: 0 > 0) 0 else 1
            }.thenBy {
                stats.optJSONObject(key(it.value))?.optLong("failures", 0) ?: 0
            }.thenByDescending {
                stats.optJSONObject(key(it.value))?.optLong("lastSuccess", 0) ?: 0
            }.thenBy { it.index },
        ).map { it.value }
    }

    @Synchronized
    fun record(batch: List<Bridge>, success: Boolean) {
        if (batch.isEmpty()) return
        runCatching {
            val stats = read()
            val id = key(batch)
            val item = stats.optJSONObject(id) ?: JSONObject()
            if (success) {
                item.put("successes", item.optLong("successes") + 1)
                item.put("failures", 0)
                item.put("lastSuccess", now())
            } else {
                item.put("failures", item.optLong("failures") + 1)
            }
            stats.put(id, item)
            file.parentFile?.mkdirs()
            val tmp = File(file.parentFile, "${file.name}.tmp")
            try {
                tmp.writeText(stats.toString(2))
                check(tmp.renameTo(file)) { "cannot replace ${file.name}" }
            } finally {
                tmp.delete()
            }
        }
    }

    private fun read(): JSONObject = runCatching {
        if (file.isFile) JSONObject(file.readText()) else JSONObject()
    }.getOrDefault(JSONObject())

    private fun key(batch: List<Bridge>): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(batch.joinToString("\n") { it.line }.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}
