package app.plastun.tor

import app.plastun.core.SharedPolicy
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/** Short-lived measurements from checks of individual downloaded bridges. */
internal class BridgeProbeHistory(
    private val file: File,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private data class Sample(val at: Long, val duration: Long, val successes: Int)

    @Synchronized
    fun ranked(profile: String?, bridges: List<Bridge>): List<Bridge> {
        val entries = read().optJSONObject(profile ?: return emptyList())
        return bridges.mapNotNull { bridge ->
            sample(entries, key(bridge))?.takeIf { it.successes > 0 }?.let { bridge to it }
        }.sortedWith(compareByDescending<Pair<Bridge, Sample>> { it.second.successes.coerceAtMost(2) }
            .thenBy { it.second.duration }).map { it.first }
    }

    @Synchronized
    fun available(profile:String?,bridges:List<Bridge>,personal:Boolean=false):List<Bridge>{
        val entries=read().optJSONObject(profile?:return bridges)
        return bridges.filter { bridge ->
            val id=key(bridge)
            val row=sample(entries,id)
            row==null || row.successes>0 || (personal && (entries?.optJSONArray(id)?.optInt(3,1)?:1)<2)
        }
    }

    @Synchronized
    fun next(profile: String, bridges: List<Bridge>): Bridge? {
        val entries = read().optJSONObject(profile)
        return bridges.minByOrNull { sample(entries, key(it))?.at ?: 0 }
    }

    @Synchronized
    fun record(profile: String, bridge: Bridge, duration: Long?) {
        runCatching {
            val data = read()
            // Drop expired and malformed entries, including abandoned network profiles.
            for (name in data.keys().asSequence().toList()) {
                val rows = data.optJSONObject(name)
                if (rows != null) {
                    for (id in rows.keys().asSequence().toList()) {
                        if (sample(rows, id) == null) rows.remove(id)
                    }
                }
                if (rows == null || rows.length() == 0) data.remove(name)
            }
            val entries = data.optJSONObject(profile) ?: JSONObject().also { data.put(profile, it) }
            val id = key(bridge)
            val old = sample(entries, id)
            val successes = if (duration == null) 0 else ((old?.successes ?: 0) + 1).coerceAtMost(3)
            val elapsed = if (old != null && old.successes > 0 && duration != null) {
                (old.duration + duration) / 2
            } else duration ?: 0
            val failures=if(duration!=null)0 else if(old?.successes==0)2 else 1
            entries.put(id, JSONArray().put(now()).put(elapsed).put(successes).put(failures))
            file.parentFile?.mkdirs()
            val temporary = File(file.parentFile, "${file.name}.tmp")
            try {
                temporary.writeText(data.toString())
                Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } finally {
                temporary.delete()
            }
        }
    }

    private fun sample(entries: JSONObject?, key: String): Sample? {
        val row = entries?.optJSONArray(key) ?: return null
        val age = now() - row.optLong(0, 0)
        if (age !in 0 until SharedPolicy.BRIDGE_PROFILE_TIMEOUT * 1000L) return null
        val duration = row.optLong(1, 0)
        val successes = row.optInt(2, 0)
        return Sample(row.optLong(0), duration, successes).takeIf { duration >= 0 && successes in 0..3 }
    }

    private fun read(): JSONObject = runCatching { JSONObject(file.readText()) }.getOrDefault(JSONObject())

    private fun key(bridge: Bridge): String =
        MessageDigest.getInstance("SHA-256").digest(bridge.line.toByteArray()).joinToString("") { "%02x".format(it) }
}
