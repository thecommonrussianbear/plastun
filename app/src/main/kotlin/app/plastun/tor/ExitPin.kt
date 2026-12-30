package app.plastun.tor

import app.plastun.core.SharedPolicy
import app.plastun.core.normalizeExitCountry
import java.io.File
import java.security.SecureRandom
import java.util.Base64
import java.util.Collections

/** Keep the same relay identity across restarts, independently for each country preference. */
internal class ExitPin(folder: File, country: String, private val geoip: File, val fixed: Boolean = SharedPolicy.FIXED_EXIT) {
    private val region = normalizeExitCountry(country)
    private val file = File(folder, "exit-${region.ifEmpty { "any" }}.id")
    @Volatile var current = if (fixed && file.exists()) checked(file.readText().trim()) else PENDING
        private set

    private val retryFile = file.resolveSibling(file.name + ".retry")
    @Volatile var needsCheck = fixed && current != PENDING && retryFile.isFile &&
        retryFile.readText().trim() == current
        private set

    // A failed probe startup (null) is distinct from a completed test with no winners.
    data class Selection(val ids: List<String> = emptyList(), val fallback: Boolean = false)

    fun resolve(candidates: List<String>, measured: List<String>?, compare: Boolean): Selection {
        if (measured == null) {
            if (compare && current != PENDING) return Selection()
            val best = candidates.firstOrNull { it != current } ?: return Selection()
            return Selection(listOf(best), true)
        }
        if (compare && fixed && current != PENDING) {
            if (current in measured) {
                retryFile.delete()
                needsCheck = false
                return Selection(listOf(current))
            }
            return Selection()
        }
        return Selection(measured)
    }

    val configured: String? get() = current.takeIf { fixed || it != PENDING }

    // Waiting for circuit readiness can deadlock with the pending ExitNodes restriction.
    fun canProbe(bootstrap: Int) = if (fixed && current == PENDING) bootstrap >= 50 else (!fixed || needsCheck) && bootstrap >= 100

    fun save(id: String, fallback: Boolean = false) {
        checked(id)
        if (!fixed) {
            current = id
            return
        }
        file.parentFile?.mkdirs()
        val tmp = file.resolveSibling(file.name + ".tmp")
        try {
            if (fallback) retryFile.writeText(id)
            tmp.writeText(id)
            check(tmp.renameTo(file)) { "Не удалось сохранить выход Tor" }
            current = id
            needsCheck = fallback
            if (!fallback) retryFile.delete()
        } finally {
            tmp.delete()
        }
    }

    fun choices(consensus: String, locations:MutableMap<String,String>?=null): List<String> {
        data class Rank(val stable: Boolean, val fast: Boolean, var bandwidth: Long = 0)
        val ranks = mutableMapOf<String, Rank>()
        var eligible: Rank? = null
        val numeric = Regex("[0-9]{1,10}")
        val exits = sortedMapOf<Long, MutableList<String>>()
        var record: List<String>? = null
        for (line in consensus.lineSequence()) {
            if (line.startsWith("r ")) {
                eligible = null
                record = line.split(' ')
            }
            if (line.startsWith("w ") && eligible != null) {
                val fields = line.split(' ')
                val value = fields.firstOrNull { it.startsWith("Bandwidth=") }?.substringAfter('=')
                if ("Unmeasured=1" !in fields && value != null && numeric.matches(value)) {
                    eligible.bandwidth = value.toLong()
                }
                eligible = null
            }
            if (!line.startsWith("s ")) continue
            val row = record ?: continue
            record = null
            val flags = line.split(' ')
            if (row.size < 8 || !flags.containsAll(listOf("Exit", "Running", "Valid")) ||
                "BadExit" in flags || "MiddleOnly" in flags) continue
            val parts = row[row.size - 3].split('.').mapNotNull { it.toIntOrNull() }
            if (parts.size != 4 || parts.any { it !in 0..255 }) continue
            val address = parts.fold(0L) { n, octet -> n * 256 + octet }
            val raw = runCatching { Base64.getDecoder().decode(row[2]) }.getOrNull() ?: continue
            if (raw.size != 20) continue
            val id = buildString {
                for (b in raw) {
                    append(HEX[(b.toInt() and 255) shr 4])
                    append(HEX[b.toInt() and 15])
                }
            }
            if (id != current && id != PENDING) {
                exits.getOrPut(address) { mutableListOf() }.add(id)
                val rank = Rank("Stable" in flags, "Fast" in flags)
                ranks[id] = rank
                eligible = rank
            }
        }
        if (exits.isEmpty()) return emptyList()
        val pool = mutableListOf<String>()
        geoip.useLines { lines ->
            for (line in lines) {
                if (exits.isEmpty()) break
                val start = line.substringBefore(',').toLongOrNull() ?: continue
                val end = line.substringAfter(',').substringBefore(',').toLongOrNull() ?: continue
                while (exits.isNotEmpty() && exits.firstKey() <= end) {
                    val key = exits.firstKey()
                    val ids = exits.remove(key) ?: continue
                    val code = line.substringAfterLast(',').trim().lowercase()
                    if (key >= start && code in SharedPolicy.EXIT_COUNTRY_CODES &&
                        (if (region.isEmpty()) code !in SharedPolicy.DEFAULT_EXCLUDED_EXIT_COUNTRIES else code == region)
                    ) {
                        pool.addAll(ids)
                        if(locations!=null)ids.forEach {locations[it]=code.uppercase()}
                    }
                }
            }
        }
        Collections.shuffle(pool, SecureRandom())
        return pool.sortedWith(compareByDescending<String> { ranks.getValue(it).stable }
            .thenByDescending { ranks.getValue(it).fast }
            .thenByDescending { ranks.getValue(it).bandwidth })
    }

    companion object {
        const val PENDING = "0000000000000000000000000000000000000000"
        private const val HEX = "0123456789ABCDEF"
        fun checked(id: String): String {
            require(id.length == 40 && id.all { it in HEX }) { "Повреждён идентификатор выхода Tor" }
            return id
        }
    }
}

/** Only fully successful triples qualify. Timings use elapsed milliseconds. */
internal data class ExitSample(val id: String, val latency: Long, private val times: List<Long>) {
    init { require(latency > 0 && times.size == 3 && times.all { it > 0 }) }
    val median = times.sorted()[1]
    private val stability = times.min().toDouble() / times.max()

    companion object {
        fun rank(samples: List<ExitSample>, baseline: String?): List<ExitSample> {
            if (samples.isEmpty()) return emptyList()
            val fastest = samples.minOf { it.median }
            val shortest = samples.minOf { it.latency }
            fun score(row: ExitSample) = 40.0 * fastest / row.median + 25.0 * row.stability +
                20.0 * shortest / row.latency + 15.0
            val ranked = samples.sortedByDescending(::score).toMutableList()
            val current = ranked.find { it.id == baseline }
            if (current != null && score(ranked.first()) < score(current) + 5) {
                ranked.remove(current)
                ranked.add(0, current)
            }
            return ranked
        }
    }
}
