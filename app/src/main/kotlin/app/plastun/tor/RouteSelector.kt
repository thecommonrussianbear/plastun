package app.plastun.tor

/** All times in milliseconds. Owned by the background measurement coroutine. */
internal class RouteSelector {
    private var baseline: Long? = null
    private var slow = 0
    private var compareAt = 0L
    var due = 0L
        private set

    fun reset(now: Long) {
        baseline = null
        slow = 0
        compareAt = 0
        due = now + 30_000
    }

    fun observe(now: Long, elapsed: Long?): Boolean {
        val ref = baseline
        val bad = elapsed == null || elapsed >= 3000 ||
            (ref != null && elapsed >= ref * 1.6 && elapsed >= ref + 500)
        if (bad) {
            slow++
        } else {
            slow = 0
            val value = checkNotNull(elapsed)
            baseline = if (ref == null) value else (4 * ref + value) / 5
        }
        due = now + if (slow == 1) 30_000 else 120_000
        if (slow < 2 || now < compareAt) return false
        compareAt = now + 300_000
        return true
    }

    fun promoted(now: Long, elapsed: Long) {
        reset(now)
        baseline = elapsed
        due = now + 120_000
        compareAt = now + 900_000
    }

    suspend fun compare(active: Int, sample: suspend (Int) -> Long?): Pair<Int, Long>? {
        val alternatives = (0..2).filter { it != active && sample(it) != null }
        if (alternatives.isEmpty()) return null
        val routes = listOf(active) + alternatives
        val times = routes.associateWith { mutableListOf<Long>() }
        repeat(3) { round ->
            for (i in routes.indices) {
                val id = routes[(round + i) % routes.size]
                times.getValue(id).add(sample(id) ?: Long.MAX_VALUE)
            }
        }
        val medians = times.mapValues { it.value.sorted()[1] }
        val best = alternatives.minBy { medians.getValue(it) }
        val score = medians.getValue(best)
        val old = medians.getValue(active)
        return if (score != Long.MAX_VALUE && score <= old * 0.75 && old - score >= 200)
            best to score else null
    }
}
