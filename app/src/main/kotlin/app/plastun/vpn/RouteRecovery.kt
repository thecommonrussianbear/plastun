package app.plastun.vpn

/** Bridge changes do not end an outage. A successful request or a network change does. */
internal class RouteRecovery {
    private var since: Long? = null
    private var rounds = 0
    val recovering get() = since != null

    fun clear() {
        since = null
        rounds = 0
    }

    fun failed(now: Long, exhausted: Boolean): Boolean {
        val start = since ?: now.also { since = it }
        if (exhausted) rounds++
        return exhausted && rounds >= 3 && now - start >= 180_000L
    }
}
