package app.plastun.tor

import java.net.InetAddress
import java.util.Locale
import kotlinx.coroutines.delay
import org.json.JSONObject

/** Manual rotation history lives in the VPN process. */
internal class ExitRotation {
    private val recent = linkedSetOf<String>()

    private fun remember(ip: String) {
        recent.remove(ip)
        recent.add(ip)
        if (recent.size > 10) recent.remove(recent.first())
    }

    suspend fun rotate(
        read: suspend () -> String?,
        signal: suspend () -> Boolean,
        country: suspend (String) -> String?,
        report: (String) -> Unit,
        pause: suspend () -> Unit = { delay(11_000) },
        fixedAttempts: Int? = null,
    ): String {
        report("Проверяем исходный IP Tor…")
        val before = read()
        before?.let { remember(it) }
        val limit = fixedAttempts ?: 5
        for (attempt in 1..limit) {
            report("${before ?: "IP неизвестен"} · смена выхода $attempt/$limit…")
            if (!signal()) return "Tor не принял запрос. Смена IP не подтверждена."
            pause()
            val current = read()
            if (current != null && current != before && (current !in recent || attempt == limit)) {
                remember(current)
                if (before == null) return "Выход Tor · $current (${countryName(country(current))}) · старый IP неизвестен"
                return "IP изменён · $before → $current (${countryName(country(current))}) · $attempt/$limit"
            }
            if (attempt == limit && current != null && current == before) {
                return "IP прежний · $before (${countryName(country(before))}) · $limit/$limit"
            }
        }
        if (fixedAttempts != null) return "IP не подтверждён. Нода закреплена, можно сменить ещё раз."
        return "Не удалось проверить новый IP Tor · 5/5"
    }

    companion object {
        const val URL = "https://check.torproject.org/api/ip"

        fun parse(body: ByteArray): String? = runCatching {
            val json = JSONObject(String(body, Charsets.UTF_8))
            if (json.opt("IsTor") != true) return null
            val ip = json.opt("IP") as? String ?: return null
            // Accept numeric literals only. Never resolve a server-supplied name.
            if (':' in ip) {
                if (!Regex("[a-fA-F0-9:.]{2,45}").matches(ip)) return null
            } else if (!Regex("""[0-9]{1,3}(\.[0-9]{1,3}){3}""").matches(ip) ||
                ip.split('.').any { it.toInt() > 255 || it.length > 1 && it.startsWith('0') }
            ) return null
            InetAddress.getByName(ip).hostAddress
        }.getOrNull()

        fun countryName(value: String?): String {
            val code = value?.trim()?.uppercase(Locale.ROOT)
            if (code == null || code !in Locale.getISOCountries()) return "страна неизвестна"
            return Locale.Builder().setRegion(code).build().getDisplayCountry(Locale.forLanguageTag("ru"))
        }
    }
}

/** Schedule read-only observations separately from manual rotation and bridge health. */
internal class ExitDisplay {
    private var next = 0L
    private var revision = 0L
    private var active = false

    @Synchronized fun invalidate() {
        revision++
        next = 0
    }

    @Synchronized fun begin(now: Long): Long? {
        if (active || now < next) return null
        active = true
        return revision
    }

    @Synchronized fun complete(ticket: Long, now: Long, ip: String?, country: String?): String? {
        active = false
        if (ticket != revision) return null
        next = now + if (ip == null || country == null) 60_000L else 300_000L
        if (ip == null) return "IP и страна неизвестны"
        val code = country?.trim()?.uppercase(Locale.ROOT)?.takeIf { it in Locale.getISOCountries() }
        return "$ip · ${code ?: "—"}"
    }
}
