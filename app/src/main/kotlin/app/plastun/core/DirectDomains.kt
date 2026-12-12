package app.plastun.core

import java.net.IDN
import java.util.Locale

internal object DirectDomains {
    fun normalize(domains: List<String>): List<String> = domains.map { input ->
        val domain = try {
            IDN.toASCII(input.trim(), IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT).removeSuffix(".")
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Некорректный домен: ${input.take(80)}")
        }
        val labels = domain.split('.')
        require(domain.length <= 253 && labels.size >= 2 && labels.last().any { it in 'a'..'z' } &&
            labels.all { LABEL.matches(it) }
        ) { "Некорректный домен: ${input.take(80)}" }
        domain
    }.distinct()

    private val LABEL = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
}
