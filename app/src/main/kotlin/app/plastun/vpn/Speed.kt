package app.plastun.vpn

/** Formats speeds in bytes per second using localized unit labels. */
fun formatSpeed(bytesPerSecond: Double): String {
    val b = bytesPerSecond.coerceAtLeast(0.0)
    return when {
        b < 1024 -> "${b.toLong()} Б/с"
        b < 1024 * 1024 -> "${(b / 1024).toLong()} КБ/с"
        else -> String.format(java.util.Locale.ROOT, "%.1f МБ/с", b / (1024 * 1024))
    }
}
