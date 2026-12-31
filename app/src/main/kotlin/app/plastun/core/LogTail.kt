package app.plastun.core

import java.io.File
import java.io.RandomAccessFile
import java.time.DateTimeException
import java.time.OffsetDateTime
import java.time.Instant
import java.time.LocalDateTime
import java.time.LocalTime
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/** Time limits apply to each log entry, including its continuation lines. */
object LogTail {
    const val INTERVAL_MS = 5 * 60_000L
    internal const val RETENTION_MS = 12 * 60 * 60_000L
    private val singBox = Regex("""^([+-]\d{4}) (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)""")
    private val dated = Regex("""^\d{4}[-/]\d\d[-/]\d\d \d\d:\d\d:\d\d""")
    private val daemon = Regex("""^([A-Z][a-z]{2}) +([0-9]{1,2} \d\d:\d\d:\d\d)""")
    private val torDate = DateTimeFormatter.ofPattern("uuuu MMM d HH:mm:ss", Locale.US)

    // Old Tor controller and VPN checks used just the local clock. Anchor the
    // date to the last write, walking backwards over midnight and New Year.
    private fun timestamp(line: String, anchor: Long, zone: ZoneId): Long? {
        return try {
            if (line.getOrNull(4) == '-' && line.getOrNull(10) == 'T') return OffsetDateTime.parse(line.substringBefore(' ')).toInstant().toEpochMilli()
            singBox.find(line)?.let {
                return LocalDateTime.parse(it.groupValues[2].replace(' ', 'T'))
                    .toInstant(ZoneOffset.of(it.groupValues[1])).toEpochMilli()
            }
            dated.find(line)?.let {
                return LocalDateTime.parse(it.value.replace('/', '-').replace(' ', 'T')).atZone(zone).toInstant().toEpochMilli()
            }
            val ref = Instant.ofEpochMilli(anchor).atZone(zone)
            if (line.getOrNull(2) == ':' && line.getOrNull(5) == ':') {
                val time = LocalTime.parse(line.take(8)).atDate(ref.toLocalDate()).atZone(zone)
                return (if (time > ref.plusMinutes(1)) time.minusDays(1) else time).toInstant().toEpochMilli()
            }
            daemon.find(line)?.let {
                val date = LocalDateTime.parse("${ref.year} ${it.groupValues[1]} ${it.groupValues[2]}", torDate).atZone(zone)
                return (if (date > ref.plusDays(1)) date.minusYears(1) else date).toInstant().toEpochMilli()
            }
            null
        } catch (_: DateTimeException) {
            null
        }
    }

    private fun retained(rows: List<String>, modified: Long, now: Long): List<String> {
        val cutoff = now - RETENTION_MS
        val zone = ZoneId.systemDefault()
        var anchor = modified
        val stamps = LongArray(rows.size)
        for (index in rows.indices.reversed()) {
            timestamp(rows[index], anchor, zone)?.let {
                stamps[index] = it
                anchor = it
            }
        }
        var stamp = modified
        return rows.filterIndexed { index, _ ->
            if (stamps[index] != 0L) stamp = stamps[index]
            stamp >= cutoff
        }
    }

    /** Keep O_APPEND handles valid. Defer compaction if a native writer is still appending. */
    @Synchronized
    fun trim(file: File, maxBytes: Long = 1024 * 1024, keepBytes: Int = 256 * 1024,
             now: Long = System.currentTimeMillis(), idleMs: Long = 0): Boolean {
        if (!file.isFile || file.length() == 0L) return false
        if (idleMs > 0 && file.lastModified() > now - idleMs) return false
        RandomAccessFile(file, "rw").use { raf ->
            val lock = raf.channel.tryLock() ?: return false
            lock.use {
                val length = raf.length()
                val modified = file.lastModified()
                if (idleMs > 0 && modified > now - idleMs) return false
                val start = if (length > maxBytes) (length - keepBytes).coerceAtLeast(0) else 0
                val buffer = ByteArray((length - start).toInt())
                raf.seek(start)
                raf.readFully(buffer)
                val first = if (start > 0) buffer.indexOf('\n'.code.toByte()) + 1 else 0
                val text = String(buffer, first, buffer.size - first, Charsets.UTF_8)
                val rows = text.split('\n')
                val kept = retained(rows, modified, now)
                if (start == 0L && rows.size == kept.size) return false
                val bytes = kept.joinToString("\n").toByteArray()
                if (raf.length() != length || file.lastModified() != modified) return false
                raf.seek(0)
                raf.write(bytes)
                raf.setLength(bytes.size.toLong())
                return true
            }
        }
    }

    /** UI and VPN run in separate processes. Protect appends and trims with the same file lock. */
    @Synchronized
    internal fun append(file: File, message: String) {
        runCatching {
            file.parentFile?.mkdirs()
            RandomAccessFile(file, "rw").use { raf ->
                raf.channel.lock().use {
                    raf.seek(raf.length())
                    raf.write(("${OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)} $message\n").toByteArray())
                }
            }
        }
    }

    internal fun cleanup(paths: Paths, now: Long = System.currentTimeMillis()) {
        val profiles = File(paths.singBox, "profiles")
        val owned = listOf(paths.torLog, paths.singBoxLog, paths.torDaemonLog, paths.updatesLog,
            paths.lyrebirdState.resolve("lyrebird.log"), paths.tmp.resolve("preview-transport/lyrebird.log")) +
            paths.probeLogs
        for (base in owned) {
            for (file in listOf(base, File(base.path + ".1"))) runCatching { trim(file, now = now) }
        }
        // Go prunes active profiles itself. If it stops (e.g. in Tor mode),
        // remove expired rows even from partially fresh files and rotations.
        for (name in listOf("switches.log", "vpn-checks.log", "updates.log")) {
            for (suffix in listOf("", ".1")) {
                val file = profiles.resolve(name + suffix)
                runCatching { trim(file, now = now, idleMs = INTERVAL_MS) }
            }
        }
    }

    fun updates(paths: Paths, maxLines: Int, now: Long = System.currentTimeMillis()): List<String> {
        val zone = ZoneId.systemDefault()
        val display = DateTimeFormatter.ofPattern("dd.MM HH:mm:ss", Locale.ROOT).withZone(zone)
        val files = listOf(paths.updatesLog, paths.singBox.resolve("profiles/updates.log"))
        return files.flatMap { base ->
            listOf(File(base.path + ".1"), base).flatMap { file ->
                runCatching { lines(file, maxLines, now = now) }.getOrDefault(emptyList())
            }
        }.mapNotNull { line ->
            timestamp(line, now, zone)?.let { it to line.substringAfter(' ') }
        }.sortedBy { it.first }.takeLast(maxLines).map { (stamp, message) ->
            "${display.format(Instant.ofEpochMilli(stamp))} $message"
        }
    }

    /** Only update entries, with a size ceiling for Android clipboard transactions. */
    fun updateReport(paths: Paths, now: Long = System.currentTimeMillis()): String {
        val report = updates(paths, 1_500, now).joinToString("\n")
        return if (report.length <= 160_000) report else report.takeLast(160_000).substringAfter('\n')
    }

    internal const val VPN_ENDPOINT = " | сервер="

    /** Both generations are bounded by the native writer. Keep endpoints local to the viewer. */
    internal fun vpnChecks(profiles: File, now: Long = System.currentTimeMillis()): List<String> =
        listOf("vpn-checks.log.1", "vpn-checks.log").flatMap { name ->
            runCatching { lines(profiles.resolve(name), 5_000, now = now) }.getOrDefault(emptyList())
        }.filter { it.isNotBlank() }

    internal fun matchingChecks(rows: List<String>, filter: String): List<String> {
        val query = filter.trim()
        return if (query.isEmpty()) rows else rows.filter { it.contains(query, ignoreCase = true) }
    }

    /** The native log adds the address, port and resolved IP after the final delimiter. */
    internal fun safeCheckRows(matches: List<String>): List<String> =
        matches.takeLast(50).map { it.substringBefore(VPN_ENDPOINT).take(6_000) }

    fun lines(file: File, maxLines: Int, maxBytes: Int = 256 * 1024,
              now: Long = System.currentTimeMillis()): List<String> {
        if (!file.isFile) return emptyList()
        RandomAccessFile(file, "r").use { raf ->
            val length = raf.length()
            val start = (length - maxBytes).coerceAtLeast(0)
            val buffer = ByteArray((length - start).toInt())
            raf.seek(start)
            raf.readFully(buffer)
            var lines = String(buffer).split('\n')
            if (start > 0) lines = lines.drop(1)
            if (lines.lastOrNull()?.isEmpty() == true) lines = lines.dropLast(1)
            return retained(lines.takeLast(maxLines), file.lastModified(), now)
        }
    }
}
