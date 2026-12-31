package app.plastun

import app.plastun.core.LogTail
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneId

class LogTailTest {
    @Test
    fun `VPN viewer searches both generations and copies the last fifty matches without endpoints`() {
        val now = Instant.parse("2026-12-31T12:00:00Z").toEpochMilli()
        val profiles = java.nio.file.Files.createTempDirectory("vpn-checks").toFile()
        try {
            assertTrue(LogTail.vpnChecks(profiles, now).isEmpty())
            fun row(i: Int) = "2026-12-31T10:00:00Z #1 ID-$i vless | TLS таймаут"
            fun local(i: Int) = row(i) + " | сервер=Private.Example:443 → 192.0.2.1\n"
            profiles.resolve("vpn-checks.log.1").writeText(
                "2026-12-30T23:59:59Z expired | сервер=old.example:443\n" +
                    (1..40).joinToString("") { local(it) }
            )
            profiles.resolve("vpn-checks.log").writeText(
                (41..55).joinToString("") { local(it) } + "2026-12-31T11:00:00Z #1 other | сервер=[2001:db8::1]:443\n"
            )
            val rows = LogTail.vpnChecks(profiles, now)
            assertEquals(56, rows.size)
            assertEquals(rows, LogTail.matchingChecks(rows, "  "))
            assertTrue(LogTail.matchingChecks(rows, "no match").isEmpty())
            assertEquals(listOf(local(12).trimEnd()), LogTail.matchingChecks(rows, " id-12 "))
            val matched = LogTail.matchingChecks(rows, "private.example")
            assertEquals(55, matched.size)
            assertEquals(matched, LogTail.matchingChecks(rows, "ТАЙМАУТ"))
            assertEquals((6..55).map { row(it) }, LogTail.safeCheckRows(matched))
            assertEquals("2026-12-31T11:00:00Z #1 other", LogTail.safeCheckRows(rows).last())
            assertEquals(listOf(row(1)), LogTail.safeCheckRows(listOf(row(1))))
        } finally {
            profiles.deleteRecursively()
        }
    }

    @Test
    fun `twelve hours includes the boundary and preserves an open append stream`() {
        val now = Instant.parse("2026-12-31T12:00:00Z").toEpochMilli()
        val f = File.createTempFile("log", ".txt")
        val boundary = "+0300 2026-12-31 03:00:00 boundary"
        val fresh = "2026-12-31T11:00:00+03:00 fresh"
        val new = "2026-12-31T12:00:00Z new"
        f.writeText("2026-12-30T23:59:59Z old\nold traceback\n$boundary\n$fresh\n")
        assertEquals(listOf(boundary, fresh), LogTail.lines(f, 10, now = now))
        FileOutputStream(f, true).use {
            assertTrue(LogTail.trim(f, now = now))
            it.write("$new\n".toByteArray())
        }
        assertEquals(listOf(boundary, fresh, new), f.readLines())
    }

    @Test
    fun `legacy timestamps cross midnight and New Year and undated files use mtime`() {
        val now = LocalDateTime.of(2027, 1, 1, 1, 0).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli()
        val f = File.createTempFile("log", ".txt")
        f.writeText("11:00:00 old\nDec 31 22:59:59.000 kept\n00:10:00 latest\n")
        assertTrue(f.setLastModified(now))
        assertTrue(LogTail.trim(f, now = now))
        assertEquals(listOf("Dec 31 22:59:59.000 kept", "00:10:00 latest"), f.readLines())
        f.writeText("undated\n")
        assertTrue(f.setLastModified(now - 13 * 3600_000L))
        assertTrue(LogTail.trim(f, now = now))
        assertEquals(0L, f.length())
    }

    @Test
    fun `last lines, also when only the end is read`() {
        val f = File.createTempFile("log", ".txt")
        f.writeText((1..1000).joinToString("") { "line $it\n" })
        assertEquals(listOf("line 999", "line 1000"), LogTail.lines(f, 2))
        // 100 bytes from the end: the cut first line is dropped.
        val end = LogTail.lines(f, 100, maxBytes = 100)
        assertEquals("line 1000", end.last())
        assertEquals(true, end.all { it.startsWith("line ") })
        assertEquals(emptyList<String>(), LogTail.lines(File(f.path + ".none"), 5))
    }

    @Test
    fun `trim keeps the last whole lines and leaves small files alone`() {
        val f = File.createTempFile("log", ".txt")
        f.writeText((1..1000).joinToString("") { "line $it\n" })
        val size = f.length()
        assertEquals(false, LogTail.trim(f, maxBytes = size))
        assertEquals(size, f.length())
        assertEquals(true, LogTail.trim(f, maxBytes = 1000, keepBytes = 100))
        val lines = f.readLines()
        assertEquals("line 1000", lines.last())
        assertEquals(true, f.length() <= 100 && lines.all { it.startsWith("line ") })
        // Appending afterwards continues the trimmed file.
        f.appendText("line 1001\n")
        assertEquals("line 1001", f.readLines().last())
    }
}
