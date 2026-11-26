package app.plastun

import app.plastun.core.LogTail
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class LogTailTest {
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
