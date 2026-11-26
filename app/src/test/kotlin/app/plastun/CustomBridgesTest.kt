package app.plastun

import app.plastun.core.CustomBridges
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import java.io.IOException
import java.nio.file.Files

class CustomBridgesTest {
    private val obfs4 = "obfs4 1.2.3.4:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0"
    private val webtunnel = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://e.example/x ver=0.0.1"

    @Test
    fun `bot output with Bridge prefix, comments and junk`() {
        val text = "# from the bot\nBridge $obfs4\n\n  $webtunnel  \n5.6.7.8:9001 0123456789ABCDEF0123456789ABCDEF01234567\nпривет\nBridge $obfs4\n"
        val parsed = CustomBridges.parse(text)
        assertEquals(listOf("obfs4", "webtunnel", "vanilla"), parsed.bridges.map { it.transport })
        assertEquals(listOf("привет"), parsed.rejected)
    }

    @Test
    fun `saved text is read back`() {
        val dir = Files.createTempDirectory("bridges").toFile()
        val store = CustomBridges(dir)
        assertEquals(1, store.save("  $obfs4\n").bridges.size)
        assertEquals(obfs4, store.bridges().single().line)
        assertEquals(0, store.save("").bridges.size)
        assertEquals(emptyList<Any>(), store.bridges())
    }

    @Test
    fun `failed replacement removes the temporary file`() {
        val dir = Files.createTempDirectory("bridges").toFile()
        check(File(dir, "bridges.txt").mkdir())
        val store = CustomBridges(dir)

        assertThrows(IOException::class.java) { store.save(obfs4) }
        assertFalse(File(dir, "bridges.txt.tmp").exists())
    }
}
