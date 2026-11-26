package app.plastun

import android.content.ContextWrapper
import app.plastun.core.Paths
import app.plastun.core.ResourceUpdater
import app.plastun.core.SourceSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class SourceSettingsTest {
    @get:Rule val directory = TemporaryFolder()

    @Test
    fun `one URL per line, blank lines and spaces ignored`() {
        val text = "https://a/top.txt\n  https://a/wt.txt  \n\nhttps://b/top.txt\n"
        assertEquals(listOf("https://a/top.txt", "https://a/wt.txt", "https://b/top.txt"), SourceSettings.parse(text))
    }

    @Test
    fun `blank text means defaults`() {
        assertEquals(emptyList<String>(), SourceSettings.parse("  \n \n"))
    }

    @Test
    fun `damaged sources are preserved and are not replaced by update defaults`() {
        val files = directory.newFolder()
        val paths = paths(files)
        val file = File(paths.settings, "sources.json").apply {
            parentFile?.mkdirs()
            writeText("{ damaged")
        }
        val settings = SourceSettings(paths)

        assertTrue(settings.text("bridges.txt").isNotEmpty()) // Display fallback only.
        assertThrows(IOException::class.java) { settings.urlsForUpdate("bridges.txt") }
        assertEquals("Не удалось сохранить источники", settings.save("bridges.txt", "https://example.org/list"))
        assertEquals("{ damaged", file.readText())
    }

    @Test
    fun `damaged resource state is preserved before any download`() {
        val files = directory.newFolder()
        val paths = paths(files)
        val file = File(paths.resources, "state.json").apply {
            parentFile?.mkdirs()
            writeText("{ damaged")
        }
        val updater = ResourceUpdater(paths, log = {}, torSocks = { null })

        assertEquals(0, updater.readState().length())
        assertThrows(IOException::class.java) { updater.updateDue() }
        assertEquals("{ damaged", file.readText())
    }

    @Test
    fun `wrong source entry types are preserved and rejected`() {
        val files = directory.newFolder()
        val paths = paths(files)
        val original = """{"bridges.txt":[42]}"""
        val file = File(paths.settings, "sources.json").apply {
            parentFile?.mkdirs()
            writeText(original)
        }
        val settings = SourceSettings(paths)

        assertTrue(settings.text("bridges.txt").isNotEmpty())
        assertThrows(IOException::class.java) { settings.urlsForUpdate("bridges.txt") }
        assertEquals("Не удалось сохранить источники", settings.save("bridges.txt", "https://example.org/list"))
        assertEquals(original, file.readText())
    }

    @Test
    fun `wrong state metadata types are preserved before any download`() {
        val files = directory.newFolder()
        val paths = paths(files)
        val original = """{"bridges.txt":{"checkedAt":"never"}}"""
        val file = File(paths.resources, "state.json").apply {
            parentFile?.mkdirs()
            writeText(original)
        }
        val updater = ResourceUpdater(paths, log = {}, torSocks = { null })

        assertEquals(0, updater.readState().length())
        assertThrows(IOException::class.java) { updater.updateDue() }
        assertEquals(original, file.readText())
    }

    private fun paths(files: File): Paths {
        val context = object : ContextWrapper(null) {
            override fun getFilesDir(): File = files
            override fun getCacheDir(): File = files
        }
        return Paths(context)
    }
}
