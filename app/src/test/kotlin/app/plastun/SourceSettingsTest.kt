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
    fun `saving unchanged defaults preserves mirror groups and rejects invalid edits`() {
        val settings = SourceSettings(paths(directory.newFolder()))
        val name = "bridges.txt"
        assertEquals(null, settings.save(name, settings.text(name)))
        assertTrue(!settings.isCustom(name))
        for (url in listOf("https://", "https://user:secret@example.org/path", "http://host:65536")) {
            assertTrue(settings.save(name, url) != null)
        }
        assertTrue(!settings.isCustom(name))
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
        assertThrows(IOException::class.java) { settings.customUrlsForUpdate("bridges.txt") }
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
        assertThrows(IOException::class.java) { settings.customUrlsForUpdate("bridges.txt") }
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

    @Test
    fun `download errors never log the subscription URL`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val logs = mutableListOf<String>()
        val updater = ResourceUpdater(paths, log = { logs += it }, torSocks = { null })
        updater.fetch = { url, _, _, _ -> throw IOException("Get $url: timeout") }
        val source = "https://example.org/secret-path?token=secret"
        updater.update(ResourceUpdater.Resource(
            "bridges.txt", ResourceUpdater.Kind.BRIDGES, 0, listOf(listOf(source)), 1,
        ))
        assertTrue(logs.any { "example.org" in it })
        assertTrue(logs.none { "secret" in it })
    }

    @Test
    fun `manual resource update downloads directly without tor`() {
        val files = directory.newFolder()
        val paths = paths(files)
        paths.ensure()
        assertEquals(null, SourceSettings(paths).save("bridges.txt", "https://example.org/bridges"))
        val calls = mutableListOf<String>()
        val payload = (1..5).joinToString("\n", postfix = "\n") {
            "obfs4 10.0.0.$it:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0"
        }.toByteArray()
        val updater = ResourceUpdater(paths, log = {}, torSocks = { null })
        updater.fetch = { _, socks, _, _ ->
            calls += socks
            payload
        }
        val resource = ResourceUpdater.Resource(
            "bridges.txt", ResourceUpdater.Kind.BRIDGES, 0,
            listOf(listOf("https://example.org/bridges")), 1,
        )

        val result = updater.update(resource)

        assertEquals(listOf(""), calls)
        assertTrue(result.source.orEmpty().contains("напрямую"))
        assertTrue(result.changed)
        assertEquals(5, app.plastun.tor.Bridge.parseAll(paths.resource("bridges.txt").readText()).size)
    }

    @Test
    fun `subscriptions merge in order with independent mirror and Tor fallback`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val updater = ResourceUpdater(paths, log = {}, torSocks = { "/tor.sock" })
        val primary = "https://primary.example/list"
        val mirror = "https://mirror.example/list"
        val unused = "https://spare.example/list"
        val second = "https://second.example/list"
        val links = (1..4).map {
            "vless://00000000-0000-4000-8000-00000000000$it@server$it.example:443?security=tls"
        }
        val calls = java.util.concurrent.ConcurrentLinkedQueue<Pair<String, String>>()
        updater.fetch = { url, socks, _, _ ->
            calls.add(url to socks)
            when (url to socks) {
                primary to "" -> "<html>Unavailable</html>"
                mirror to "" -> links.take(3).joinToString("\n")
                second to "/tor.sock" -> listOf(links[3], links[1]).joinToString("\n")
                else -> throw IOException("unreachable")
            }.toByteArray()
        }
        val resource = ResourceUpdater.Resource(
            "whitelist-vless.txt", ResourceUpdater.Kind.VLESS, 0,
            listOf(listOf(primary, mirror, unused), listOf(second)), 1,
        )

        assertTrue(updater.update(resource).changed)
        assertEquals(listOf(links[0], links[3], links[1], links[2]), paths.resource(resource.name).readLines())
        assertEquals(listOf(primary to "", mirror to ""), calls.filter { it.first != second })
        assertEquals(listOf(second to "", second to "/tor.sock"), calls.filter { it.first == second })
    }

    @Test
    fun `private updater never falls back to direct when its Tor download fails`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val updater = ResourceUpdater(paths, log = {}, privateDownloads = true, torSocks = { "/tor.sock" })
        val calls = mutableListOf<String>()
        updater.fetch = { _, socks, _, _ ->
            calls += socks
            throw IOException("unreachable")
        }
        val resource = ResourceUpdater.Resource(
            "whitelist-vless.txt", ResourceUpdater.Kind.VLESS, 0,
            listOf(listOf("https://example.org/vless")), 1,
        )
        assertEquals(null, updater.update(resource).source)
        assertEquals(listOf("/tor.sock"), calls)
    }

    private fun paths(files: File): Paths {
        val context = object : ContextWrapper(null) {
            override fun getFilesDir(): File = files
            override fun getCacheDir(): File = files
        }
        return Paths(context)
    }
}
