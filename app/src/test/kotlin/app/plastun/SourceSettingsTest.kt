package app.plastun

import android.content.ContextWrapper
import app.plastun.core.AppUpdates
import app.plastun.core.LogTail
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
    fun `release checks report validated versions status and time without untrusted content`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val release = """{"tag_name":"v1.2.3","draft":false,"prerelease":false,"body":"secret"}"""
        AppUpdates.check("1.0.1", paths, manual = true) { release.toByteArray() }
        AppUpdates.check("1.2.3", paths) { release.toByteArray() }
        assertThrows(IOException::class.java) {
            AppUpdates.check("1.0.1", paths) { throw IOException("HTTP 429") }
        }
        assertThrows(IllegalArgumentException::class.java) {
            AppUpdates.check("1.0.1", paths) { release.replace("v1.2.3", "v1.2.3/secret").toByteArray() }
        }
        assertThrows(IOException::class.java) {
            AppUpdates.check("secret", paths) { throw IOException("Get https://secret.example: timeout") }
        }
        paths.torLog.writeText("non-update secret\n")
        val report = LogTail.updateReport(paths)
        for (text in listOf("вручную", "автоматически", "установлена 1.0.1", "последний релиз 1.2.3",
            "доступно обновление", "обновлений нет", "HTTP 200", "HTTP 429", "таймаут", "некорректные данные", " мс")) {
            assertTrue(text, text in report)
        }
        assertTrue("secret" !in report && "https://" !in report)
    }

    @Test
    fun `manual resource check logs changes and errors but a scheduled pass with nothing due is silent`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val settings = SourceSettings(paths)
        assertEquals(null, settings.save("bridges.txt", "https://private.example/secret?token=abc"))
        assertEquals(null, settings.save("whitelist-vless.txt", "https://192.0.2.1/secret"))
        val logs = java.util.concurrent.ConcurrentLinkedQueue<String>()
        val updater = ResourceUpdater(paths, log = { logs.add(it) }, torSocks = { null })
        val payload = (1..5).map {
            "obfs4 10.0.0.$it:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0"
        }
        updater.fetch = { url, _, _, _ ->
            if ("private.example" !in url) throw IOException("HTTP 503")
            (payload + payload.first() + "malformed").joinToString("\n").toByteArray()
        }
        assertEquals(2, updater.updateDue(force = true, recovery = true).size)
        assertEquals(2, updater.updateDue(force = true, recovery = true).size)
        val report = LogTail.updateReport(paths)
        assertTrue(updater.updateDue(recovery = true).isEmpty())
        assertEquals(report, LogTail.updateReport(paths))
        for (text in listOf("проверка вручную", "пользовательские", "источник 1", "зеркало 1/1",
            "напрямую", "лимит 40 с", "HTTP 503", "HTTP 200", "байт", "подходящих 5",
            "пропущено 1", "повторов 1", "проверено 2", "обновлено 1", "без изменений 1", "ошибок 1", " мс")) {
            assertTrue(text, text in report)
        }
        val all = report + logs.joinToString() + updater.readState()
        for (sensitive in listOf("secret", "private.example", "cert=abc", "192.0.2.1", "10.0.0.", "https://")) {
            assertTrue(sensitive, sensitive !in all)
        }
    }

    @Test
    fun `invalid binary data falls back to a verified mirror with safe details`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val updater = ResourceUpdater(paths, log = {}, torSocks = { null })
        val resource = ResourceUpdater.Resource("geoip-ru.srs", ResourceUpdater.Kind.RULE_SET, 0,
            listOf(listOf("https://a/secret", "https://b/secret")), 1)
        updater.fetch = { url, _, _, _ -> url.toByteArray() }
        updater.checkRuleSet = { if ("//a/" in String(it)) throw IOException("invalid data: secret") }
        assertTrue(updater.update(resource).changed)
        val report = LogTail.updateReport(paths)
        assertTrue("зеркало 1/2" in report && "ошибка формата правил" in report)
        assertTrue("зеркало 2/2" in report && "проверка размера и формата пройдена" in report)
        assertTrue("secret" !in report && "https://" !in report)
    }

    @Test
    fun `idle VPN logs with mixed ages are compacted after writers go quiet`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val now = java.time.Instant.parse("2026-12-31T12:00:00Z").toEpochMilli()
        val profiles = paths.singBox.resolve("profiles").apply { mkdirs() }
        val current = "2026-12-31T10:00:00Z kept\n"
        val mixed = "2026-12-30T23:59:59Z expired\n$current"
        val idle = listOf("switches.log", "updates.log.1", "vpn-checks.log.1").map { name ->
            profiles.resolve(name).apply {
                writeText(mixed)
                assertTrue(setLastModified(now - 2 * 3600_000L))
            }
        }
        val active = profiles.resolve("vpn-checks.log").apply {
            writeText(mixed)
            assertTrue(setLastModified(now))
        }
        LogTail.cleanup(paths, now)
        idle.forEach { assertEquals(current, it.readText()) }
        assertEquals(mixed, active.readText())
        LogTail.cleanup(paths, now + LogTail.INTERVAL_MS)
        assertEquals(current, active.readText())
    }

    @Test
    fun `resource and VPN updates form one chronological log with rotation and scoped cleanup`() {
        val paths = paths(directory.newFolder()).apply { ensure() }
        val now = java.time.Instant.parse("2026-12-31T12:00:00Z").toEpochMilli()
        val profiles = paths.singBox.resolve("profiles").apply { mkdirs() }
        paths.updatesLog.writeText("2026-12-30T23:59:59Z old\n2026-12-31T10:00:00+03:00 мосты\n")
        profiles.resolve("updates.log.1").writeText("2026-12-31T06:00:00Z начало\n")
        profiles.resolve("updates.log").writeText("2026-12-31T08:00:00Z конец\n")
        val retired = profiles.resolve("vpn-checks.log.1")
        val settings = paths.settings.apply { mkdirs() }.resolve("sources.json")
        for (file in listOf(retired, settings)) {
            file.writeText("preserved unless a log")
            assertTrue(file.setLastModified(now - 13 * 3600_000L))
        }
        LogTail.cleanup(paths, now)
        assertEquals(0L, retired.length())
        assertEquals("preserved unless a log", settings.readText())
        assertTrue("old" !in paths.updatesLog.readText())
        assertEquals(listOf("начало", "мосты", "конец"), LogTail.updates(paths, 10, now).map { it.substringAfterLast(' ') })
    }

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
        assertTrue("secret" !in paths.updatesLog.readText())
        assertTrue("bridges.txt" in paths.updatesLog.readText())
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
        assertTrue("мостов 5" in paths.updatesLog.readText())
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
        val report = LogTail.updateReport(paths)
        assertTrue("источник 2 · зеркало 1/1 · через Tor" in report)
        assertTrue("объединено источников 2/2" in report && "уникальных записей 4" in report)
        assertTrue(".example" !in report && "/tor.sock" !in report && "vless://" !in report)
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
