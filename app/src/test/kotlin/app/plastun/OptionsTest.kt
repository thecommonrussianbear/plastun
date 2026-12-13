package app.plastun

import android.content.ContextWrapper
import app.plastun.core.AppRules
import app.plastun.core.Options
import app.plastun.core.Paths
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AppRulesTest {
    @get:Rule val directory = TemporaryFolder()

    private fun rules(files: File): AppRules {
        val context = object : ContextWrapper(null) {
            override fun getFilesDir(): File = files
            override fun getCacheDir(): File = files
        }
        return AppRules(Paths(context))
    }

    @Test
    fun `rule updates replace the file and remove the temporary copy`() {
        val files = directory.newFolder()
        val rules = rules(files)
        rules.update(mapOf("one" to AppRules.Mode.DIRECT, "two" to AppRules.Mode.TOR, "three" to AppRules.Mode.BLOCK))
        rules.update(mapOf("one" to AppRules.Mode.RULES))
        assertEquals(mapOf("two" to AppRules.Mode.TOR, "three" to AppRules.Mode.BLOCK), rules.all())
        assertEquals(listOf("three"), rules.packages(AppRules.Mode.BLOCK))
        assertFalse(File(files, "settings/apps.json.tmp").exists())
    }

    @Test(expected = IOException::class)
    fun `rule updates report an unreadable destination`() {
        val files = directory.newFolder()
        File(files, "settings/apps.json").mkdirs()
        rules(files).update(mapOf("one" to AppRules.Mode.DIRECT))
    }

    @Test
    fun `rule modes do not depend on the display locale`() {
        val previous = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            val files = directory.newFolder()
            val rules = rules(files)
            rules.update(mapOf("one" to AppRules.Mode.DIRECT))

            assertEquals(mapOf("one" to AppRules.Mode.DIRECT), rules.all())
            assertEquals(listOf("one"), rules.packages(AppRules.Mode.DIRECT))
            assertTrue(File(files, "settings/apps.json").readText().contains("direct"))
        } finally {
            Locale.setDefault(previous)
        }
    }

    @Test
    fun `damaged rules are preserved and never become core routing defaults`() {
        val files = directory.newFolder()
        val file = File(files, "settings/apps.json").apply {
            parentFile?.mkdirs()
            writeText("{ damaged")
        }
        val rules = rules(files)
        assertEquals(emptyMap<String, AppRules.Mode>(), rules.all())
        assertThrows(IOException::class.java) { rules.packages(AppRules.Mode.TOR) }
        assertThrows(IOException::class.java) { rules.update(mapOf("one" to AppRules.Mode.DIRECT)) }
        assertEquals("{ damaged", file.readText())
    }

    @Test
    fun `invalid rule modes are preserved and rejected by core and writes`() {
        val files = directory.newFolder()
        val original = """{"one":"everywhere"}"""
        val file = File(files, "settings/apps.json").apply {
            parentFile?.mkdirs()
            writeText(original)
        }
        val rules = rules(files)

        assertEquals(emptyMap<String, AppRules.Mode>(), rules.all())
        assertThrows(IOException::class.java) { rules.packages(AppRules.Mode.TOR) }
        assertThrows(IOException::class.java) { rules.update(mapOf("two" to AppRules.Mode.DIRECT)) }
        assertEquals(original, file.readText())
    }
}

class OptionsTest {
    @get:Rule val directory = TemporaryFolder()

    @Test
    fun `concurrent writers preserve both settings`() {
        val executor = Executors.newFixedThreadPool(2)
        try {
            repeat(20) {
                val settings = directory.newFolder()
                val start = CountDownLatch(1)
                val antiDpi = executor.submit {
                    start.await()
                    Options(settings).antiDpi = false
                }
                val whitelist = executor.submit {
                    start.await()
                    Options(settings).whitelistMode = true
                }

                start.countDown()
                antiDpi.get(5, TimeUnit.SECONDS)
                whitelist.get(5, TimeUnit.SECONDS)
                assertFalse(Options(settings).antiDpi)
                assertTrue(Options(settings).whitelistMode)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun `network policy persists and snapshot has compatible defaults`() {
        val settings = directory.newFolder()
        val defaults = Options(settings).snapshot()
        assertFalse(defaults.strictUdp)
        assertTrue(defaults.allowLan)
        assertTrue(defaults.captivePortalBypass)
        assertTrue(defaults.adaptiveBridges)

        val options = Options(settings)
        options.strictUdp = true
        options.allowLan = false
        options.captivePortalBypass = false
        options.adaptiveBridges = false
        val saved = Options(settings).snapshot()
        assertTrue(saved.strictUdp)
        assertFalse(saved.allowLan)
        assertFalse(saved.captivePortalBypass)
        assertFalse(saved.adaptiveBridges)
    }

    @Test
    fun `exit country defaults to automatic and persists canonical codes`() {
        val settings = directory.newFolder()
        val options = Options(settings)
        assertEquals("", options.snapshot().exitCountry)
        options.exitCountry = " DE "
        assertEquals("de", Options(settings).snapshot().exitCountry)
        assertThrows(IllegalArgumentException::class.java) { options.exitCountry = "zz" }
        assertEquals("de", Options(settings).exitCountry)
        options.exitCountry = ""
        assertEquals("", Options(settings).snapshot().exitCountry)
        File(settings, "options.json").writeText("""{"exit_country":42}""")
        assertThrows(IOException::class.java) { Options(settings).snapshot() }
    }

    @Test
    fun `direct domains default to empty and normalize and clear across reloads`() {
        val settings = directory.newFolder()
        val options = Options(settings)
        assertEquals(emptyList<String>(), options.snapshot().directDomains)
        options.directDomains = listOf(" Example.ORG. ", "пример.рф", "example.org")
        assertEquals(listOf("example.org", "xn--e1afmkfd.xn--p1ai"), Options(settings).snapshot().directDomains)
        options.directDomains = emptyList()
        assertEquals(emptyList<String>(), Options(settings).snapshot().directDomains)
    }

    @Test
    fun `invalid direct domains never replace valid stored settings`() {
        val settings = directory.newFolder()
        val options = Options(settings)
        options.directDomains = listOf("example.org")
        val file = File(settings, "options.json")
        val original = file.readText()
        for (bad in listOf("https://example.org", "*.example.org", "192.0.2.1", "hello..org", "org", "example.org:443")) {
            assertThrows(IllegalArgumentException::class.java) { options.directDomains = listOf(bad) }
            assertEquals(original, file.readText())
        }
        val damaged = """{"direct_domains":[42]}"""
        file.writeText(damaged)
        assertThrows(IOException::class.java) { options.snapshot() }
        assertEquals(damaged, file.readText())
    }

    @Test
    fun `network policy rejects wrong types without replacing the file`() {
        for (key in listOf("strict_udp", "allow_lan", "captive_portal", "adaptive_bridges")) {
            val settings = directory.newFolder()
            val original = """{"$key":"true"}"""
            val file = File(settings, "options.json").apply { writeText(original) }
            assertThrows(IOException::class.java) { Options(settings).snapshot() }
            assertEquals(original, file.readText())
        }
    }

    @Test
    fun `damaged options are readable for display but never rewritten`() {
        val settings = directory.newFolder()
        val file = File(settings, "options.json").apply { writeText("{ damaged") }
        val options = Options(settings)

        assertTrue(options.antiDpi) // Display fallback only.
        assertThrows(IOException::class.java) { options.snapshot() }
        assertThrows(IOException::class.java) { options.antiDpi = false }
        assertEquals("{ damaged", file.readText())
        assertFalse(File(settings, "options.json.tmp").exists())
    }

    @Test
    fun `wrong option types are rejected without replacing the file`() {
        val settings = directory.newFolder()
        val original = """{"anti_dpi":"false"}"""
        val file = File(settings, "options.json").apply { writeText(original) }
        val options = Options(settings)

        assertTrue(options.antiDpi) // Display fallback only.
        assertThrows(IOException::class.java) { options.snapshot() }
        assertThrows(IOException::class.java) { options.whitelistMode = true }
        assertEquals(original, file.readText())
    }
}
