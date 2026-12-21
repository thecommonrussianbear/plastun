package app.plastun

import app.plastun.core.Options
import app.plastun.tor.ExitSample
import app.plastun.tor.ExitPin
import app.plastun.tor.ExitRotation
import app.plastun.tor.TorConfig
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ExitPinTest {
    @get:Rule val directory = TemporaryFolder()
    private fun row(index: Int, flags: String = "Exit Running Valid"): String {
        val id = Base64.getEncoder().withoutPadding().encodeToString(ByteArray(20) { index.toByte() })
        return "r Relay $id digest 2026-01-01 00:00:00 0.0.0.$index 443 0\ns $flags\n"
    }

    @Test fun pendingExitStartsAtDescriptorLoadingWithoutWaitingForCircuits() {
        val geo = directory.newFile()
        val fixed = ExitPin(directory.root, "", geo, fixed = true)
        assertFalse(fixed.canProbe(49))
        assertTrue(fixed.canProbe(50))
        assertEquals(ExitPin.PENDING, fixed.configured)
        fixed.save("01".repeat(20))
        assertFalse(fixed.canProbe(100))
        val auto = ExitPin(directory.root, "", geo, false)
        assertFalse(auto.canProbe(50))
        assertTrue(auto.canProbe(100))
    }

    @Test fun directoryFallbackIsVerifiedWithoutReplacingFixedRelay() {
        val geo = directory.newFile()
        val pin = ExitPin(directory.root, "de", geo, fixed = true)
        val a = "01".repeat(20)
        val b = "02".repeat(20)
        val ids = listOf(a, b)
        assertTrue(pin.resolve(ids, emptyList(), true).ids.isEmpty())
        val initial = pin.resolve(ids, null, true)
        assertTrue(initial.fallback)
        assertEquals(listOf(a), initial.ids)
        pin.save(a, initial.fallback)
        val restored = ExitPin(directory.root, "de", geo, fixed = true)
        assertTrue(restored.canProbe(100))
        assertTrue(restored.resolve(ids, null, true).ids.isEmpty())
        assertTrue(restored.resolve(ids, listOf(b), true).ids.isEmpty())
        assertTrue(restored.needsCheck)
        assertEquals(listOf(a), restored.resolve(ids, listOf(b, a), true).ids)
        assertFalse(ExitPin(directory.root, "de", geo, fixed = true).canProbe(100))
        assertEquals(listOf(b), restored.resolve(ids, null, false).ids)
        val auto = ExitPin(directory.root, "de", geo, false)
        auto.save(a, true)
        assertTrue(auto.resolve(ids, null, true).ids.isEmpty())
        assertEquals(listOf(b), auto.resolve(ids, listOf(b), true).ids)
    }

    @Test fun deviceRankingAndSwitchThreshold() {
        val active = ExitSample("active", 100, listOf(100, 100, 100))
        val close = ExitSample("close", 100, listOf(95, 95, 95))
        val fast = ExitSample("fast", 100, listOf(50, 50, 50))
        val noisy = ExitSample("noisy", 100, listOf(40, 500, 45))
        assertEquals(active, ExitSample.rank(listOf(close, active), "active").first())
        assertEquals(close, ExitSample.rank(listOf(close, active), null).first())
        assertEquals(fast, ExitSample.rank(listOf(noisy, active, fast), "active").first())
        assertTrue(ExitSample.rank(emptyList(), "active").isEmpty())
        assertThrows(IllegalArgumentException::class.java) { ExitSample("a", 50, listOf(1, 2)) }
    }

    @Test fun automaticSelectionNeverOverwritesFixedExit() {
        val geo = directory.newFile()
        ExitPin(directory.root, "de", geo, fixed = true).save("01".repeat(20))
        val auto = ExitPin(directory.root, "de", geo, false)
        assertNull(auto.configured)
        auto.save("02".repeat(20))
        assertEquals("02".repeat(20), auto.configured)
        assertEquals("01".repeat(20), ExitPin(directory.root, "de", geo, fixed = true).current)
    }

    @Test fun exitIntervalDefaultsAndLimits() {
        val options = Options(directory.root)
        assertEquals(15, options.exitProbeIntervalMinutes)
        for (minutes in listOf(1, 7, 60, 1440)) {
            options.exitProbeIntervalMinutes = minutes
            assertEquals(minutes, Options(directory.root).exitProbeIntervalMinutes)
        }
        for (minutes in listOf(-1, 0, 1441)) {
            assertThrows(IllegalArgumentException::class.java) { options.exitProbeIntervalMinutes = minutes }
        }
        val file = directory.root.resolve("options.json")
        for (raw in listOf("0", "1441", "true", "1.5", "null", "\"5\"")) {
            file.writeText("""{"exit_probe_interval_minutes":$raw}""")
            assertThrows(java.io.IOException::class.java) { options.snapshot() }
        }
    }

    @Test fun deviceProbeCount() {
        val options = Options(directory.root)
        assertEquals(5, options.exitProbeCount)
        for (count in listOf(3, 5, 10)) {
            options.exitProbeCount = count
            assertEquals(count, Options(directory.root).exitProbeCount)
        }
        assertThrows(IllegalArgumentException::class.java) { options.exitProbeCount = 4 }
    }

    @Test fun ranksEligibleExitsAndSkipsCurrent() {
        val geo = directory.newFile().apply { writeText("0,1,DE\n2,6,FR\n") }
        val pin = ExitPin(directory.root, "fr", geo, fixed = true)
        val flags = "Exit Running Valid Fast Stable"
        val all = row(1, flags) + "w Bandwidth=9000\n" +
            row(2, flags) + "w Bandwidth=50\n" +
            row(3, flags) + "w Bandwidth=100\n" +
            row(4, "Exit Running Valid Fast") + "w Bandwidth=9999\n" +
            row(5, flags) + "w Bandwidth=8000 Unmeasured=1\n" +
            row(6, "Exit Running Valid Stable") + "w Bandwidth=200\n"
        val ids = listOf(3, 2, 5, 6, 4).map { "0$it".repeat(20) }
        assertEquals(ids, pin.choices(all))
        pin.save(ids.first())
        assertEquals(ids.drop(1), pin.choices(all))
    }

    @Test fun automaticByDefaultAndFixedCanBeSaved() {
        val options = Options(directory.root)
        assertFalse(options.snapshot().fixedExit)
        options.fixedExit = true
        assertTrue(Options(directory.root).snapshot().fixedExit)
    }

    @Test fun identityPersistsAndBadExitsAreSkipped() {
        val geo = directory.newFile().apply { writeText("0,1,DE\n2,2,RU\n3,5,FR\n") }
        val all = row(1) + row(2) + row(3, "Exit Running Valid BadExit") + row(4, "Running Valid") + row(5)
        val pin = ExitPin(directory.root, "", geo, fixed = true)
        assertEquals(ExitPin.PENDING, pin.current)
        assertEquals(setOf("01".repeat(20), "05".repeat(20)), pin.choices(all).toSet())
        pin.save("01".repeat(20))
        val restart = ExitPin(directory.root, "", geo, fixed = true)
        assertEquals("01".repeat(20), restart.current)
        assertEquals(listOf("05".repeat(20)), restart.choices(all))
        assertEquals(listOf("02".repeat(20)), ExitPin(directory.root, "ru", geo, fixed = true).choices(all))
        assertEquals(emptyList<String>(), ExitPin(directory.root, "it", geo, fixed = true).choices(all))
        assertThrows(IllegalArgumentException::class.java) { pin.save("bad") }
        val config = TorConfig.build(geo, emptyMap(), geo, emptyList(), geo, "de", restart.current)
        assertEquals(listOf("ExitNodes \$" + restart.current), config.lines().filter { it.startsWith("ExitNodes ") })
    }

    @Test fun canReplaceUnreachableNodeWithoutClaimingConfirmedIpChange() = runBlocking {
        var reads = 0
        val result = ExitRotation().rotate({ if (reads++ == 0) null else "192.0.2.1" },
            { true }, { "de" }, {}, {}, fixedAttempts = 1)
        assertTrue(result.contains("старый IP неизвестен"))
        assertFalse(result.contains("IP изменён"))
    }
}
