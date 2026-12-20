package app.plastun

import app.plastun.tor.ExitRotation
import app.plastun.tor.ExitDisplay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class ExitRotationTest {
    @Test fun displayRefreshAndInvalidation() {
        val display = ExitDisplay()
        val first = display.begin(0)!!
        assertNull(display.begin(1))
        assertEquals("192.0.2.1 · Германия", display.complete(first, 100, "192.0.2.1", "de"))
        assertNull(display.begin(300099))
        val old = display.begin(300100)!!
        display.invalidate()
        assertNull(display.complete(old, 300101, "192.0.2.2", "fr"))
        val fresh = display.begin(300102)!!
        assertEquals("IP и страна неизвестны", display.complete(fresh, 300103, null, null))
        assertNull(display.begin(360102))
        assertNotNull(display.begin(360103))
    }

    @Test fun validatesTorAndNumericAddresses() {
        fun parse(ip: String, flag: String = "true") =
            ExitRotation.parse("""{"IP":"$ip","IsTor":$flag}""".toByteArray())
        assertEquals("192.0.2.1", parse("192.0.2.1"))
        assertEquals(parse("2001:db8::1"), parse("2001:db8:0:0:0:0:0:1"))
        assertEquals(parse("192.0.2.1"), parse("::ffff:192.0.2.1"))
        for (invalid in listOf("localhost", "1.2", "127.0.0.999", "x:45", "01.2.3.4", "fe80::1%lo")) {
            assertNull(parse(invalid))
        }
        assertNull(parse("192.0.2.1", "false"))
        assertNull(parse("192.0.2.1", "\"true\""))
        assertNull(ExitRotation.parse("invalid".toByteArray()))
        assertEquals("Германия", ExitRotation.countryName("de"))
        assertEquals("страна неизвестна", ExitRotation.countryName("??"))
    }

    @Test fun oldIpNeverCountsAsSuccess() = runBlocking {
        var signals = 0
        val result = ExitRotation().rotate({ "192.0.2.1" }, { signals++; true }, { "de" }, {}, {})
        assertEquals(5, signals)
        assertTrue(result.startsWith("IP прежний"))
    }

    @Test fun retriesAndAvoidsRecentExits() = runBlocking {
        val rotation = ExitRotation()
        val replies = listOf("a", "a", null, "b", "b", "a", "c").iterator()
        var pauses = 0
        suspend fun rotate() = rotation.rotate({ replies.next() }, { true }, { "de" }, {}, { pauses++ })
        assertTrue(rotate().contains("a → b (Германия)"))
        assertTrue(rotate().contains("b → c"))
        assertEquals(5, pauses)
    }

    @Test fun unconfirmedNeverReportsSuccess() = runBlocking {
        val rotation = ExitRotation()
        var signals = 0
        val initial = rotation.rotate({ if (signals == 0) null else "192.0.2.1" },
            { signals++; true }, { null }, {}, {})
        assertEquals(1, signals)
        assertTrue(initial.contains("старый IP неизвестен"))
        val rejected = rotation.rotate({ "a" }, { false }, { null }, {}, { error("no pause") })
        assertTrue(rejected.contains("не подтверждена"))
        var first = true
        val failed = rotation.rotate({ if (first) "a" else null }, { first = false; true }, { null }, {}, {})
        assertTrue(failed.startsWith("Не удалось"))
    }
}
