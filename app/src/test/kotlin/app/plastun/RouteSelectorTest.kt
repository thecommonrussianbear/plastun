package app.plastun

import app.plastun.tor.RouteSelector
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class RouteSelectorTest {
    @Test fun slowTwiceAndCooldown() {
        val r = RouteSelector()
        r.reset(0)
        assertFalse(r.observe(30000, 500))
        assertFalse(r.observe(150000, 1500))
        assertTrue(r.observe(180000, 1500))
        r.promoted(190000, 500)
        assertFalse(r.observe(310000, null))
        assertFalse(r.observe(340000, null))
        assertTrue(r.observe(1100000, null))
    }

    @Test fun medianRejectsOutlierAndMissingRoutes() = runBlocking {
        val r = RouteSelector()
        val samples = listOf(600L, 600L, 5000L, 600L).iterator()
        assertEquals(1 to 600L, r.compare(0) { when (it) {
            0 -> 2000L
            1 -> samples.next()
            else -> null
        } })
        assertNull(r.compare(0) { null })
        assertNull(r.compare(2) { if (it == 2) 1000L else 850L })
    }
}
