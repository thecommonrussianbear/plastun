package app.plastun

import app.plastun.vpn.formatSpeed
import org.junit.Assert.assertEquals
import org.junit.Test

class SpeedTest {
    @Test
    fun units() {
        assertEquals("0 Б/с", formatSpeed(-5.0))
        assertEquals("850 Б/с", formatSpeed(850.0))
        assertEquals("12 КБ/с", formatSpeed(12.5 * 1024))
        assertEquals("1.4 МБ/с", formatSpeed(1.4 * 1024 * 1024))
    }
}
