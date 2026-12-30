package app.plastun

import app.plastun.tor.Bridge
import app.plastun.tor.BridgeProbe
import app.plastun.tor.BridgeProbeHistory
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class BridgeProbeHistoryTest {
    @get:Rule val directory = TemporaryFolder()

    private val first = Bridge("vanilla", "192.0.2.1:443")
    private val second = Bridge("vanilla", "192.0.2.2:443")

    @Test
    fun `speed comparison needs at least a quarter less download time`() {
        org.junit.Assert.assertTrue(BridgeProbe.wins(0.750))
        org.junit.Assert.assertFalse(BridgeProbe.wins(0.751))
    }

    @Test
    fun `repeated successful measurements outweigh a one off faster result`() {
        val history = BridgeProbeHistory(File(directory.root, "history.json"))
        history.record("wifi", first, 400)
        history.record("wifi", first, 600)
        history.record("wifi", second, 100)
        assertEquals(listOf(first, second), history.ranked("wifi", listOf(second, first)))
        history.record("wifi", second, 100)
        assertEquals(listOf(second, first), history.ranked("wifi", listOf(first, second)))
        history.record("wifi", second, null)
        assertEquals(listOf(first),history.available("wifi",listOf(first,second)))
        assertEquals(listOf(second),history.available("wifi",listOf(second),true))
        history.record("wifi", second, null)
        assertEquals(emptyList<Bridge>(),history.available("wifi",listOf(second),true))
        assertEquals(listOf(first), history.ranked("wifi", listOf(first, second)))
    }

    @Test
    fun `history is local to the network profile and expires`() {
        var now = 1_000L
        val file = File(directory.root, "history.json")
        BridgeProbeHistory(file) { now }.record("wifi", first, 400)
        val history = BridgeProbeHistory(file) { now }
        assertEquals(first, history.ranked("wifi", listOf(first)).single())
        assertEquals(emptyList<Bridge>(), history.ranked("cellular", listOf(first)))
        assertEquals(second, history.next("wifi", listOf(first, second)))
        now += 7 * 24 * 60 * 60 * 1000L
        assertEquals(emptyList<Bridge>(), history.ranked("wifi", listOf(first)))
    }

    @Test
    fun `invalid history does not prevent learning`() {
        val file = File(directory.root, "history.json").apply { writeText("{ damaged") }
        val history = BridgeProbeHistory(file)
        assertEquals(emptyList<Bridge>(), history.ranked("wifi", listOf(first)))
        history.record("wifi", first, 400)
        assertEquals(listOf(first), history.ranked("wifi", listOf(first)))
    }
}
