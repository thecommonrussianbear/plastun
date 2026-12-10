package app.plastun

import app.plastun.tor.Bridge
import app.plastun.tor.BridgeStats
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class BridgeStatsTest {
    @get:Rule val directory = TemporaryFolder()

    private fun bridge(id: Int) = Bridge("vanilla", "192.0.2.$id:443")
    private val batches = listOf(listOf(bridge(1)), listOf(bridge(2)), listOf(bridge(3)))

    @Test
    fun `disabled adaptation and unknown batches keep source order`() {
        val stats = BridgeStats(File(directory.root, "stats.json"))
        assertEquals(batches, stats.prioritize(batches, enabled = false))
        assertEquals(batches, stats.prioritize(batches, enabled = true))
    }

    @Test
    fun `successful bootstrap raises a batch and stalls lower it`() {
        val stats = BridgeStats(File(directory.root, "stats.json")) { 1234L }
        stats.record(batches[2], success = true)
        assertEquals(listOf(batches[2], batches[0], batches[1]), stats.prioritize(batches, true))
        stats.record(batches[0], success = false)
        stats.record(batches[0], success = false)
        stats.record(batches[1], success = false)
        assertEquals(listOf(batches[2], batches[1], batches[0]), stats.prioritize(batches, true))
    }

    @Test
    fun `statistics survive reload and damage is fail open`() {
        val file = File(directory.root, "stats.json")
        BridgeStats(file).record(batches[1], success = true)
        assertEquals(batches[1], BridgeStats(file).prioritize(batches, true).first())
        file.writeText("{ damaged")
        assertEquals(batches, BridgeStats(file).prioritize(batches, true))
        BridgeStats(file).record(batches[0], success = true)
        assertEquals(batches[0], BridgeStats(file).prioritize(batches, true).first())
    }
}
