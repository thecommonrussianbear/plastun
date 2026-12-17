package app.plastun

import app.plastun.tor.Bridge
import app.plastun.tor.BridgeProbeHistory
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class HistoryExpiryTest {
    @get:Rule val directory = TemporaryFolder()

    @Test fun removesAbandonedProfilesWhenRecording() {
        val file = directory.newFile()
        var now = 1000L
        val history = BridgeProbeHistory(file) { now }
        val bridge = Bridge("vanilla", "192.0.2.1:443")
        history.record("wifi", bridge, 50)
        now += 8 * 24 * 3600_000L
        history.record("mobile", bridge, 100)
        val stored = JSONObject(file.readText())
        assertFalse(stored.has("wifi"))
        assertTrue(stored.has("mobile"))
    }
}
