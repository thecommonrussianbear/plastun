package app.plastun

import app.plastun.tor.Bridge
import app.plastun.tor.TorConfig
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class BridgeModeTest {
    @Test fun emptyBridgesKeepTorOffline() {
        val file = File("/tmp/test")
        val lines = TorConfig.build(file, emptyMap(), file, emptyList(), file).lines()
        assertTrue("UseBridges 0" in lines && "DisableNetwork 1" in lines)
        assertFalse(lines.any { it.startsWith("Bridge ") || it == "UseBridges 1" })
        val bridge = Bridge("vanilla", "192.0.2.1:443")
        val enabled = TorConfig.build(file, emptyMap(), file, listOf(bridge), file).lines()
        assertTrue("UseBridges 1" in enabled && "Bridge 192.0.2.1:443" in enabled)
        assertFalse("DisableNetwork 1" in enabled)
    }
}
