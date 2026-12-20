package app.plastun

import app.plastun.tor.Bridge
import app.plastun.tor.TorConfig
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TorConfigTest {
    @org.junit.Test fun separateGeoIpFamilies() {
        val updater = app.plastun.core.ResourceUpdater
        val ipv4 = "# test\n0,4294967295,DE"
        val ipv6 = "# test\n2001:db8::,2001:db8::ffff,DE"
        assertTrue(updater.validGeoIpSample("tor-geoip6", ipv6))
        assertTrue(updater.validGeoIpSample("tor-geoip", ipv4))
        assertFalse(updater.validGeoIpSample("tor-geoip6", ipv4))
        assertFalse(updater.validGeoIpSample("tor-geoip", ipv6))
        assertFalse(updater.validGeoIpSample("tor-geoip6", ":::,:::,DE"))
        assertTrue(config().lines().contains("GeoIPv6File /data/user/0/app.plastun/files/resources/tor-geoip6"))
    }

    private fun config(country: String = "") = TorConfig.build(
        socksSocket = File("/data/user/0/app.plastun/files/tor/socks"),
        transports = mapOf("obfs4" to "127.0.0.1:40529", "webtunnel" to "127.0.0.1:43933"),
        geoip = File("/data/user/0/app.plastun/files/resources/tor-geoip"),
        bridges = listOf(
            Bridge("webtunnel", "webtunnel [2001:db8::1]:443 FP url=https://example.org/x"),
            Bridge("obfs4", "obfs4 1.2.3.4:443 FP cert=abc iat-mode=0"),
            Bridge("vanilla", "185.1.2.3:9001 0123456789ABCDEF0123456789ABCDEF01234567"),
        ),
        logFile = File("/data/user/0/app.plastun/files/logs/tor-daemon.log"),
        exitCountry = country,
    )

    private val torrc = config()

    @Test
    fun `automatic and explicit exit countries generate consistent torrc`() {
        assertFalse(torrc.lines().any { it.startsWith("ExitNodes ") })
        assertTrue("ExitNodes {de}" in config(" DE ").lines())
        assertTrue("ExcludeExitNodes {ru},{by}" in config("de").lines())
        assertTrue("ExitNodes {ru}" in config("ru").lines())
        assertTrue("ExcludeExitNodes {by}" in config("ru").lines())
    }

    @Test
    fun `no TCP listeners`() {
        val lines = torrc.lines()
        assertTrue(lines.contains("SocksPort unix:/data/user/0/app.plastun/files/tor/socks IsolateSOCKSAuth"))
        assertTrue(lines.contains("HTTPTunnelPort 0"))
        assertTrue(lines.contains("DNSPort 0"))
        assertTrue(lines.contains("TransPort 0"))
        assertFalse(lines.any { it.startsWith("ControlPort") })
    }

    @Test
    fun `bridges and transports`() {
        assertTrue(torrc.contains("UseBridges 1"))
        // lyrebird runs on its own; tor must never launch (exec) a transport itself.
        assertTrue(torrc.contains("ClientTransportPlugin obfs4 socks5 127.0.0.1:40529"))
        assertTrue(torrc.contains("ClientTransportPlugin webtunnel socks5 127.0.0.1:43933"))
        assertFalse(torrc.contains(" exec "))
        assertTrue(torrc.contains("Bridge webtunnel [2001:db8::1]:443 FP url=https://example.org/x"))
        assertTrue(torrc.contains("Bridge obfs4 1.2.3.4:443 FP cert=abc iat-mode=0"))
        assertTrue(torrc.contains("Bridge 185.1.2.3:9001 0123456789ABCDEF0123456789ABCDEF01234567"))
    }

    @Test
    fun `writes its own log`() {
        assertTrue(torrc.contains("Log notice file /data/user/0/app.plastun/files/logs/tor-daemon.log"))
    }

    @Test
    fun `excludes russian and belarusian exits`() {
        assertTrue(torrc.contains("ExcludeExitNodes {ru},{by}"))
        assertTrue(torrc.contains("GeoIPFile /data/user/0/app.plastun/files/resources/tor-geoip"))
    }
}
