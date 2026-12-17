package app.plastun

import app.plastun.tor.Bridge
import app.plastun.tor.BridgeSelector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BridgeTest {
    private val sample = """
        # profile-title: TOR BRIDGES
        # Date/Time: 2026-11-16
        obfs4 1.2.3.4:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0
        webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.org/path ver=0.0.1
        185.1.2.3:9001 0123456789ABCDEF0123456789ABCDEF01234567
        Bridge obfs4 5.6.7.8:80 FEDCBA9876543210FEDCBA9876543210FEDCBA98 cert=xyz iat-mode=1

        obfs4 1.2.3.4:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0
    """.trimIndent()

    @Test
    fun `parses obfs4, webtunnel and vanilla in source order, skips comments and duplicates`() {
        val bridges = Bridge.parseAll(sample)
        assertEquals(listOf("obfs4", "webtunnel", "vanilla", "obfs4"), bridges.map { it.transport })
        assertEquals("185.1.2.3:9001 0123456789ABCDEF0123456789ABCDEF01234567", bridges[2].line)
        assertTrue(bridges.last().line.startsWith("obfs4 5.6.7.8:80"))
    }

    @Test
    fun `vanilla bridges with IPv6 and without fingerprint`() {
        assertEquals("vanilla", Bridge.parse("[2001:db8::5]:443 0123456789ABCDEF0123456789ABCDEF01234567")?.transport)
        assertEquals("vanilla", Bridge.parse("1.2.3.4:9001")?.transport)
        assertNull(Bridge.parse("1.2.3.4:9001 notafingerprint"))
    }

    @Test
    fun `rejects impossible ports and malformed endpoints`() {
        for (endpoint in listOf("999.0.0.1:443", "1.2.3.4:0", "[:::]:80", "1.2.3.4:65536", "missing")) {
            assertNull(Bridge.parse(endpoint))
            assertNull(Bridge.parse("webtunnel $endpoint url=https://bridge.example/path"))
        }
    }

    @Test
    fun `rejects unknown transports`() {
        assertNull(Bridge.parse("scramblesuit 1.2.3.4:1 FP password=x"))
        assertNull(Bridge.parse("obfs4"))
    }

    @Test
    fun `batches keep the source order`() {
        val many = (1..25).map { Bridge("obfs4", "obfs4 10.0.0.$it:1 FP") }
        val batches = BridgeSelector.batches(many, size = 12)
        assertEquals(listOf(12, 12, 1), batches.map { it.size })
        assertEquals(many.first(), batches[0][0])
        assertEquals(many.last(), batches[2][0])
    }
}
