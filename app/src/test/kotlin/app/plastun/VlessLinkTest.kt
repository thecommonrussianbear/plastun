package app.plastun

import app.plastun.vpn.VlessLink
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessLinkTest {
    private val uuid = "11111111-2222-3333-4444-555555555555"

    @Test
    fun `reality over tcp with vision`() {
        val o = VlessLink.parse(
            "vless://$uuid@a.example:443?security=reality&flow=xtls-rprx-vision&pbk=PUBKEY&sid=42ab&sni=b.example" +
                "&type=tcp&headerType=none&fp=firefox#name%20x",
            "wl-0",
        )!!
        assertEquals("a.example", o.getString("server"))
        assertEquals(443, o.getInt("server_port"))
        assertEquals("xtls-rprx-vision", o.getString("flow"))
        val tls = o.getJSONObject("tls")
        assertEquals("b.example", tls.getString("server_name"))
        assertEquals("firefox", tls.getJSONObject("utls").getString("fingerprint"))
        assertEquals("PUBKEY", tls.getJSONObject("reality").getString("public_key"))
        assertEquals("42ab", tls.getJSONObject("reality").getString("short_id"))
        assertFalse(o.has("transport"))
    }

    @Test
    fun `websocket with early data in the path`() {
        val o = VlessLink.parse(
            "vless://$uuid@c.example:8443?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example&sni=cdn.example&fp=qq",
            "wl-1",
        )!!
        val t = o.getJSONObject("transport")
        assertEquals("ws", t.getString("type"))
        assertEquals("/ws", t.getString("path"))
        assertEquals(2048, t.getInt("max_early_data"))
        assertEquals("cdn.example", t.getJSONObject("headers").getString("Host"))
        assertEquals("qq", o.getJSONObject("tls").getJSONObject("utls").getString("fingerprint"))
    }

    @Test
    fun `websocket early data preserves other query parameters`() {
        for ((path, expected) in listOf(
            "?ed=2048" to "/",
            "/ws?ed=2048&x=1" to "/ws?x=1",
            "/ws?x=1&ed=2048&y=2" to "/ws?x=1&y=2",
        )) {
            val encoded = java.net.URLEncoder.encode(path, "UTF-8")
            val transport = VlessLink.parse("vless://$uuid@c.example:443?type=ws&path=$encoded", "wl")!!
                .getJSONObject("transport")
            assertEquals(expected, transport.getString("path"))
            assertEquals(2048, transport.getInt("max_early_data"))
        }
        val malformed = VlessLink.parse("vless://$uuid@c.example:443?type=ws&path=%2Fws%3Fed%3D2048bad", "wl")!!
            .getJSONObject("transport")
        assertEquals("/ws?ed=2048bad", malformed.getString("path"))
        assertFalse(malformed.has("max_early_data"))
    }

    @Test
    fun `grpc and unknown fingerprint`() {
        val o = VlessLink.parse("vless://$uuid@d.example:443?security=tls&type=grpc&serviceName=svc&fp=weird", "wl-2")!!
        assertEquals("svc", o.getJSONObject("transport").getString("service_name"))
        assertEquals("chrome", o.getJSONObject("tls").getJSONObject("utls").getString("fingerprint"))
    }

    @Test
    fun `unsupported links are skipped`() {
        assertNull(VlessLink.parse("vless://$uuid@e.example:443?security=tls&type=xhttp&path=%2F", "x"))
        assertNull(VlessLink.parse("vless://$uuid@e.example:443?security=reality&type=tcp", "x")) // no pbk
        assertNull(VlessLink.parse("vmess://abc", "x"))
        assertNull(VlessLink.parse("vless://@e.example:443?security=tls", "x"))
        assertTrue(VlessLink.parse("vless://$uuid@[2001:db8::1]:443?security=tls&type=tcp", "x") != null)
    }
}
