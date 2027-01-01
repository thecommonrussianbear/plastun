package app.plastun

import app.plastun.vpn.SingBoxConfig
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

private const val SHARE_KEY = "MDEyMzQ1Njc4OWFiY2RlZg=="

class SingBoxConfigTest {
    private val params =
        SingBoxConfig.Params(
            torSocksSocket = "/data/user/0/app.plastun/files/tor/socks",
            geoipRu = "/res/geoip-ru.srs",
            geositeRu = "/res/geosite-category-ru.srs",
            geositeRuInside = "/res/geosite-ru-available-only-inside.srs",
            excludedPackages = listOf("app.plastun"),
            logFile = "/logs/sing-box.log",
            logLevel = "info",
            cacheFile = "/sb/cache.db",
        )
    private val json = SingBoxConfig.build(params)
    private val config = JSONObject(json)

    @Test fun standaloneKeepsExistingRules() {
        val base=SingBoxConfig.build(params.copy(allowLan=true,strictUdp=false,torPackages=listOf("app.test")))
        val out=JSONObject(app.plastun.core.ProxyProfiles.standalone(base))
        val rules=out.getJSONObject("route").getJSONArray("rules")
        val old=JSONObject(base).getJSONObject("route").getJSONArray("rules")
        val index=(0 until rules.length()).single { rules.getJSONObject(it).optString("protocol")=="quic" }
        assertTrue(rules.getJSONObject(index).getBoolean("udp_connect"))
        assertEquals("plastun-stream",rules.getJSONObject(index).getString("outbound"))
        assertEquals("reject",rules.getJSONObject(index+1).getString("action"))
        for(i in 0 until old.length()) assertEquals(old.getJSONObject(i).toString(),rules.getJSONObject(if(i<index) i else if(i==index) i+1 else i+3).toString())
        assertEquals("plastun-stream",rules.getJSONObject(old.length()+3).getString("outbound"))
        val strict=SingBoxConfig.build(params.copy(allowLan=true,strictUdp=true))
        val blocked=JSONObject(app.plastun.core.ProxyProfiles.standalone(strict)).getJSONObject("route").getJSONArray("rules")
        assertTrue((0 until blocked.length()).none { blocked.getJSONObject(it).optString("protocol")=="quic" })
        val protected=SingBoxConfig.build(params.copy(allowLan=false))
        assertTrue(runCatching { app.plastun.core.ProxyProfiles.standalone(protected) }.isFailure)
    }

    @Test
    fun strictRulesForBothAddressFamilies() {
        for(ipv6 in listOf(false,true)) for(exception in listOf(false,true)) {
            val domains=if(exception) listOf("direct.example") else emptyList()
            val strict=JSONObject(SingBoxConfig.build(params.copy(strictPrivacy=true,ipv6=ipv6,
                directDomains=domains,allowLan=true,strictUdp=false)))
            val route=strict.getJSONObject("route")
            assertEquals("tor",route.getString("final"))
            val rules=route.getJSONArray("rules")
            val entries=(0 until rules.length()).map(rules::getJSONObject)
            val direct=entries.filter{it.optString("outbound")=="direct"}
            assertEquals(if(exception) 1 else 0,direct.size)
            if(exception)assertEquals("direct.example",direct.single().getJSONArray("domain_suffix").getString(0))
            assertTrue(entries.any{it.optBoolean("ip_is_private") && it.optString("action")=="reject"})
            assertTrue(entries.any{it.optString("network")=="udp" && it.optString("action")=="reject"})
            assertTrue(entries.any{it.optString("outbound")=="tor" && it.optJSONArray("ip_cidr")?.toString()?.contains(":")==true})
            val dns=strict.getJSONObject("dns").getJSONArray("rules")
            assertEquals("dns-tor",dns.getJSONObject(dns.length()-1).getString("server"))
        }
    }

    @Test
    fun `strict routing uses Tor DNS and blocks UDP before explicit direct domains`() {
        val strict = JSONObject(SingBoxConfig.build(
            params.copy(strictPrivacy = true, directDomains = listOf("direct.example")),
        ))
        val dns = strict.getJSONObject("dns")
        val servers = dns.getJSONArray("servers")
        assertEquals("tor", servers.getJSONObject(1).getString("detour"))
        val dnsRules = dns.getJSONArray("rules")
        assertEquals("dns-tor", dnsRules.getJSONObject(dnsRules.length() - 1).getString("server"))
        val rules = strict.getJSONObject("route").getJSONArray("rules")
        val routeRules = (0 until rules.length()).map(rules::getJSONObject)
        val udp = routeRules.indexOfFirst { it.optString("network") == "udp" && it.optString("action") == "reject" }
        val direct = routeRules.indexOfFirst { it.optString("outbound") == "direct" }
        assertTrue(udp >= 0 && direct > udp)
        assertEquals("direct.example", routeRules[direct].getJSONArray("domain_suffix").getString(0))
        File("build/test-config").mkdirs()
        File("build/test-config/sing-box-strict.json").writeText(strict.toString(2))
    }

    @Test
    fun `writes configs for external validation`() {
        // Checked with the real sing-box binary: sing-box check -c <file>
        val dir = File("build/test-config")
        dir.mkdirs()
        File(dir, "sing-box.json").writeText(json)
        File(dir, "sing-box-direct-domains.json").writeText(SingBoxConfig.build(
            params.copy(directDomains = listOf("example.org"), allowLan = false, torPackages = listOf("com.termux")),
        ))
        File(dir, "sing-box-ipv6.json").writeText(SingBoxConfig.build(params.copy(ipv6 = true)))
        File(dir, "sing-box-apps.json").writeText(SingBoxConfig.build(params.copy(torPackages = listOf("com.termux"))))
        File(dir, "sing-box-dpi.json").writeText(SingBoxConfig.build(params.copy(ptProxy = SingBoxConfig.PtProxy(40000, "u", "p"))))
        File(dir, "sing-box-share.json").writeText(SingBoxConfig.build(params.copy(share = SingBoxConfig.Share(40001, SHARE_KEY))))
        File(dir, "sing-box-lanproxy.json").writeText(
            SingBoxConfig.build(params.copy(lanProxy = true, share = SingBoxConfig.Share(40001, SHARE_KEY))),
        )
        // A stable, full-size whitelist group must not depend on today's public subscription.
        val whitelist = List(12) { i ->
            app.plastun.vpn.VlessLink.parse(
                "vless://11111111-2222-3333-4444-555555555555@host-$i.example:443?security=tls&type=tcp",
                "wl-$i",
            )!!
        }
        val whitelistJson = SingBoxConfig.build(
            params.copy(ptProxy = SingBoxConfig.PtProxy(40000, "u", "p"), whitelist = whitelist),
        )
        File(dir, "sing-box-whitelist.json").writeText(whitelistJson)
        val outbounds = JSONObject(whitelistJson).getJSONArray("outbounds")
        val group = (0 until outbounds.length()).map { outbounds.getJSONObject(it) }.first { it.optString("tag") == "wl" }
        assertEquals(whitelist.size, group.getJSONArray("outbounds").length())

        // Also expose every usable bundled link for external validation, without testing remote data here.
        val bundled = File("../build/bundled-assets/bundled/whitelist-vless.txt")
        val bundledConfig = File(dir, "sing-box-whitelist-bundled.json")
        bundledConfig.delete()
        if (bundled.exists()) {
            val bundledOutbounds = bundled.readLines().mapIndexedNotNull { i, l ->
                app.plastun.vpn.VlessLink.parse(l, "wl-$i")
            }
            if (bundledOutbounds.isNotEmpty()) {
                bundledConfig.writeText(
                    SingBoxConfig.build(
                        params.copy(ptProxy = SingBoxConfig.PtProxy(40000, "u", "p"), whitelist = bundledOutbounds),
                    ),
                )
            }
        }
        File(dir, "pc.json").writeText(app.plastun.share.PcConfig.json(40001, SHARE_KEY))
        File(dir, "plastun-linux.sh").writeText(app.plastun.share.PcConfig.linuxScript(40001, SHARE_KEY))
        File(dir, "plastun-windows.ps1").writeText(app.plastun.share.PcConfig.windowsScript(40001, SHARE_KEY))
    }

    @Test
    fun `custom direct domains keep their name and cannot override explicit Tor or blocked LAN`() {
        val c = JSONObject(SingBoxConfig.build(
            params.copy(directDomains = listOf("example.org"), allowLan = false, torPackages = listOf("com.termux")),
        ))
        val dns = c.getJSONObject("dns").getJSONArray("rules")
        assertEquals("AAAA", dns.getJSONObject(0).getJSONArray("query_type").getString(0))
        assertEquals("dns-fake", dns.getJSONObject(1).getString("server"))
        val route = c.getJSONObject("route")
        val raw = route.getJSONArray("rules")
        val rules = (0 until raw.length()).map(raw::getJSONObject)
        val resolve = rules.indexOfFirst { it.optString("action") == "resolve" }
        val tor = rules.indexOfFirst { it.has("package_name") && it.optString("outbound") == "tor" }
        assertTrue(tor in 0 until resolve)
        assertEquals("dns-ru", rules[resolve].getString("server"))
        assertEquals("ipv4_only", rules[resolve].getString("strategy"))
        assertTrue(rules[resolve + 1].getJSONArray("rules").getJSONObject(1).getBoolean("ip_is_private"))
        assertEquals("direct", rules[resolve + 2].getString("outbound"))
        assertEquals("tor", route.getString("final"))
    }

    @Test
    fun `computer entry rejects non-local sources first`() {
        val c = JSONObject(SingBoxConfig.build(params.copy(share = SingBoxConfig.Share(40001, SHARE_KEY))))
        val inbound = c.getJSONArray("inbounds").getJSONObject(0)
        assertEquals("shadowsocks", inbound.getString("type"))
        assertEquals(SingBoxConfig.SHARE_METHOD, inbound.getString("method"))
        val first = c.getJSONObject("route").getJSONArray("rules").getJSONObject(0)
        assertEquals("reject", first.getString("action"))
        assertTrue(!first.getBoolean("source_ip_is_private"))
    }

    @Test
    fun `computer sends fake addresses to the phone before the private rule`() {
        val rules = JSONObject(app.plastun.share.PcConfig.json(40001, SHARE_KEY))
            .getJSONObject("route").getJSONArray("rules")
        val fake = (0 until rules.length()).indexOfFirst { rules.getJSONObject(it).has("ip_cidr") }
        val private = (0 until rules.length()).indexOfFirst { rules.getJSONObject(it).has("ip_is_private") }
        assertTrue(fake in 0 until private)
        assertEquals("fc00::/18", rules.getJSONObject(fake).getJSONArray("ip_cidr").getString(1))
    }

    @Test
    fun `computer installs the same sing-box version the app is built with`() {
        val env = File("../native/versions.env").readText()
        assertTrue(env.contains("SING_BOX_VERSION=v${app.plastun.share.PcConfig.SING_BOX_VERSION}\n"))
    }

    @Test
    fun `computer installers verify pinned downloads before unpacking`() {
        val linux = app.plastun.share.PcConfig.linuxScript(40001, SHARE_KEY)
        val windows = app.plastun.share.PcConfig.windowsScript(40001, SHARE_KEY)
        val linuxHashes = mapOf(
            "amd64" to "699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968",
            "arm64" to "436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26",
            "armv7" to "fd164ed45ebc784f657a3e1d0e0ad0f68afdcff864ee57122c2cfed3ddb80a00",
        )
        for ((arch, hash) in linuxHashes) {
            assertTrue("missing Linux $arch checksum", linux.contains("ARCH=$arch; SHA256=$hash"))
        }
        assertTrue(windows.contains("99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df"))
        assertTrue(windows.contains("8cd0a4d0cd8cd480be5731ac31f17038969a42d12add9feb6e031fd43d85bbae"))

        val linuxSteps = listOf("curl -fL", "sha256sum", "tar xzf", "install -m 755")
            .map { linux.indexOf(it) }
        assertTrue("Linux installer must verify before unpacking", linuxSteps.all { it >= 0 })
        assertTrue("Linux installer steps are out of order", linuxSteps == linuxSteps.sorted())
        assertTrue(!linux.contains("| tar"))
        assertTrue(linux.contains("trap 'rm -rf"))

        val windowsSteps = listOf("Invoke-WebRequest", "Get-FileHash", "Expand-Archive", "Copy-Item")
            .map { windows.indexOf(it) }
        assertTrue("Windows installer must verify before unpacking", windowsSteps.all { it >= 0 })
        assertTrue("Windows installer steps are out of order", windowsSteps == windowsSteps.sorted())
        assertTrue(windows.contains("throw 'sing-box checksum mismatch'"))
        assertTrue(windows.contains("} finally {"))
    }

    @Test
    fun `computer Windows starter uses ASCII relative config arguments`() {
        val script = app.plastun.share.PcConfig.windowsScript(40001, SHARE_KEY)
        assertTrue(script.contains("Push-Location -LiteralPath \$PSScriptRoot"))
        assertTrue(script.contains("& '.\\sing-box.exe' run -c '.\\config.json'"))
        assertTrue(!script.contains("run -c (Join-Path"))
    }

    @Test
    fun `hotspot proxy accepts only 192_168 clients`() {
        val c = JSONObject(SingBoxConfig.build(params.copy(lanProxy = true)))
        val inbound = c.getJSONArray("inbounds").getJSONObject(0)
        assertEquals("mixed", inbound.getString("type"))
        assertEquals(SingBoxConfig.LAN_PROXY_PORT, inbound.getInt("listen_port"))
        val first = c.getJSONObject("route").getJSONArray("rules").getJSONObject(0)
        assertEquals("reject", first.getString("action"))
        assertEquals("logical", first.getString("type"))
        val parts = first.getJSONArray("rules")
        assertEquals("proxy-in", parts.getJSONObject(0).getJSONArray("inbound").getString(0))
        assertTrue(parts.getJSONObject(1).getBoolean("invert"))
        assertEquals("192.168.0.0/16", parts.getJSONObject(1).getJSONArray("source_ip_cidr").getString(0))
    }

    @Test
    fun `hotspot-only proxy accepts the tethering subnets, or nobody while the hotspot is off`() {
        val on = JSONObject(SingBoxConfig.build(params.copy(lanProxy = true, lanProxySources = listOf("192.168.43.0/24"))))
        val rule = on.getJSONObject("route").getJSONArray("rules").getJSONObject(0)
        assertEquals("192.168.43.0/24", rule.getJSONArray("rules").getJSONObject(1).getJSONArray("source_ip_cidr").getString(0))
        val off = JSONObject(SingBoxConfig.build(params.copy(lanProxy = true, lanProxySources = emptyList())))
        val reject = off.getJSONObject("route").getJSONArray("rules").getJSONObject(0)
        assertEquals("proxy-in", reject.getJSONArray("inbound").getString(0))
        assertEquals("reject", reject.getString("action"))
        assertEquals("192.168.43.0/24", app.plastun.core.Tethering.subnetOf("192.168.43.1", 24))
        assertEquals("10.0.0.0/8", app.plastun.core.Tethering.subnetOf("10.20.30.40", 8))
        File("build/test-config").mkdirs()
        File("build/test-config/sing-box-lanproxy-off.json").writeText(off.toString(2))
    }

    @Test
    fun `white-list mode sends bridge connections to the VLESS group`() {
        val vless = app.plastun.vpn.VlessLink.parse(
            "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls&type=tcp", "wl-0",
        )!!
        val c = JSONObject(
            SingBoxConfig.build(params.copy(ptProxy = SingBoxConfig.PtProxy(40000, "u", "p"), whitelist = listOf(vless))),
        )
        val rule = c.getJSONObject("route").getJSONArray("rules").getJSONObject(0)
        assertEquals("wl", rule.getString("outbound"))
        assertTrue(c.getJSONArray("outbounds").toString().contains("\"urltest\""))
    }

    @Test
    fun `final outbound is tor, own app bypasses the tunnel`() {
        val route = config.getJSONObject("route")
        assertEquals("tor", route.getString("final"))
        val tun = config.getJSONArray("inbounds").getJSONObject(0)
        assertEquals("app.plastun", tun.getJSONArray("exclude_package").getString(0))
        // The app excludes itself, so only the userspace stack can complete TCP.
        assertEquals("gvisor", tun.getString("stack"))
        val tor = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("tor-unix", tor.getString("type"))
        assertEquals(params.torSocksSocket + ".route", tor.getString("route_file"))
    }

    @Test
    fun `per-app tor rule comes before the russian direct rules`() {
        val c = JSONObject(SingBoxConfig.build(params.copy(torPackages = listOf("com.termux"))))
        val rules = c.getJSONObject("route").getJSONArray("rules")
        val texts = (0 until rules.length()).map { rules.getJSONObject(it).toString() }
        val app = texts.indexOfFirst { it.contains("com.termux") && it.contains("\"outbound\":\"tor\"") }
        val udp = texts.indexOfFirst { it.contains("com.termux") && it.contains("\"network\":\"udp\"") }
        val ru = texts.indexOfFirst { it.contains("geoip-ru") }
        assertTrue(app in 0 until ru)
        assertTrue(udp in 0 until app)
        assertTrue(texts[udp].contains("\"action\":\"reject\""))
        // No package rule at all when nothing is chosen.
        assertTrue(!json.contains("package_name"))
    }

    @Test
    fun `anti-DPI entry is authenticated and fragments TLS as the first rule`() {
        val c = JSONObject(SingBoxConfig.build(params.copy(ptProxy = SingBoxConfig.PtProxy(40000, "u1", "p1"))))
        val pt = c.getJSONArray("inbounds").getJSONObject(0)
        assertEquals("pt-in", pt.getString("tag"))
        assertEquals("127.0.0.1", pt.getString("listen"))
        assertEquals("u1", pt.getJSONArray("users").getJSONObject(0).getString("username"))
        val rules = c.getJSONObject("route").getJSONArray("rules")
        assertTrue(rules.getJSONObject(1).getBoolean("tls_fragment"))
        assertEquals("direct", rules.getJSONObject(1).getString("outbound"))
        // Without anti-DPI there is no local TCP entry at all.
        assertTrue(!json.contains("pt-in"))
    }

    @Test
    fun `russian traffic goes direct before the QUIC reject`() {
        val rules = config.getJSONObject("route").getJSONArray("rules")
        val texts = (0 until rules.length()).map { rules.getJSONObject(it).toString() }
        val ruIndex = texts.indexOfFirst { it.contains("geoip-ru") }
        val quicIndex = texts.indexOfFirst { it.contains("\"port\":443") }
        assertTrue(ruIndex in 0 until quicIndex)
        assertTrue(texts[quicIndex].contains("reject"))
    }

    @Test
    fun `strict UDP is opt in and rejects the remaining UDP`() {
        fun lastUdp(strict: Boolean): JSONObject {
            val rules = JSONObject(SingBoxConfig.build(params.copy(strictUdp = strict)))
                .getJSONObject("route").getJSONArray("rules")
            return rules.getJSONObject(rules.length() - 1)
        }
        assertEquals("direct", lastUdp(false).getString("outbound"))
        assertEquals("reject", lastUdp(true).getString("action"))
        File("build/test-config").mkdirs()
        File("build/test-config/sing-box-strict-udp.json")
            .writeText(SingBoxConfig.build(params.copy(strictUdp = true)))
    }

    @Test
    fun `LAN access can be blocked without changing russian routes`() {
        val allowed = config.getJSONObject("route").getJSONArray("rules").toString()
        assertTrue(allowed.contains("\"ip_is_private\":true,\"outbound\":\"direct\""))
        val blocked = JSONObject(SingBoxConfig.build(params.copy(allowLan = false)))
        val rules = blocked.getJSONObject("route").getJSONArray("rules")
        assertTrue(rules.toString().contains("\"ip_is_private\":true,\"action\":\"reject\""))
        val fake = (0 until rules.length()).indexOfFirst { rules.getJSONObject(it).has("ip_cidr") }
        val lan = (0 until rules.length()).indexOfFirst { rules.getJSONObject(it).has("ip_is_private") }
        assertTrue("fake IPv6 must not be treated as LAN", fake in 0 until lan)
        assertEquals("tor", rules.getJSONObject(fake).getString("outbound"))
        File("build/test-config").mkdirs()
        File("build/test-config/sing-box-no-lan.json").writeText(blocked.toString(2))
    }

    @Test
    fun `blocked apps are rejected before sniff and DNS hijack`() {
        val rules = JSONObject(SingBoxConfig.build(params.copy(blockedPackages = listOf("com.blocked"))))
            .getJSONObject("route").getJSONArray("rules")
        val blocked = rules.getJSONObject(0)
        assertEquals("com.blocked", blocked.getJSONArray("package_name").getString(0))
        assertEquals("reject", blocked.getString("action"))
        assertEquals("sniff", rules.getJSONObject(1).getString("action"))
        assertEquals("hijack-dns", rules.getJSONObject(2).getString("action"))
        File("build/test-config").mkdirs()
        File("build/test-config/sing-box-blocked-app.json")
            .writeText(SingBoxConfig.build(params.copy(blockedPackages = listOf("com.blocked"))))
    }

    @Test
    fun `foreign names get fake IPs, russian names a russian resolver`() {
        val dns = config.getJSONObject("dns")
        val rules = dns.getJSONArray("rules")
        val last = rules.getJSONObject(rules.length() - 1)
        assertEquals("predefined", last.getString("action"))
        assertTrue(last.getBoolean("invert"))
        // Without IPv6 on the network: AAAA for Russian names is answered empty first.
        val first = dns.getJSONArray("rules").getJSONObject(0)
        assertEquals("predefined", first.getString("action"))
        assertEquals("AAAA", first.getJSONArray("query_type").getString(0))
        assertTrue(first.getJSONArray("domain_suffix").toString().contains("xn--p1ai"))
        val ruRule = dns.getJSONArray("rules").getJSONObject(2)
        assertEquals("dns-ru", ruRule.getString("server"))
        // With IPv6: no AAAA blocking, Russian names go straight to the Russian resolver.
        val withV6 = JSONObject(SingBoxConfig.build(params.copy(ipv6 = true)))
        assertEquals("dns-ru", withV6.getJSONObject("dns").getJSONArray("rules").getJSONObject(0).getString("server"))
        assertTrue(!withV6.toString().contains("\"strategy\""))
        assertTrue(!config.toString().contains("\"strategy\""))
    }
}