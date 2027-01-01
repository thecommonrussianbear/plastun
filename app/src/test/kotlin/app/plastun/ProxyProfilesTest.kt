package app.plastun
import app.plastun.core.*
import org.json.*
import org.junit.Test
import org.junit.Assert.*
import java.nio.file.Files
import java.io.ByteArrayOutputStream
import java.util.zip.*

class ProxyProfilesTest {
    @Test fun failedProfileWriteLeavesNoTemporaryFileAndReleasesLock() {
        val dir = Files.createTempDirectory("profile-write").toFile()
        try {
            val target = dir.resolve("profiles.json")
            assertTrue(target.mkdir())
            assertTrue(runCatching { ProxyProfiles.save(dir, JSONObject()) }.isFailure)
            assertFalse(dir.resolve("profiles.tmp").exists())
            assertTrue(target.delete())
            ProxyProfiles.update(dir, "interval", 45)
            assertEquals(45, ProxyProfiles.load(dir).getInt("interval"))
        } finally { dir.deleteRecursively() }
    }

    @Test fun activeRouteBeforeRanking() {
        val live = JSONObject("""{"ID":"pl","Protocol":"vless","Country":"PL","MS":2300}""")
        val report = JSONObject("""{"Working":0,"Servers":[]}""")
        val row = ProxyProfiles.rankingRows(report,live).single()
        assertEquals("pl",row.first)
        assertFalse(ProxyProfiles.progressText(report,true).contains("Работают 0"))
        assertTrue(row.second.startsWith("Активен · PL VLESS"))
        assertEquals(0,report.getJSONArray("Servers").length())
        assertTrue(ProxyProfiles.rankingRows(report,JSONObject("""{"Recovering":true}""")).isEmpty())
        assertTrue(ProxyProfiles.rankingRows(report,null).isEmpty())
        report.getJSONArray("Servers").put(live)
        assertEquals(1,ProxyProfiles.rankingRows(report,live).size)
        assertFalse(ProxyProfiles.rankingRows(report,null).single().second.contains("Активен"))
    }

    @Test fun retiredRoutesAreNotShownAsActiveOrMeasured() {
        val retired = JSONObject("""{"ID":"old","Protocol":"shadowsocks"}""")
        val report = JSONObject().put("Servers", JSONArray().put(retired))
        assertNull(ProxyProfiles.liveVpn(retired))
        assertTrue(ProxyProfiles.rankingRows(report, retired).isEmpty())
    }

    @Test fun rankingSeparatesMetricsWithoutInventingStability() {
        val live = JSONObject("""{"ID":"a","Protocol":"hysteria2","Country":"DE","MS":35,"SpeedKbps":921,"IP":"192.0.2.4"}""")
        assertEquals(listOf("Активен · DE HYSTERIA2","35 мс · 921 кбит/с","192.0.2.4"),
            ProxyProfiles.rankingRows(JSONObject(),live).single().second.lines())
    }

    @Test fun counterIncludesUnlocatedRoutesOnce(){
        val data=JSONObject("""{"Checked":8,"Total":1612,"Working":3,"Countries":2,"Failed":5,"Unknown":1}""")
        val expected="Проверено 8/1612 · Работают 3 · Стран 2 · Ошибок 5"
        assertEquals(expected+"\nБез страны · 1",ProxyProfiles.progressText(data))
        assertEquals(expected,ProxyProfiles.progressText(data.put("Unknown",0)))
    }
    @Test fun recheckIsSeparateFromErrorsAndHiddenWhenZero() {
        val data=JSONObject("""{"Checked":8,"Total":1612,"Working":3,"Countries":2,"Failed":3,"Unstable":2,"Unknown":1}""")
        assertEquals("Проверено 8/1612 · Работают 3 · Стран 2 · Ошибок 3 · Перепроверка 2\nБез страны · 1",
            ProxyProfiles.progressText(data))
        data.put("Checked",6).put("Unstable",0)
        assertFalse(ProxyProfiles.progressText(data).contains("Перепроверка"))
    }
    @Test fun localCountryFilesInBothModes(){
        val root=Files.createTempDirectory("geo").toFile()
        try {
            for(preview in listOf(false,true)){
                val cfg=requireNotNull(ProxyProfiles.outbound(root.resolve("settings"),root.resolve("state"),"",preview))
                assertEquals(root.resolve("resources/tor-geoip").absolutePath,cfg.getString("geoip"))
                assertEquals(root.resolve("resources/tor-geoip6").absolutePath,cfg.getString("geoip6"))
            }
        } finally {root.deleteRecursively()}
    }
    @Test fun importPreservesLatestSettingsAndDeduplicates(){
        val dir=Files.createTempDirectory("merge").toFile()
        try{
            val a="hy2://a@example.org:443"
            val b="hy2://b@example.org:443"
            assertEquals(1,ProxyProfiles.mergeImported(dir,listOf(a,a)))
            ProxyProfiles.update(dir,"mode","vless")
            assertEquals(1,ProxyProfiles.mergeImported(dir,listOf(a,b)))
            assertEquals(0,ProxyProfiles.mergeImported(dir,listOf(b,a)))
            assertTrue(runCatching{ProxyProfiles.mergeImported(dir,listOf("broken"))}.isFailure)
            val saved=ProxyProfiles.load(dir)
            assertEquals("vless",saved.getString("mode"))
            assertEquals(2,saved.getJSONArray("imported").length())
        }finally{dir.deleteRecursively()}
    }

    @Test fun pruneConfirmedLinks(){
        val dir=Files.createTempDirectory("prune").toFile()
        try{
            val uri="hy2://pw@host:443"
            ProxyProfiles.save(dir,JSONObject().put("links",JSONArray().put(uri+"#label").put("sub+https://example.org")))
            val hash=java.security.MessageDigest.getInstance("SHA-256").digest(uri.toByteArray()).joinToString(""){"%02x".format(it)}
            java.io.File(dir,"removed-personal.json").writeText(JSONObject().put(hash,true).toString())
            ProxyProfiles.prunePersonal(dir,dir)
            assertEquals("sub+https://example.org",ProxyProfiles.load(dir).getJSONArray("links").getString(0))
        }finally{dir.deleteRecursively()}
    }

    @Test fun previewHasDirectDnsWithoutTunOrFakeIp() {
        val dir = Files.createTempDirectory("preview-dns").toFile()
        try {
            val preview = ProxyProfiles.outbound(dir, dir, "", true)!!
            val config = ProxyProfiles.previewConfig(preview)
            val dns = config.getJSONObject("dns")
            val server = dns.getJSONArray("servers").getJSONObject(0)
            assertEquals("udp", server.getString("type"))
            assertEquals(SharedPolicy.RU_DNS, server.getString("server"))
            assertEquals(server.getString("tag"), dns.getString("final"))
            assertEquals(server.getString("tag"), config.getJSONObject("route").getString("default_domain_resolver"))
            assertFalse(config.has("inbounds"))
            assertFalse(config.toString().contains("fakeip"))
            assertEquals("direct", config.getJSONArray("outbounds").getJSONObject(0).getString("type"))
            val active = ProxyProfiles.outbound(dir, dir, "", false)!!
            assertTrue(runCatching { ProxyProfiles.previewConfig(active) }.isFailure)
        } finally { dir.deleteRecursively() }
    }
    @Test fun onlyPublicVlessModesUseStarter() {
        for (mode in ProxyProfiles.modes) {
            val profile = JSONObject().put("mode",mode)
            assertEquals(mode in listOf("auto","vless"),ProxyProfiles.usesStarter(profile))
            assertFalse(ProxyProfiles.usesStarter(profile.put("strategy","private")))
        }
    }

    @Test fun pathsAreExplicitAndProtocolSurvives() {
        val dir=Files.createTempDirectory("routes").toFile()
        try {
            ProxyProfiles.save(dir, JSONObject().put("mode","vless"))
            assertTrue(ProxyProfiles.outbound(dir,dir,"",false)!!.getBoolean("assist_tls"))
            assertEquals("vless",ProxyProfiles.selectConnection(dir,"standalone"))
            assertNull(ProxyProfiles.outbound(dir,dir,"",true))
            ProxyProfiles.save(dir,ProxyProfiles.load(dir).put("connection","assisted"))
            assertEquals("vpn",ProxyProfiles.connection(ProxyProfiles.load(dir)))
            assertEquals("VPN",ProxyProfiles.typeLabel("vpn"))
            val assisted=ProxyProfiles.outbound(dir,dir,"",false)!!
            assertTrue(assisted.getBoolean("assist_tls"))
            assertFalse(assisted.has("connection"))
            assertEquals("vless",assisted.getString("mode"))
            assertEquals("vless",ProxyProfiles.selectConnection(dir,"vpn"))
            assertTrue(ProxyProfiles.outbound(dir,dir,"",false)!!.getBoolean("assist_tls"))
            assertTrue(runCatching{ProxyProfiles.selectConnection(dir,"unknown")}.isFailure)
        } finally { dir.deleteRecursively() }
    }

    @Test fun defaultsAndTor() {
        val tmp=Files.createTempDirectory("profile").toFile()
        try {
            val out=ProxyProfiles.outbound(tmp,tmp,"de",true)!!
            assertEquals("auto",out.getString("mode"))
            java.io.File(tmp,"profiles.json").writeText("""{"mode":"vmess","rules":["pin:0123456789abcdef"],"links":["ss://aes-256-gcm:pw@host:443","trojan://a@host:443","hy2://pw@host:443"]}""")
            val migrated=ProxyProfiles.outbound(tmp,tmp,"",false)!!
            assertEquals("auto",migrated.getString("mode"))
            assertEquals("hy2://pw@host:443",migrated.getJSONArray("links").getString(0))
            assertEquals(0,migrated.getJSONArray("rules").length())
            assertEquals("DE",out.getString("country"))
            ProxyProfiles.save(tmp,JSONObject().put("mode","tor"))
            assertNull(ProxyProfiles.outbound(tmp,tmp,"",false))
            ProxyProfiles.save(tmp,JSONObject().put("preview_enabled",false))
            assertNull(ProxyProfiles.outbound(tmp,tmp,"",true))
            assertNotNull(ProxyProfiles.outbound(tmp,tmp,"",false))
        }finally{tmp.deleteRecursively()}
    }
    private fun read(line:String,count:Int=1):List<String>{
        val bytes=ByteArrayOutputStream()
        val data=(line+"\n").toByteArray()
        ZipOutputStream(bytes).use{out->
            out.putNextEntry(ZipEntry("all.txt"))
            repeat(count){out.write(data)}
        }
        return ProxyProfiles.readZip(bytes.toByteArray().inputStream())
    }
    @Test fun importMerge(){
        assertEquals(listOf("hy2://a@host:443"),read("socks5://host:90\nhy2://a@host:443",2))
        assertTrue(runCatching{read("socks5://host:90")}.isFailure)
        assertTrue(runCatching{read("sub+https://host")}.isFailure)
    }
    @Test fun twentyThousandUniqueServersSurviveReimport(){
        val tmp = Files.createTempDirectory("large-import").toFile()
        try {
            val privateLink = "hy2://personal@private.invalid:443"
            ProxyProfiles.update(tmp, "links", JSONArray().put(privateLink))
            val links = (1..20000).map { "hy2://fixture$it@public.invalid:443" }
            val decoded = read(links.joinToString("\n"), 2)
            assertEquals(links, decoded)
            assertEquals(20000, ProxyProfiles.mergeImported(tmp, decoded))
            assertEquals(0, ProxyProfiles.mergeImported(tmp, decoded))
            val stored = ProxyProfiles.load(tmp)
            assertEquals(20000, stored.getJSONArray("imported").length())
            assertEquals(privateLink, stored.getJSONArray("links").getString(0))
        } finally {
            tmp.deleteRecursively()
        }
    }
    @Test fun largeArchive(){
        val line="hy2://"+"x".repeat(8170)+"@host:443"
        assertEquals(listOf(line),read(line,4100))
        assertTrue(runCatching{read(line,8200)}.isFailure)
    }
    @Test fun countryProtocolsFollowCore(){
        val allowed=listOf("vless","hysteria2")
        val all=allowed+listOf("tor","shadowsocks","vmess","trojan","tuic","http","socks")
        for(mode in listOf("auto","manual"))assertEquals(allowed,all.filter{ProxyProfiles.accepts(mode,it)})
        assertEquals(listOf("tor"),all.filter{ProxyProfiles.accepts("tor",it)})
    }
    @Test fun badSettings(){
        val tmp=Files.createTempDirectory("tmp").toFile()
        try{for(v in listOf(JSONObject().put("mode","bogus"),JSONObject().put("strategy","invalid"),JSONObject().put("links",JSONArray().put("sub+https://"))))
            assertTrue(runCatching{ProxyProfiles.save(tmp,v)}.isFailure)
        }finally{tmp.deleteRecursively()}
    }
    @Test fun savedProfilesValidatePublicAndPrivateInputsSeparately(){
        val tmp=Files.createTempDirectory("profiles").toFile()
        try{
            val valid=JSONObject().put("links",JSONArray().put("sub+https://example.org/list"))
                .put("rules",JSONArray().put("pin:tor").put("favorite:0123456789abcdef"))
                .put("imported",JSONArray().put("hy2://pw@example.org:443")).put("interval",15)
            ProxyProfiles.save(tmp,valid)
            for((key,value) in listOf("rules" to JSONArray().put("pin:any"),"interval" to 5.5,
                "imported" to JSONArray().put("sub+https://example.org/list"),
                "imported" to JSONArray().put(42),"imported" to JSONArray().put("https://a\nhttps://b"))){
                assertTrue(runCatching{ProxyProfiles.save(tmp,JSONObject(valid.toString()).put(key,value))}.isFailure)
            }
            assertEquals(15,ProxyProfiles.load(tmp).getInt("interval"))
        }finally{tmp.deleteRecursively()}
    }
    @Test fun noTorFallback(){
        for(mode in ProxyProfiles.modes){
            assertEquals(mode=="tor",ProxyProfiles.needsTor(mode,false))
            assertTrue(ProxyProfiles.needsTor(mode,true))
        }
    }

    @org.junit.Test fun vpnStatusUsesActualProtocol(){
        val s=app.plastun.vpn.CoreStatus(phase=app.plastun.vpn.CorePhase.CONNECTED,profileMode="auto",torSummary="TUIC · NL · 29 мс · 192.0.2.1")
        val view=app.plastun.vpn.StatusView.of(s)
        org.junit.Assert.assertTrue(view.tileSubtitle.startsWith("TUIC · NL"))
        org.junit.Assert.assertEquals(s.torSummary,view.notification)
        org.junit.Assert.assertFalse(app.plastun.vpn.StatusView.of(s.copy(phase=app.plastun.vpn.CorePhase.CONNECTING)).title.contains("TOR"))
    }
}
