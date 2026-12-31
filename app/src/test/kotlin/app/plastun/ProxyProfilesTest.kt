package app.plastun
import app.plastun.core.*
import org.json.*
import org.junit.Test
import org.junit.Assert.*
import java.nio.file.Files
import java.io.ByteArrayOutputStream
import java.util.zip.*

class ProxyProfilesTest {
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
            val a="trojan://a@example.org:443"
            val b="trojan://b@example.org:443"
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
            val uri="trojan://pw@host:443"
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
    @Test fun defaultsAndTor() {
        val tmp=Files.createTempDirectory("profile").toFile()
        try {
            val out=ProxyProfiles.outbound(tmp,tmp,"de",true)!!
            assertEquals("auto",out.getString("mode"))
            ProxyProfiles.save(tmp,JSONObject("""{"mode":"mixed","rules":["pin:tor"]}"""))
            val migrated=ProxyProfiles.outbound(tmp,tmp,"",false)!!
            assertEquals("auto",migrated.getString("mode"))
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
        assertEquals(listOf("socks5://host:90"),read("socks5://host:90",2))
        assertTrue(runCatching{read("sub+https://host")}.isFailure)
    }
    @Test fun twentyThousandUniqueServersSurviveReimport(){
        val tmp = Files.createTempDirectory("large-import").toFile()
        try {
            val privateLink = "trojan://personal@private.invalid:443"
            ProxyProfiles.update(tmp, "links", JSONArray().put(privateLink))
            val links = (1..20000).map { "trojan://fixture$it@public.invalid:443" }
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
        val line="trojan://"+"x".repeat(8170)+"@host:443"
        assertEquals(listOf(line),read(line,4100))
        assertTrue(runCatching{read(line,8200)}.isFailure)
    }
    @Test fun countryProtocolsFollowCore(){
        fun filtered(mode:String)=listOf("tor","vless","trojan","http","socks").filter{ProxyProfiles.accepts(mode,it)}
        assertEquals(listOf("tor","vless","trojan"),filtered("mixed"))
        assertEquals(listOf("vless","trojan"),filtered("auto"))
        assertEquals(listOf("trojan","http","socks"),filtered("proxy"))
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
                .put("imported",JSONArray().put("trojan://pw@example.org:443")).put("interval",15)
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
