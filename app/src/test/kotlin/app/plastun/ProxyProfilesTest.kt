package app.plastun
import app.plastun.core.*
import org.json.*
import org.junit.Test
import org.junit.Assert.*
import java.nio.file.Files
import java.io.ByteArrayOutputStream
import java.util.zip.*

class ProxyProfilesTest {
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

    @Test fun defaultsAndTor() {
        val tmp=Files.createTempDirectory("profile").toFile()
        try {
            val out=ProxyProfiles.outbound(tmp,tmp,"de",true)!!
            assertEquals("mixed",out.getString("mode"))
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
    @Test fun mixedFailure(){
        assertTrue(ProxyProfiles.canSkipTor(JSONObject(),false))
        assertFalse(ProxyProfiles.canSkipTor(JSONObject(),true))
        assertFalse(ProxyProfiles.canSkipTor(JSONObject().put("mode","tor"),false))
        assertFalse(ProxyProfiles.canSkipTor(JSONObject().put("rules",JSONArray().put("pin:tor")),false))
    }

    @org.junit.Test fun mixedStatusUsesActualProtocol(){
        val s=app.plastun.vpn.CoreStatus(phase=app.plastun.vpn.CorePhase.CONNECTED,profileMode="mixed",torSummary="TUIC · NL · 29 мс · 192.0.2.1")
        val view=app.plastun.vpn.StatusView.of(s)
        org.junit.Assert.assertTrue(view.tileSubtitle.startsWith("TUIC · NL"))
        org.junit.Assert.assertEquals(s.torSummary,view.notification)
        org.junit.Assert.assertFalse(app.plastun.vpn.StatusView.of(s.copy(phase=app.plastun.vpn.CorePhase.CONNECTING)).title.contains("TOR"))
    }
}
