package app.plastun
import app.plastun.tor.TorPreview
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files
import java.io.File

class TorPreviewTest {
    @Test fun alternativeLocation(){
        assertEquals("NL",TorPreview.location("""{"ip":"8.8.8.8","country_code":"NL"}""".toByteArray()))
        assertNull(TorPreview.location("""{"ip":"127.0.0.1","country_code":"US"}""".toByteArray()))
    }
    @Test fun activeVlessRemainsVisibleWhileDirectoryIsEmpty() {
        val stats = JSONObject()
        val route = JSONObject("""{"Protocol":"vless","Country":"DE","MS":2478}""")
        app.plastun.ui.includeLiveVpn(stats,route)
        val rows = app.plastun.ui.countryChoices(stats,"auto")
        assertEquals(listOf("", "de"), rows.map { it.code })
        assertEquals(2478L, rows.last().latency)
        val empty = JSONObject()
        app.plastun.ui.includeLiveVpn(empty,route.put("Protocol","tor"))
        assertEquals(0,empty.length())
    }
    @Test fun australiaDoesNotEraseOtherCountriesOrSelectTheirRelays(){
        val dir=Files.createTempDirectory("tor-country-change").toFile()
        try {
            val all=mapOf("AU" to listOf("au"),"DE" to listOf("de"),"NL" to listOf("nl"))
            TorPreview.sweep(dir,all,{true},{},0L){it.uppercase() to 91L}
            val ranked=TorPreview.sweep(dir,mapOf("AU" to listOf("au")),{true},{},0L){"AU" to 42L}
            assertEquals(listOf("au"),ranked)
            val data=JSONObject(File(dir,"tor-countries.json").readText())
            assertEquals(42,data.getInt("AU"))
            assertEquals(91,data.getInt("DE"))
            assertEquals(91,data.getInt("NL"))
        } finally {dir.deleteRecursively()}
    }

    @Test fun probeDirectoriesArePrivateEvenAfterUpgrade() {
        val root=Files.createTempDirectory("tor-permissions")
        try {
            for(name in listOf("data","sockets")){
                val path=root.resolve(name)
                val dir=app.plastun.tor.BridgeProbe.privateDirectory(path.toFile())
                val privateMode=java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")
                assertEquals(privateMode,Files.getPosixFilePermissions(path))
                Files.setPosixFilePermissions(path,java.nio.file.attribute.PosixFilePermissions.fromString("rwxrwx--x"))
                app.plastun.tor.BridgeProbe.privateDirectory(dir)
                assertEquals(privateMode,Files.getPosixFilePermissions(path))
            }
        } finally { root.toFile().deleteRecursively() }
    }

    @Test fun keepsConsensusPriorityAndDoesNotPinMismatchedCountry(){
        val dir=Files.createTempDirectory("preview-order").toFile()
        try {
            val calls=mutableListOf<String>()
            val ranked=TorPreview.sweep(dir,linkedMapOf("NL" to listOf("z","a"),"DE" to listOf("b")),{true},{},0L){
                calls.add(it)
                if(it=="z") "FR" to 80L else null
            }
            assertEquals(listOf("z","b","a"),calls)
            assertTrue(ranked.isEmpty())
            assertEquals(80,JSONObject(File(dir,"tor-countries.json").readText()).getInt("FR"))
            assertEquals(0,JSONObject(File(dir,"tor-samples.json").readText()).length())
        } finally {dir.deleteRecursively()}
    }

    @Test fun recheckFastestRecentExitOnConnect(){
        val dir=Files.createTempDirectory("fastest").toFile()
        try {
            val rows=JSONObject()
            val ids=listOf("a","b","c","d")
            ids.zip(listOf(1000,10,0,100)).forEach { (id,t) ->
                val at=System.currentTimeMillis()-if(id=="b")1900000L else 0L
                rows.put(id,JSONObject().put("code","DE").put("ms",50).put("at",at)
                    .put("times",org.json.JSONArray(listOf(t,t,t))))
            }
            File(dir,"tor-samples.json").writeText(rows.toString())
            File(dir,"tor-pass.json").writeText(JSONObject().put("done",JSONObject().put("d","DE")).toString())
            val calls=mutableListOf<String>()
            TorPreview.sweep(dir,mapOf("DE" to ids),{true},{},0L,first=true,
                deep={_,_->listOf(200L,200L,200L)}){id->calls.add(id);"DE" to 45L}
            assertEquals(listOf("d"),calls)
        } finally { dir.deleteRecursively() }
    }

    @Test fun downloadBackupNeverMixesOrigins(){
        val visits=mutableListOf<String>()
        val samples=TorPreview.downloads { url,_ ->
            visits.add(url)
            if(visits.size==1)null else 12L
        }
        assertEquals(listOf(12L,12L,12L),samples)
        assertEquals(4,visits.size)
        assertEquals(1,visits.drop(1).distinct().size)
        assertNotEquals(visits.first(),visits.last())
        var count=0
        assertTrue(TorPreview.downloads { _,_-> if(++count==1) 8L else null }.isEmpty())
        assertEquals(2,count)
    }

    @Test fun backupLocation(){
        fun reply(ip:String)=JSONObject().put("ip",ip).put("cc","nl").toString().toByteArray()
        assertEquals("NL",TorPreview.location(reply("8.8.8.8")))
        for(ip in listOf("localhost","127.0.0.1","fc00::1","100.64.0.1","192.168.0.1"))
            assertNull(TorPreview.location(reply(ip)))
    }

    @Test fun onlyMeasuredPairs(){
        val data=JSONObject("""{"AU":{"tor":70,"vless":0},"DE":{"vless":130},"NL":{"unknown":2}}""")
        assertEquals(listOf("auto"),app.plastun.ui.vpnProtocolChoices(JSONObject(),""))
        assertEquals(emptyList<String>(),app.plastun.ui.vpnProtocolChoices(data,"au"))
        assertEquals(listOf("auto","vless"),app.plastun.ui.vpnProtocolChoices(data,"de"))
        val allTor=app.plastun.ui.countryChoices(JSONObject(),"tor")
        assertTrue(allTor.size>100 && allTor.any{it.matches("Австр") && it.code=="au"})
        val speeds=JSONObject("""{"AU":{"vless":45,"_speed:vless":950,"hysteria2":70,"_speed:hysteria2":2500},"DE":{"vless":10,"_speed:vless":1200}}""")
        val fastest=app.plastun.ui.countryChoices(speeds,"auto")[1]
        assertEquals("au",fastest.code)
        assertEquals(2500L,fastest.speed)
        assertEquals(70L,fastest.latency)
        assertEquals(listOf("HYSTERIA2 70 мс · 2,50 Мбит/с","VLESS 45 мс · 0,95 Мбит/с"),fastest.label().lines().drop(1))
        assertEquals(listOf("","de"),app.plastun.ui.countryChoices(data,"vless").map{it.code})
        assertEquals(listOf("tor"),app.plastun.ui.modeChoices(data,"au"))
        assertEquals(emptyList<String>(),app.plastun.ui.modeChoices(JSONObject(),""))
        for(protocol in listOf("tor","vless","hysteria2")){
            val stats=JSONObject().put("AU",JSONObject().put(protocol,42))
            assertTrue(protocol in app.plastun.ui.modeChoices(stats,"au"))
            assertFalse(protocol in app.plastun.ui.modeChoices(stats,"de"))
            assertEquals("au",app.plastun.ui.countryChoices(stats,protocol)[1].code)
            assertFalse("manual" in app.plastun.ui.modeChoices(stats,"au"))
        }
        data.getJSONObject("AU").put("_manual:vless",20)
        assertTrue("manual" in app.plastun.ui.modeChoices(data,"au"))
        assertFalse("vless" in app.plastun.ui.modeChoices(data,"au"))
        data.getJSONObject("AU").put("vless",20)
        assertTrue("vless" in app.plastun.ui.modeChoices(data,"AU"))
        assertEquals(listOf("","au","de"),app.plastun.ui.countryChoices(data,"vless").map{it.code})
    }

    @Test fun searchableLiveDirectory(){
        val data=JSONObject().put("DE",JSONObject().put("tor",4).put("http",2))
            .put("NL",JSONObject().put("vless",15))
        val rows=app.plastun.ui.countryChoices(data,"tor")
        assertEquals("",rows.first().code)
        assertEquals("de",rows[1].code)
        assertTrue(rows[1].matches("ГЕРМ"))
        assertTrue(rows[1].matches(" De "))
        assertTrue(rows[1].label().contains("TOR 4 мс"))
        assertFalse(rows[1].label().contains("HTTP"))
        assertEquals("nl",app.plastun.ui.countryChoices(data,"auto")[1].code)
    }

    @Test fun privacyAndModes(){
        val data=JSONObject()
        assertTrue(TorPreview.allowed(data,false,false))
        assertFalse(TorPreview.allowed(data,true,false))
        assertFalse(TorPreview.allowed(data,false,true))
        assertFalse(TorPreview.allowed(data.put("mode","vless"),false,false))
        assertTrue(TorPreview.allowed(data.put("mode","tor"),false,false))
        assertFalse(TorPreview.allowed(data.put("preview_enabled",false),false,false))
    }
    @Test fun measuredCountryOnly(){
        assertEquals("NL",TorPreview.location("ip=1.1.1.1\nloc=NL\n".toByteArray()))
        assertNull(TorPreview.location("loc=not-a-country".toByteArray()))
    }
    @Test fun preservesOtherProtocolsAndLiveTor(){
        val dir=Files.createTempDirectory("tor-preview").toFile()
        try{
            val file=File(dir,"tor-countries.json")
            file.writeText("""{"DE":150,"NL":135}""")
            val output=JSONObject("""{"DE":{"vless":27},"NL":{"tor":90}}""")
            TorPreview.merge(dir,output)
            assertEquals(150,output.getJSONObject("DE").getInt("tor"))
            assertEquals(27,output.getJSONObject("DE").getInt("vless"))
            assertEquals(90,output.getJSONObject("NL").getInt("tor"))
            assertTrue(file.setLastModified(1000))
            val expired=JSONObject()
            TorPreview.merge(dir,expired)
            assertEquals(0,expired.length())
        }finally{dir.deleteRecursively()}
    }

    @Test fun sweepIncludesEveryRelayAndLateWinner(){
        val dir=Files.createTempDirectory("tor-scan").toFile()
        try{
            val codes=listOf("AT","AU","BE","BG","BR","CA","CH","CZ","DE","DK","ES","FI","FR","GB","GR","HU","IT","JP","NL","NO","PL","PT","SE","US","ZA")
            val groups=codes.associateWith{listOf(it+"1",it+"2")}
            val calls=mutableListOf<String>()
            val result=TorPreview.sweep(dir,groups,{true},{},0L){id->
                calls.add(id)
                if(id=="BG1")null else id.take(2) to if(id=="ZA2")5L else 100L
            }
            assertEquals(codes.size*2,calls.size)
            assertEquals(codes.map{it+"1"},calls.take(codes.size))
            assertEquals("ZA2",result.first())
            assertFalse("BG1" in result)
            val next=mutableListOf<String>()
            TorPreview.sweep(dir,groups,{true},{},0L){id->next.add(id);null}
            assertEquals(groups.values.flatten().toSet(),next.toSet())
        }finally{dir.deleteRecursively()}
    }
    @Test fun cancelledSweepResumesWithUnvisitedCountries(){
        val dir=Files.createTempDirectory("tor-resume").toFile()
        try {
            val groups=listOf("AT","DE","ZA").associateWith{listOf(it)}
            var calls=0
            TorPreview.sweep(dir,groups,{calls<2},{},0L){calls++;it to 10L}
            val order=mutableListOf<String>()
            TorPreview.sweep(dir,groups,{true},{},0L){order.add(it);it to 10L}
            assertEquals(listOf("DE","ZA"),order)
        }finally{dir.deleteRecursively()}
    }

    @Test fun everyWorkingExitGetsDownloadsAndSurvivesAnOutage(){
        val dir=Files.createTempDirectory("tor-deep").toFile()
        try{
            val ids=(1..61).map{it.toString().padStart(3,'0')}
            val calls=mutableListOf<String>()
            fun scan(group:List<String>,fails:Set<String>){
                TorPreview.sweep(dir,mapOf("DE" to group),{true},{},0L,deep={id,_->
                    calls.add(id)
                    if(calls.size==2)assertTrue(File(dir,"tor-live.json").isFile)
                    listOf(10L,15L,20L)
                }){id->if(id in fails)null else "DE" to 40L}
            }
            fun stored()=JSONObject(File(dir,"tor-samples.json").readText()).has(ids.first())
            scan(ids,emptySet())
            assertEquals(ids,calls)
            scan(ids.drop(1),emptySet())
            assertTrue(stored())
            scan(ids,ids.toSet())
            assertTrue(stored())
            scan(ids,setOf(ids.first()))
            assertTrue(stored())
            scan(ids,setOf(ids.first()))
            assertFalse(stored())
        }finally{dir.deleteRecursively()}
    }
}
