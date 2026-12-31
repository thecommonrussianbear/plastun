package app.plastun.core

import java.io.*
import java.util.zip.ZipInputStream
import org.json.JSONArray
import org.json.JSONObject

internal object ProxyProfiles {
    fun liveVpn(route: JSONObject?): JSONObject? = route?.takeIf {
        it.optString("ID").isNotBlank() && it.optString("Protocol").isNotBlank() &&
            it.optString("Protocol") != "tor" && !it.optBoolean("Recovering")
    }

    // A verified route may already carry traffic while its speed test runs.
    // This is a display-only merge. Never write it to the measured ranking.
    fun rankingRows(report: JSONObject, route: JSONObject?): List<Pair<String, String>> {
        val live = liveVpn(route)
        val rows = report.optJSONArray("Servers") ?: JSONArray()
        val activeId = live?.optString("ID")
        val measured = (0 until rows.length()).mapNotNull { rows.optJSONObject(it) }
        val ordered = listOfNotNull(live) + measured.filterNot { it.optString("ID") == activeId }
        return ordered.mapNotNull { r ->
            val id = r.optString("ID")
            if (id.isBlank()) return@mapNotNull null
            val speed = r.optLong("SpeedKbps")
            val label = buildString {
                if (id == activeId) {
                    append("Активен · ")
                    if (r.optBoolean("Limited")) append("Ограниченное соединение · ")
                }
                append(r.optString("Country").ifBlank { "Без страны" })
                append(" " + r.optString("Protocol").uppercase())
                append(" · " + r.optLong("MS") + " мс")
                if (speed > 0) append(" · $speed кбит/с · " + r.optLong("Stability") + "%")
                else if (id == activeId) append(" · скорость не измерена")
                if (r.optString("IP").isNotBlank()) append("\n" + r.optString("IP"))
            }
            id to label
        }
    }

    fun progressText(data: JSONObject, active: Boolean = false): String = buildString {
        append("Проверено ${data.optInt("Checked")}/${data.optInt("Total")}")
        if (active && data.optInt("Working") == 0) append(" · Есть активный маршрут · Проверка продолжается")
        else append(" · Работают ${data.optInt("Working")}")
        append(" · Стран ${data.optInt("Countries")} · Ошибок ${data.optInt("Failed")}")
        val recheck = data.optInt("Unstable")
        if (recheck > 0) append(" · Перепроверка $recheck")
        if (data.optInt("Unknown") > 0) append("\nБез страны · ${data.optInt("Unknown")}")
    }

    val modes = SharedPolicy.MODE_LABELS.keys.toList()
    val strategies = SharedPolicy.STRATEGY_LABELS.keys.toList()
    fun typeLabel(mode:String) = when(mode) {
        "tor" -> "Tor"
        "standalone" -> "Anti-DPI"
        else -> "VPN(+Anti-DPI)"
    }

    fun connection(settings: JSONObject): String {
        val protocol = settings.optString("mode","auto")
        if (protocol == "tor") return protocol
        return if (settings.optString("connection")=="standalone") "standalone" else "vpn"
    }

    @Synchronized fun selectConnection(dir: File, choice: String) {
        require(choice in listOf("tor","vpn","standalone"))
        val settings = load(dir)
        if (choice == "tor") settings.put("mode","tor")
        else {
            if (settings.optString("mode") == "tor") settings.put("mode","auto")
            settings.put("connection",choice)
        }
        save(dir,settings)
    }
    fun protocolLabel(mode:String)=if(mode=="auto")"По скорости" else modeLabel(mode)
    fun modeLabel(key:String) = SharedPolicy.MODE_LABELS[key.lowercase()] ?: key.uppercase()
    val links = Regex("^(vless|ss|hysteria2|hy2)://.+")
    private val retiredLink = Regex("^(trojan|vmess|tuic|http|https|socks|socks5)://.+")
    private val vpnProtocols = setOf("vless","hysteria2","shadowsocks")
    fun accepts(mode: String, protocol: String) =
        if (protocol=="tor") mode=="tor"
        else protocol in vpnProtocols && (mode=="auto" || mode=="manual" || mode==protocol)
    private val routeRule=Regex("(favorite|block|pin):([0-9a-f]{16}|tor)")
    private fun validate(value: JSONObject) {
        require(value.optString("mode","auto") in modes)
        require(value.optString("strategy","auto") in strategies)
        require(value.optString("connection","vpn") in listOf("vpn","standalone","assisted"))
        if (value.has("preview_enabled")) require(value.get("preview_enabled") is Boolean)
        if(value.has("interval")) require(value.get("interval") is Int && value.getInt("interval") in 5..1440)
        if(value.has("rules")){
            val rules=value.getJSONArray("rules")
            for(i in 0 until rules.length())require(routeRule.matches(rules.get(i) as String))
        }
        var subscriptions = 0
        for(key in listOf("links","imported")) {
            if(!value.has(key))continue
            val servers=value.getJSONArray(key)
            for (i in 0 until servers.length()) {
                val link=servers.get(i) as String
                require(link.toByteArray().size <= 16384 && link.none { it in "\r\n\u0000" })
                if (key=="links" && link.startsWith("sub+https://")) {
                    subscriptions++
                    require(!java.net.URI(link.drop(4)).host.isNullOrEmpty() && subscriptions <= 8)
                } else require(links.matches(link))
            }
        }
    }
    fun load(dir: File): JSONObject {
        val file = File(dir,"profiles.json")
        val obj = if(file.exists()) JSONObject(file.readText()) else JSONObject()
        if (obj.optString("mode") in setOf("mixed","proxy","vmess","trojan","tuic","http","socks")) {
            obj.put("mode","auto")
            obj.optJSONArray("rules")?.let { rules ->
                for (i in rules.length()-1 downTo 0) if (rules.optString(i).startsWith("pin:")) rules.remove(i)
            }
        }
        for (key in listOf("links","imported")) obj.optJSONArray(key)?.let { rows ->
            for (i in rows.length()-1 downTo 0) if (retiredLink.matches(rows.optString(i))) rows.remove(i)
        }
        validate(obj)
        return obj
    }
    @Synchronized fun save(dir: File, value: JSONObject) {
        validate(value)
        dir.mkdirs()
        val temp = File(dir,"profiles.tmp")
        temp.writeText(value.toString())
        check(temp.renameTo(File(dir,"profiles.json")))
    }
    @Synchronized fun update(dir: File, key: String, value: Any) {
        save(dir,load(dir).put(key,value))
    }

    // Read the latest revision after the document picker and ZIP decoding finish.
    @Synchronized fun mergeImported(dir: File, links: List<String>): Int {
        val current=load(dir)
        val old=current.optJSONArray("imported") ?: JSONArray()
        val merged=linkedSetOf<String>()
        for(i in 0 until old.length()) merged.add(old.getString(i))
        val before=merged.size
        merged.addAll(links)
        val added=merged.size-before
        if(added>0) save(dir,current.put("imported",JSONArray(merged)))
        return added
    }

    @Synchronized fun prunePersonal(settings:File,folder:File) {
        val marker=File(folder,"removed-personal.json")
        if(!marker.isFile)return
        val evidence=marker.readText()
        val gone=JSONObject(evidence)
        val obj=load(settings)
        val links=obj.optJSONArray("links")?:JSONArray()
        val before=links.length()
        for(i in before-1 downTo 0){
            val link=links.getString(i).substringBefore("#").trim()
            if(link.startsWith("sub+"))continue
            val hash=java.security.MessageDigest.getInstance("SHA-256").digest(link.toByteArray())
                .joinToString(""){"%02x".format(it)}
            if(gone.optBoolean(hash))links.remove(i)
        }
        if(links.length()!=before)save(settings,obj)
        if(marker.readText()==evidence)marker.delete()
    }

    fun outbound(settings: File, dir: File, country: String, preview: Boolean): JSONObject? {
        val obj=load(settings)
        val mode=obj.optString("mode","auto")
        if(mode=="tor" || preview && !obj.optBoolean("preview_enabled",true)) return null
        val choice=connection(obj)
        if (choice=="standalone") return null
        obj.remove("connection")
        obj.remove("igareck")
        obj.put("assist_tls",true)
        obj.remove("preview_enabled")
        val rules=obj.optJSONArray("rules")
        if(rules!=null)for(i in rules.length()-1 downTo 0)if(rules.optString(i)=="pin:tor")rules.remove(i)
        val resources = File(settings.parentFile, "resources")
        return obj.put("geoip",File(resources,SharedPolicy.TOR_GEOIP).absolutePath)
            .put("geoip6",File(resources,SharedPolicy.TOR_GEOIP6).absolutePath)
            .put("type","plastun-profiles").put("tag","profiles").put("dir",dir.absolutePath)
            .put("country",country.uppercase()).put("mode",mode).put("preview",preview).put("watch",preview)
    }
    private fun JSONArray.addStream(standalone:Boolean=false) = put(JSONObject().put("type","plastun-stream").put("tag","plastun-stream").put("standalone",standalone))

    private fun JSONArray.withProfiles(extra: JSONObject): JSONArray {
        if (extra.optBoolean("assist_tls")) {
            addStream()
            put(JSONObject().put("type","plastun-stream").put("tag","plastun-ss").put("opaque",true))
        }
        return put(extra)
    }

    fun previewConfig(extra: JSONObject): JSONObject {
        require(extra.optBoolean("preview") && extra.optBoolean("watch"))
        val resolver = JSONObject().put("type", "udp").put("tag", "dns-ru").put("server", SharedPolicy.RU_DNS)
        return JSONObject()
            .put("log", JSONObject().put("disabled", true))
            .put("dns", JSONObject().put("servers", JSONArray().put(resolver)).put("final", "dns-ru"))
            .put("route", JSONObject().put("default_domain_resolver", "dns-ru"))
            .put("outbounds", JSONArray().put(JSONObject().put("type", "direct").put("tag", "direct")).withProfiles(extra))
    }

    // Explicit opt-in, no external VPN. Keep package, DNS and LAN policies.
    internal fun standalone(config: String): String {
        val root=JSONObject(config)
        val route=root.getJSONObject("route")
        val rules=route.getJSONArray("rules")
        // Never override an explicit protected destination. Abort before
        // startup when the base policy needs a protected FakeIP route.
        check((0 until rules.length()).none {
            val r=rules.getJSONObject(it)
            r.has("ip_cidr") && r.optString("outbound")=="tor"
        }) { "Anti-DPI несовместим с текущей политикой FakeIP. Выберите VPN." }
        root.getJSONArray("outbounds").addStream(standalone=true)
        rules.put(JSONObject().put("network","tcp").put("action","route")
            .put("outbound","plastun-stream"))
        route.put("final","direct")
        return root.toString()
    }

    fun apply(config: String, paths: Paths, country: String, strict: Boolean): String {
        if(strict) return config
        if(connection(load(paths.settings))=="standalone") return standalone(config)
        val extra=outbound(paths.settings,File(paths.singBox,"profiles"),country,false) ?: return config
        if (extra.optString("mode") in setOf("mixed","auto","vless") && extra.optString("strategy") != "private") {
            extra.put("starter", paths.resource(BundledResources.WHITELIST_VLESS).absolutePath)
        }
        val root=JSONObject(config)
        root.getJSONArray("outbounds").withProfiles(extra)
        val route=root.getJSONObject("route")
        route.put("final","profiles")
        val rules=route.getJSONArray("rules")
        for(i in 0 until rules.length()) {
            val rule=rules.getJSONObject(i)
            if(rule.has("ip_cidr") && rule.optString("outbound")=="tor") rule.put("outbound","profiles")
        }
        return root.toString()
    }
    fun archive(dir: File, value: JSONObject): File {
        val servers=value.optJSONArray("links") ?: JSONArray()
        if(servers.length()==0) return File(dir,"public-lists.zip")
        val text=(0 until servers.length()).joinToString("\n"){servers.getString(it)}
        val hash=java.security.MessageDigest.getInstance("SHA-256").digest(text.toByteArray())
        val suffix=hash.take(16).joinToString(""){"%02x".format(it.toInt() and 255)}
        return File(dir,"public-lists-$suffix.zip")
    }
    fun needsTor(mode:String,torApps:Boolean)=mode=="tor" || torApps
    fun readZip(input: InputStream): List<String> {
        var remaining=96*1024*1024
        var count=0
        var found=false
        val result=linkedSetOf<String>()
        val line=ByteArrayOutputStream()
        fun finish(){
            val text=line.toByteArray().decodeToString(throwOnInvalidSequence=true).removeSuffix("\r")
            line.reset()
            if(text.isBlank() || retiredLink.matches(text)) return
            require(text.toByteArray().size<=16384 && links.matches(text) && '\u0000' !in text)
            result.add(text)
        }
        ZipInputStream(input).use { zip ->
            val buf=ByteArray(16384)
            while(true) {
                val entry=zip.nextEntry ?: break
                require(++count<=32)
                val target=entry.name=="all.txt"
                if(target){ require(!found); found=true }
                var size=0
                while(true) {
                    val n=zip.read(buf)
                    if(n<0) break
                    remaining-=n
                    require(remaining>=0)
                    if(!target) continue
                    size+=n
                    require(size<=64*1024*1024)
                    var start=0
                    for(i in 0 until n) if(buf[i]==10.toByte()) {
                        line.write(buf,start,i-start)
                        require(line.size()<=16385)
                        finish()
                        start=i+1
                    }
                    line.write(buf,start,n-start)
                    require(line.size()<=16385)
                }
                if(target && line.size()>0) finish()
            }
        }
        require(found && result.isNotEmpty())
        return result.toList()
    }
}
