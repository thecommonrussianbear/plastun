package app.plastun.core

import java.io.*
import java.util.zip.ZipInputStream
import org.json.JSONArray
import org.json.JSONObject

internal object ProxyProfiles {
    val modes = SharedPolicy.MODE_LABELS.keys.toList()
    val strategies = SharedPolicy.STRATEGY_LABELS.keys.toList()
    fun modeLabel(key:String) = SharedPolicy.MODE_LABELS[key.lowercase()] ?: key.uppercase()
    val links = Regex("^(vless|trojan|vmess|ss|hysteria2|hy2|tuic|http|https|socks|socks5)://.+")
    fun accepts(mode: String, protocol: String) = when (mode) {
        "auto" -> protocol !in listOf("tor","socks","http")
        "mixed" -> protocol != "socks" && protocol != "http"
        "manual" -> protocol != "tor"
        "proxy" -> protocol != "vless" && protocol != "tor"
        else -> mode == protocol
    }
    private val routeRule=Regex("(favorite|block|pin):([0-9a-f]{16}|tor)")
    private fun validate(value: JSONObject) {
        require(value.optString("mode","mixed") in modes)
        require(value.optString("strategy","auto") in strategies)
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

    fun outbound(settings: File, dir: File, country: String, preview: Boolean): JSONObject? {
        val obj=load(settings)
        val mode=obj.optString("mode","mixed")
        if(mode=="tor" || preview && !obj.optBoolean("preview_enabled",true)) return null
        obj.remove("preview_enabled")
        return obj.put("type","plastun-profiles").put("tag","profiles").put("dir",dir.absolutePath)
            .put("country",country.uppercase()).put("mode",mode).put("preview",preview).put("watch",preview)
    }
    fun apply(config: String, paths: Paths, country: String, strict: Boolean): String {
        if(strict) return config
        val extra=outbound(paths.settings,File(paths.singBox,"profiles"),country,false) ?: return config
        val root=JSONObject(config)
        root.getJSONArray("outbounds").put(extra)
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
    fun canSkipTor(profile: JSONObject, torApps: Boolean): Boolean {
        if(torApps || profile.optString("mode","mixed")!="mixed") return false
        val rules=profile.optJSONArray("rules") ?: return true
        return (0 until rules.length()).none { rules.optString(it)=="pin:tor" }
    }
    fun readZip(input: InputStream): List<String> {
        var remaining=96*1024*1024
        var count=0
        var found=false
        val result=linkedSetOf<String>()
        val line=ByteArrayOutputStream()
        fun finish(){
            val text=line.toByteArray().decodeToString(throwOnInvalidSequence=true).removeSuffix("\r")
            line.reset()
            if(text.isBlank()) return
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
