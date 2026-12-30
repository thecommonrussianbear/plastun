package app.plastun.tor

import android.content.Context
import app.plastun.core.CustomBridges
import app.plastun.core.Options
import app.plastun.core.Paths
import app.plastun.core.SharedPolicy
import java.io.File
import org.json.JSONObject

internal object TorPreview {
    fun allowed(settings:JSONObject,strict:Boolean,whitelist:Boolean) =
        !strict && !whitelist && settings.optBoolean("preview_enabled",true) &&
            settings.optString("mode","auto") in setOf("auto","tor")

    fun downloads(measure:(String,Int)->Long?):List<Long>{
        val size=SharedPolicy.BRIDGE_DOWNLOAD_BYTES
        for(url in listOf(SharedPolicy.BRIDGE_DOWNLOAD_URL,"https://cdn.jsdelivr.net/gh/thecommonrussianbear/plastun@150d00c2a9be9ce6ac9f6d456b1bd3b8dd4f7f98/docs/screenshots/android.png")){
            val first=measure(url,size)?:continue
            // Compare three complete samples from one origin only.
            return listOf(first,measure(url,size)?:return emptyList(),measure(url,size)?:return emptyList())
        }
        return emptyList()
    }

    val traceUrls=listOf("https://ident.me/json","https://ipwho.is/")

    fun location(bytes:ByteArray):String? = runCatching {
        val text=bytes.decodeToString().trim()
        val (ip,code)=if(text.startsWith("{")){
            val value=JSONObject(text)
            value.getString("ip") to value.optString("cc").ifBlank { value.getString("country_code") }
        } else {
            val lines=text.lineSequence()
            fun field(key:String)=lines.first { it.startsWith("$key=") }.substringAfter('=').trim()
            field("ip") to field("loc")
        }
        // Accept numeric literals only. Never resolve a hostname supplied in a trace.
        require(if(':' in ip) ip.matches(Regex("[0-9a-fA-F:.]+")) else ip.matches(Regex("[0-9]{1,3}([.][0-9]{1,3}){3}")))
        val addr=java.net.InetAddress.getByName(ip)
        val raw=addr.address
        require(!addr.isAnyLocalAddress && !addr.isLoopbackAddress && !addr.isLinkLocalAddress &&
            !addr.isSiteLocalAddress && !addr.isMulticastAddress)
        if(raw.size==16)require((raw[0].toInt() and 254)!=252)
        else require(!(raw[0].toInt()==100 && raw[1].toInt() in 64..127))
        code.uppercase().takeIf { it.lowercase() in SharedPolicy.EXIT_COUNTRY_CODES }
    }.getOrNull()

    fun merge(folder:File,values:JSONObject) {
        runCatching {
            val source=File(folder,"tor-countries.json")
            if(System.currentTimeMillis()-source.lastModified() !in 0L..1799999L)return
            val report=JSONObject(source.readText())
            report.keys().forEach { code ->
                val row=values.optJSONObject(code)?:JSONObject()
                if(!row.has("tor") && report.optLong(code)>0)row.put("tor",report.getLong(code))
                values.put(code,row)
            }
        }
    }

    suspend fun measure(context:Context,paths:Paths,executable:File,options:Options.Snapshot,
                        settings:JSONObject,current:()->Boolean) {
        val own=CustomBridges(paths).bridges()
        val other=if(options.customBridgesOnly)emptyList() else
            Bridge.parseAll(paths.resource(SharedPolicy.BRIDGES).readText()).filterNot{it in own}
        val groups=(BridgeSelector.batches(own)+BridgeSelector.batches(other))
        if(groups.isEmpty() || !current())return
        val state=File(context.cacheDir,"preview-transport")
        val pt=Lyrebird(executable,state){}
        val probe=BridgeProbe(context,paths.resource(SharedPolicy.TOR_GEOIP),options.exitCountry,null){ android.util.Log.i("PlastunPreview",it) }
        try {
            val transports=if(groups.flatten().any{!it.isVanilla})pt.start() else emptyMap()
            for(group in groups){
                if(!current())break
                try {
                    if(probe.countries(group,transports,settings.optString("strategy")=="eco",current))break
                } catch(e:java.io.IOException) {
                    android.util.Log.w("PlastunPreview","Transport unavailable: "+e.javaClass.simpleName)
                }
            }
        } finally {pt.stop()}
    }

    private fun read(file:File)=runCatching{JSONObject(file.readText())}.getOrDefault(JSONObject())

    private fun save(folder:File,name:String,rows:JSONObject){
        val temp=File.createTempFile("exit-scan",".tmp",folder)
        try {
            temp.writeText(rows.toString())
            check(temp.renameTo(File(folder,name)))
        } finally {temp.delete()}
    }

    fun sweep(folder:File,groups:Map<String,List<String>>,current:()->Boolean,
              progress:(String)->Unit, pause:Long, budgetMs:Long=0L, pending:(Boolean)->Unit={},
              first:Boolean=false,deep:((String,Long)->List<Long>)?=null, probe:(String)->Pair<String,Long>?):List<String>{
        folder.mkdirs()
        // Interleave the countries so smaller ones are not starved.
        val order=groups.flatMap { (code,ids) ->
            ids.distinct().mapIndexed { depth,id -> Triple(depth,code,id) }
        }.sortedBy { it.first }.distinctBy { it.third }
        val checkpoint=read(File(folder,"tor-pass.json"))
        val prior=checkpoint.optJSONObject("done")?:JSONObject()
        val failed=checkpoint.optJSONObject("failed")?:JSONObject()
        var healthy=checkpoint.optBoolean("healthy")
        val done=order.mapNotNull{(_,code,id)->id.takeIf{prior.optString(id)==code}}.toMutableSet()
        if(done.size==order.size)done.clear()
        val started=System.nanoTime()
        var lastSave=started
        val old=read(File(folder,"tor-samples.json"))
        val samples=JSONObject()
        val now=System.currentTimeMillis()
        for((code,ids) in groups)for(id in ids){
            val row=old.optJSONObject(id)?:continue
            if(!row.optBoolean("miss") && !failed.has(id) && row.optString("code")==code && now-row.optLong("at") in 0L..1799999L && row.optLong("ms") in 1L..60000L)
                samples.put(id,row)
        }
        var connected=done.isNotEmpty() && checkpoint.optBoolean("connected")
        val priority=if(first){
            val cached=order.mapNotNull { (_,_,id) ->
                val row=samples.optJSONObject(id)?:return@mapNotNull null
                val times=row.optJSONArray("times")?:return@mapNotNull null
                if(times.length()!=3)return@mapNotNull null
                val durations=List(3){times.optLong(it)}
                if(durations.any{it !in 1L..60000L})return@mapNotNull null
                ExitSample(id,row.getLong("ms"),durations)
            }
            val ranked=ExitSample.rank(cached,null)
            if(!connected)ranked.firstOrNull()?.let{done.remove(it.id)}
            ranked.mapIndexed { index,row -> row.id to index }.toMap()
        }else emptyMap()
        val remaining=order.filterNot {it.third in done}
        val todo=if(priority.isEmpty())remaining else remaining.sortedBy{priority[it.third]?:Int.MAX_VALUE}
        // A country-specific consensus is only a selection filter. Preserve
        // other fresh measurements for display, never as selectable relays.
        val observed=mutableMapOf<String,Long>()
        val activeIds=order.mapTo(hashSetOf()){it.third}
        for (id in old.keys()) {
            if (id in activeIds || failed.has(id)) continue
            val row=old.optJSONObject(id) ?: continue
            val code=row.optString("code")
            val ms=row.optLong("ms")
            if (code in groups || row.optBoolean("miss") || ms !in 1L..60000L ||
                now-row.optLong("at") !in 0L..1799999L) continue
            observed[code]=minOf(observed[code] ?: Long.MAX_VALUE, ms)
        }
        val seen=observed.toMutableMap()
        samples.keys().forEach { id ->
            val row=samples.getJSONObject(id)
            val code=row.getString("code")
            seen[code]=minOf(seen[code]?:Long.MAX_VALUE,row.getLong("ms"))
        }
        fun persist(){
            val best=observed.toMutableMap()
            samples.keys().forEach { id ->
                val row=samples.getJSONObject(id)
                val code=row.getString("code")
                best[code]=minOf(best[code]?:Long.MAX_VALUE,row.getLong("ms"))
            }
            val state=JSONObject()
            if(done.size<order.size)order.forEach{(_,code,id)->if(id in done)state.put(id,code)}
            save(folder,"tor-samples.json",old)
            save(folder,"tor-countries.json",JSONObject(best.toMap()))
            save(folder,"tor-pass.json",JSONObject().put("done",state)
                .put("connected",connected && done.size<order.size)
                .put("failed",if(done.size<order.size)failed else JSONObject())
                .put("healthy",healthy && done.size<order.size).put("checked",done.size).put("total",order.size))
            lastSave=System.nanoTime()
        }
        for((index,entry) in todo.withIndex()){
            if(!current())break
            if(index>0 && budgetMs>0 && (System.nanoTime()-started)/1000000>=budgetMs)break
            val (_,code,id)=entry
            progress("Tor · "+code+" · "+(done.size+1)+"/"+order.size)
            val result=probe(id)
            if(!current())break
            samples.remove(id)
            var ready=false
            var line="Tor · "+(done.size+1)+"/"+order.size
            if(result!=null){
                val (actual,ms)=result
                if(actual!=code){
                    // A verified location is not proof of this relay's identity.
                    observed[actual]=minOf(ms,observed[actual]?:Long.MAX_VALUE)
                    seen[actual]=minOf(ms,seen[actual]?:Long.MAX_VALUE)
                    save(folder,"tor-countries.json",JSONObject(seen.toMap()))
                }
                if(actual==code){
                    healthy=true
                    failed.remove(id)
                    val row=JSONObject().put("code",code).put("ms",ms).put("at",System.currentTimeMillis())
                    samples.put(id,row)
                    old.put(id,row)
                    seen[code]=minOf(ms,seen[code]?:Long.MAX_VALUE)
                    save(folder,"tor-countries.json",JSONObject(seen.toMap()))
                    val times=deep?.invoke(id,ms).orEmpty()
                    if(!current())break
                    if(times.size==3){
                        ready=true
                        row.put("times",org.json.JSONArray(times))
                        val speed=SharedPolicy.BRIDGE_DOWNLOAD_BYTES*0.008/times.sorted()[1]
                        line+=" · $code · $ms мс · "+ "%.2f".format(speed)+" Мбит/с · "+(100*times.min()/times.max())+"%"
                        progress(line)
                    }
                }
            }else if(old.has(id))failed.put(id,true)
            if(first && ready)connected=true
            done.add(id)
            save(folder,"tor-live.json",JSONObject().put("text",line))
            if(index==0 || System.nanoTime()-lastSave>=15000000000L)persist()
            if(first && ready)break
            if(index<todo.lastIndex && pause>0)Thread.sleep(pause)
        }
        if(done.size==order.size && healthy)failed.keys().forEach { id ->
            if(id in done){
                val row=old.optJSONObject(id)
                if(row?.optBoolean("miss")==true)old.remove(id) else row?.put("miss",true)
            }
        }
        persist()
        pending(done.size<order.size)
        return samples.keys().asSequence().sortedBy{samples.getJSONObject(it).getLong("ms")}.toList()
    }
}
