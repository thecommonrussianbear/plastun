package app.plastun.ui

import android.app.AlertDialog
import android.content.Context
import android.view.View
import android.text.Editable
import android.text.TextWatcher
import android.widget.ArrayAdapter
import android.widget.EditText
import app.plastun.core.ProxyProfiles
import app.plastun.core.SharedPolicy
import app.plastun.tor.TorPreview
import java.io.File
import java.util.Locale
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class CountryChoice(val code:String, val name:String, val detail:String, val latency:Long,val speed:Long=0) {
    fun matches(query:String):Boolean {
        val q=query.trim()
        return q.isEmpty() || code.startsWith(q,true) || name.contains(q,true)
    }
    fun label()=if(latency==0L)name else code.uppercase()+" · "+name+detail
}

private val protocolsKnown=ProxyProfiles.modes.toSet()-setOf("auto","manual","mixed","proxy")

private fun available(mode:String,key:String):Boolean {
    val protocol=key.removePrefix("_manual:")
    return protocol in protocolsKnown && (mode=="manual")==key.startsWith("_manual:") &&
        ProxyProfiles.accepts(mode,protocol)
}

internal fun modeChoices(stats:JSONObject,country:String):List<String> {
    val found=mutableSetOf<String>()
    for(code in SharedPolicy.EXIT_COUNTRY_CODES){
        if(country.isNotBlank() && !country.equals(code,true))continue
        val data=stats.optJSONObject(code.uppercase())?:continue
        for(key in data.keys()){
            if(data.optLong(key)>0)found.add(key.lowercase())
        }
    }
    return ProxyProfiles.modes.filter { mode ->
        (mode=="mixed" && country.isBlank()) || found.any{available(mode,it)}
    }
}

internal fun countryChoices(stats:JSONObject,mode:String):List<CountryChoice> {
    val locale=Locale.forLanguageTag("ru")
    val rows=SharedPolicy.EXIT_COUNTRY_CODES.mapNotNull { code ->
        val data=stats.optJSONObject(code.uppercase())?:JSONObject()
        val name=Locale.Builder().setRegion(code.uppercase()).build().getDisplayCountry(locale)
        val protocols=data.keys().asSequence()
            .filter{available(mode,it.lowercase()) && data.optLong(it)>0}
            .sortedWith(compareByDescending<String>{data.optLong("_speed:"+it)}.thenBy{data.optLong(it)}).toList()
        if(protocols.isEmpty()){
            if(mode!="tor")return@mapNotNull null
            return@mapNotNull CountryChoice(code,name,"\nНет подтверждённого выхода",Long.MAX_VALUE)
        }
        val best=protocols.first()
        val speed=data.optLong("_speed:"+best)
        val rate=if(speed>0)String.format(locale,"%.2f Мбит/с · ",speed/1000.0) else ""
        val detail="\n"+rate+protocols.joinToString(" · "){it.removePrefix("_manual:").uppercase()+" "+data.getLong(it)+" мс"}
        CountryChoice(code,name,detail,data.getLong(best),speed)
    }
    return listOf(CountryChoice("","Авто","",0L))+rows.sortedWith(compareByDescending<CountryChoice>{it.speed}.thenBy{it.latency}.thenBy{it.name})
}

internal fun connectionTypes(stats:JSONObject,country:String):List<String> =
    if(country.isBlank() || "auto" in modeChoices(stats,country))listOf("auto","tor") else listOf("tor")

internal fun includeLiveVpn(stats: JSONObject, route: JSONObject) {
    val code = route.optString("Country").uppercase()
    val protocol = route.optString("Protocol").lowercase()
    val ms = route.optLong("MS")
    if (code.lowercase() !in SharedPolicy.EXIT_COUNTRY_CODES || protocol !in protocolsKnown ||
        protocol == "tor" || ms <= 0) return
    val row = stats.optJSONObject(code) ?: JSONObject()
    if (row.optLong(protocol) <= 0) {
        row.put(protocol, ms)
        val speed = route.optLong("SpeedKbps")
        if (speed > 0) row.put("_speed:$protocol", speed)
        stats.put(code, row)
    }
}

internal fun showRouteChoices(context:Context,scope:CoroutineScope,folder:File,mode:String,
                           strict:Boolean,typesFor:String?=null,advanced:Boolean=false,live:()->Boolean={false},select:(String)->Unit) {
    val search=EditText(context).apply {
        hint="Название или код страны"
        if(typesFor!=null)visibility=View.GONE
        setSingleLine(true)
    }
    val adapter=ArrayAdapter<String>(context,android.R.layout.simple_list_item_1)
    var all=emptyList<CountryChoice>()
    var visible=all
    fun draw(){
        val next=all.filter{it.matches(search.text.toString())}
        if(visible==next)return
        visible=next
        adapter.setNotifyOnChange(false)
        adapter.clear()
        adapter.addAll(visible.map{it.label()})
        adapter.notifyDataSetChanged()
    }
    search.addTextChangedListener(object:TextWatcher{
        override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int){}
        override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int){draw()}
        override fun afterTextChanged(s:Editable?){}
    })
    val dialog=AlertDialog.Builder(context).apply {
        if(typesFor==null)setCustomTitle(search) else setTitle("Тип подключения")
    }
        .setAdapter(adapter){_,i->visible.getOrNull(i)?.let{select(it.code)}}
        .setNegativeButton("Отмена",null).show()
    if (typesFor == null) {
        // AlertDialog only detects editors in its content, not in a custom title.
        dialog.window?.clearFlags(android.view.WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM)
        dialog.window?.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        search.setOnClickListener {
            search.requestFocus()
            search.post {
                if (dialog.isShowing && search.hasFocus()) {
                    context.getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                        ?.showSoftInput(search, android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT)
                }
            }
        }
    }
    val refresh=scope.launch {
        val source=File(folder,"countries.json")
        val tor=File(folder,"tor-countries.json")
        val route=File(folder,"route.json")
        var stamp:Triple<Long,Long,Long>?=null
        while(dialog.isShowing){
            val connected=!strict && live()
            val rows=withContext(Dispatchers.IO){
                val version=Triple(source.lastModified(),tor.lastModified(),if(connected)route.lastModified() else -1L)
                if(stamp==version)return@withContext null
                stamp=version
                val stats=if(strict) JSONObject() else runCatching{JSONObject(source.readText())}.getOrDefault(JSONObject())
                if(!strict)TorPreview.merge(folder,stats)
                if(connected)runCatching{includeLiveVpn(stats,JSONObject(route.readText()))}
                if(typesFor==null)countryChoices(stats,mode)
                else if(advanced){
                    val choices=modeChoices(stats,typesFor).filter{it!="mixed" && it!="tor"}
                    (if(typesFor.isBlank())(listOf("auto")+choices).distinct() else choices)
                        .map{CountryChoice(it,ProxyProfiles.protocolLabel(it),"",0L)}
                } else connectionTypes(stats,typesFor).map{CountryChoice(it,ProxyProfiles.typeLabel(it),"",0L)}
            }
            if(rows!=null && dialog.isShowing){
                all=rows
                if(typesFor!=null)dialog.setTitle(if(rows.isEmpty())"Сначала выберите страну «Авто»" else if(advanced)"Протокол VPN" else "Тип подключения")
                draw()
            }
            if(strict)break
            delay(2000)
        }
    }
    dialog.setOnDismissListener{refresh.cancel()}
}
