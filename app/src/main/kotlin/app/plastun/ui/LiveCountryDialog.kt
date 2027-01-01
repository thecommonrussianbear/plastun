package app.plastun.ui

import android.app.AlertDialog
import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import android.widget.AbsListView
import androidx.core.content.edit
import android.text.SpannableString
import android.text.style.RelativeSizeSpan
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

private val protocolsKnown=ProxyProfiles.modes.toSet()-setOf("auto","manual")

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
        found.any{available(mode,it)}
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
        val detail=protocols.joinToString("\n",prefix="\n"){key->
            val kbps=data.optLong("_speed:$key")
            val rate=if(kbps>0)String.format(locale," · %.2f Мбит/с",kbps/1000.0) else ""
            key.removePrefix("_manual:").uppercase()+" "+data.getLong(key)+" мс"+rate
        }
        CountryChoice(code,name,detail,data.getLong(best),speed)
    }
    return listOf(CountryChoice("","Авто","",0L))+rows.sortedWith(compareByDescending<CountryChoice>{it.speed}.thenBy{it.latency}.thenBy{it.name})
}

internal fun vpnProtocolChoices(stats: JSONObject, country: String): List<String> {
    val measured = modeChoices(stats, country).filterNot { it == "tor" }
    return if (country.isBlank() && "auto" !in measured) listOf("auto") + measured else measured
}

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

internal class RouteAdapter(context: Context): ArrayAdapter<String>(context,android.R.layout.simple_list_item_1){
    override fun getView(position:Int,convertView:View?,parent:ViewGroup):View {
        val row=super.getView(position,convertView,parent) as TextView
        val label=getItem(position).orEmpty()
        val start=label.indexOf('\n')
        val pad=(10*context.resources.displayMetrics.density).toInt()
        row.setPaddingRelative(2*pad,pad,2*pad,pad)
        row.setSingleLine(false)
        row.layoutParams?.height=ViewGroup.LayoutParams.WRAP_CONTENT
        row.ellipsize=null
        row.setBackgroundColor(if(position%2==0) 0 else
            (row.currentTextColor and 0x00ffffff) or 0x10000000)
        if(start>=0)row.text=SpannableString(label.replace(Regex("(?m)^(VLESS|HYSTERIA2|TOR) "),"$1\t")).apply {
            setSpan(android.text.style.TabStopSpan.Standard((row.textSize*5.2).toInt()),start+1,length,android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            setSpan(android.text.style.StyleSpan(android.graphics.Typeface.BOLD),0,start,android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            setSpan(RelativeSizeSpan(0.76f),start+1,length,android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        return row
    }
}

internal fun stableChoices(before:List<CountryChoice>,fresh:List<CountryChoice>):List<CountryChoice> {
    if(before.isEmpty())return fresh
    val order=before.mapIndexed { i,row -> row.code to i }.toMap()
    return fresh.sortedBy{order[it.code] ?: Int.MAX_VALUE}
}

internal fun showRouteChoices(context:Context,scope:CoroutineScope,folder:File,mode:String,
                           strict:Boolean,typesFor:String?=null,selected:String="",live:()->Boolean={false},select:(String)->Unit) {
    val search=EditText(context).apply {
        hint="Название или код страны"
        if(typesFor!=null)visibility=View.GONE
        setSingleLine(true)
    }
    val adapter = if (typesFor == null) RouteAdapter(context)
        else ArrayAdapter<String>(context,android.R.layout.simple_list_item_1)
    val prefs=context.getSharedPreferences("country_shortcuts",Context.MODE_PRIVATE)
    val favorites=prefs.getStringSet("favorites",emptySet()).orEmpty().toMutableSet()
    var all=emptyList<CountryChoice>()
    var visible=all
    fun draw(force:Boolean=false){
        val next=all.filter{it.matches(search.text.toString())}.sortedBy {
            when { typesFor!=null || it.code.isEmpty()->0; it.code in favorites->1; else->2 }
        }
        if(!force && visible==next)return
        visible=next
        adapter.setNotifyOnChange(false)
        adapter.clear()
        adapter.addAll(visible.map { row ->
            val label=row.label()
            val mark=if(row.code==(if(typesFor==null)selected else mode)) "  ✓" else ""
            val extra=if(typesFor==null && row.code.isNotEmpty())
                "  "+flag(row.code)+(if(row.code in favorites)"  ★" else "") else ""
            label.substringBefore('\n')+extra+mark+label.removePrefix(label.substringBefore('\n'))
        })
        adapter.notifyDataSetChanged()
    }
    search.addTextChangedListener(object:TextWatcher{
        override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int){}
        override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int){draw()}
        override fun afterTextChanged(s:Editable?){}
    })
    val dialog=AlertDialog.Builder(context).apply {
        if(typesFor==null)setCustomTitle(search) else setTitle("Протокол VPN")
    }
        .setAdapter(adapter){_,i->visible.getOrNull(i)?.let{select(it.code)}}
        .setNegativeButton("Отмена",null).show()
    var touching=false
    dialog.listView.setOnScrollListener(object:AbsListView.OnScrollListener {
        override fun onScrollStateChanged(view:AbsListView,state:Int) {
            touching=state!=AbsListView.OnScrollListener.SCROLL_STATE_IDLE
        }
        override fun onScroll(view:AbsListView,first:Int,count:Int,total:Int)=Unit
    })
    fun reading()=touching || dialog.listView.isPressed ||
        (0 until dialog.listView.childCount).any { dialog.listView.getChildAt(it).isPressed }
    if (typesFor == null) {
        dialog.listView.setOnItemLongClickListener { _,_,position,_ ->
            val code=visible.getOrNull(position)?.code.orEmpty()
            if(code.isEmpty()) return@setOnItemLongClickListener false
            val added=favorites.add(code)
            if(!added)favorites.remove(code)
            prefs.edit { putStringSet("favorites",favorites.toSet()) }
            draw(true)
            android.widget.Toast.makeText(context,if(added)"В избранном" else "Удалено из избранного",android.widget.Toast.LENGTH_SHORT).show()
            true
        }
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
            if(reading()){delay(250);continue}
            val connected=!strict && live()
            val rows=withContext(Dispatchers.IO){
                val version=Triple(source.lastModified(),tor.lastModified(),if(connected)route.lastModified() else -1L)
                if(stamp==version)return@withContext null
                stamp=version
                val stats=if(strict) JSONObject() else runCatching{JSONObject(source.readText())}.getOrDefault(JSONObject())
                if(!strict)TorPreview.merge(folder,stats)
                if(connected)runCatching{includeLiveVpn(stats,JSONObject(route.readText()))}
                if(typesFor==null)countryChoices(stats,mode)
                else vpnProtocolChoices(stats,typesFor).map {
                    CountryChoice(it,ProxyProfiles.protocolLabel(it),"",0L)
                }
            }
            if(rows!=null && dialog.isShowing){
                if(reading()){stamp=null;continue}
                // Preserve order for the lifetime of this picker while measurements refresh.
                all=stableChoices(all,rows)
                if(typesFor!=null)dialog.setTitle(if(rows.isEmpty())"Сначала выберите страну «Авто»" else "Протокол VPN")
                draw()
            }
            if(strict)break
            delay(500)
        }
    }
    dialog.setOnDismissListener{refresh.cancel()}
}
