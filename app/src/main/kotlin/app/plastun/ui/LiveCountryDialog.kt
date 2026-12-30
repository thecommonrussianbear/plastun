package app.plastun.ui

import android.app.AlertDialog
import android.content.Context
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

internal data class CountryChoice(val code:String, val name:String, val detail:String, val latency:Long) {
    fun matches(query:String):Boolean {
        val q=query.trim()
        return q.isEmpty() || code.startsWith(q,true) || name.contains(q,true)
    }
    fun label()=if(code.isEmpty())name else code.uppercase()+" · "+name+detail
}

internal fun countryChoices(stats:JSONObject,mode:String):List<CountryChoice> {
    val locale=Locale.forLanguageTag("ru")
    val rows=SharedPolicy.EXIT_COUNTRY_CODES.map { code ->
        val data=stats.optJSONObject(code.uppercase())?:JSONObject()
        val protocols=data.keys().asSequence()
            .filter{ProxyProfiles.accepts(mode,it.lowercase()) && data.optLong(it)>0}
            .sortedBy{data.optLong(it)}.toList()
        val detail=if(protocols.isEmpty())"" else protocols.joinToString(" · ","\n"){
            it.uppercase()+" "+data.optLong(it)+" мс"
        }
        CountryChoice(code,Locale.Builder().setRegion(code.uppercase()).build().getDisplayCountry(locale),
            detail,protocols.firstOrNull()?.let{data.optLong(it)}?:Long.MAX_VALUE)
    }
    return listOf(CountryChoice("","Авто","",0L))+rows.sortedWith(compareBy({it.latency},{it.name}))
}

internal fun showCountries(context:Context,scope:CoroutineScope,folder:File,mode:String,
                           strict:Boolean,select:(String)->Unit) {
    val search=EditText(context).apply {
        hint="Название или код страны"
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
    val dialog=AlertDialog.Builder(context).setTitle("Страна").setCustomTitle(search)
        .setAdapter(adapter){_,i->visible.getOrNull(i)?.let{select(it.code)}}
        .setNegativeButton("Отмена",null).show()
    val refresh=scope.launch {
        val source=File(folder,"countries.json")
        val tor=File(folder,"tor-countries.json")
        var stamp:Pair<Long,Long>?=null
        while(dialog.isShowing){
            val rows=withContext(Dispatchers.IO){
                val version=source.lastModified() to tor.lastModified()
                if(stamp==version)return@withContext null
                stamp=version
                val stats=if(strict) JSONObject() else runCatching{JSONObject(source.readText())}.getOrDefault(JSONObject())
                if(!strict)TorPreview.merge(folder,stats)
                countryChoices(stats,mode)
            }
            if(rows!=null && dialog.isShowing){
                // Preserve row identities under a finger while refreshing the measurements.
                all=if(all.isEmpty())rows else {
                    val byCode=rows.associateBy{it.code}
                    all.map{byCode.getValue(it.code)}
                }
                draw()
            }
            if(strict)break
            delay(2000)
        }
    }
    dialog.setOnDismissListener{refresh.cancel()}
}
