package app.plastun.vpn
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.app.PendingIntent
import android.content.*
import android.widget.RemoteViews
import app.plastun.MainActivity
import app.plastun.R

class PlastunWidget:AppWidgetProvider(){
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        display(context,context.getSharedPreferences("widget",0).getString("label",null) ?: "Plastun")
        context.sendBroadcast(Intent(CoreStatus.ACTION_QUERY).setPackage(context.packageName))
    }
    companion object {
        fun display(context: Context,label: String){
            val manager=AppWidgetManager.getInstance(context)
            val owner=ComponentName(context,PlastunWidget::class.java)
            if(manager.getAppWidgetIds(owner).isEmpty())return
            context.getSharedPreferences("widget",0).edit().putString("label",label).apply()
            val view=RemoteViews(context.packageName,R.layout.plastun_widget)
            view.setTextViewText(R.id.widget_text,label)
            view.setOnClickPendingIntent(R.id.widget_text,PendingIntent.getActivity(context,0,Intent(context,MainActivity::class.java),PendingIntent.FLAG_IMMUTABLE))
            manager.updateAppWidget(owner,view)
        }
    }
}
