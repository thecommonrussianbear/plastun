package app.plastun.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.os.SystemClock
import android.widget.Toast
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.*
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.plastun.vpn.CoreStatus
import app.plastun.vpn.StatusView
import kotlinx.coroutines.delay
import java.util.Locale

internal fun flag(code:String):String {
    val region=code.uppercase(Locale.ROOT)
    if(region.length!=2 || region.any{it !in 'A'..'Z'}) return ""
    return region.map{String(Character.toChars(0x1F1E6+(it-'A')))}.joinToString("")
}

@Composable
internal fun Power(status:CoreStatus,view:StatusView,action:()->Unit) {
    val host=LocalView.current
    val busy=view.lamp==StatusView.Lamp.BUSY || status.changingExit
    val color=when {
        busy -> Px.Amber
        view.lamp==StatusView.Lamp.ERROR -> Px.Red
        status.connected -> Px.Green
        else -> Px.TextDim
    }
    val wave=remember{androidx.compose.animation.core.Animatable(0f)}
    LaunchedEffect(status.connected,status.changingExit) {
        if(status.connected && android.animation.ValueAnimator.areAnimatorsEnabled()) {
            wave.snapTo(1f)
            wave.animateTo(0f,androidx.compose.animation.core.tween(240))
        }
    }
    var tick by remember(busy){mutableIntStateOf(0)}
    LaunchedEffect(busy) {
        if(busy && android.animation.ValueAnimator.areAnimatorsEnabled()) while(true) {
            withFrameNanos { tick=((it/65000000L)%48).toInt() }
            delay(60)
        }
    }
    Text(view.title,style=MaterialTheme.typography.titleMedium.copy(color=color))
    Column(Modifier.clickable(enabled=view.action!=StatusView.Action.NONE,role=Role.Button){
        host.performHapticFeedback(android.view.HapticFeedbackConstants.VIRTUAL_KEY)
        action()
    },horizontalAlignment=Alignment.CenterHorizontally) {
        Canvas(Modifier.size(158.dp)){
            val r=size.minDimension/2
            drawCircle(Brush.radialGradient(listOf(color.copy(alpha=.14f),Color.Transparent),radius=r))
            if(wave.value>0f)drawCircle(color.copy(alpha=wave.value*.55f),radius=r*(.98f-wave.value*.16f),style=Stroke(2.dp.toPx()))
            val d=r*.83f
            repeat(48){ i ->
                val opacity=when {
                    busy -> .15f+.85f*((48+i-tick)%48)/47f
                    status.connected -> 1f
                    else -> .38f
                }
                drawArc(color.copy(alpha=opacity),i*7.5f,5f,false,Offset(r-d,r-d),Size(d*2,d*2),style=Stroke(5.dp.toPx()))
            }
            val a=r*.29f
            drawArc(color,-55f,290f,false,Offset(r-a,r-a),Size(a*2,a*2),style=Stroke(5.dp.toPx()))
            drawLine(color,Offset(r,r-a*1.24f),Offset(r,r),5.dp.toPx())
        }
        Text(view.actionLabel,style=MaterialTheme.typography.bodyLarge.copy(color=if(status.connected)Px.Text else Px.Green))
    }
    if(status.connected && status.connectedSince>0) {
        var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
        LaunchedEffect(status.connectedSince) {
            while(true) { withFrameNanos { now=SystemClock.elapsedRealtime() }; delay(1000) }
        }
        val t=(now-status.connectedSince).coerceAtLeast(0)/1000
        Text(String.format(Locale.ROOT,"%02d:%02d:%02d",t/3600,t/60%60,t%60),
            style=MaterialTheme.typography.bodyMedium.copy(fontFamily=Px.Digits,color=Px.TextDim))
    }
}

@Composable
internal fun LiveRoute(summary:String) {
    val context=LocalContext.current
    val parts=summary.removePrefix("Ограниченное соединение · ").split(" · ")
    val code=parts.getOrNull(1).orEmpty()
    val ip=parts.getOrNull(3).orEmpty()
    if(parts.size!=4 || ip.isBlank() || ip.any{it !in "0123456789abcdefABCDEF:."}){
        Text(summary,style=MaterialTheme.typography.bodyMedium)
        return
    }
    val country=if(flag(code).isEmpty()) code else flag(code)+" "+Locale.Builder().setRegion(code).build().getDisplayCountry(Locale.forLanguageTag("ru"))
    Text("$country · ${parts[0]} · ${parts[2]}",style=MaterialTheme.typography.bodyLarge)
    Box(Modifier.heightIn(min=48.dp).clickable(onClickLabel="Копировать IP"){
        context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("IP",ip))
        if(android.os.Build.VERSION.SDK_INT<33) Toast.makeText(context,"IP скопирован",Toast.LENGTH_SHORT).show()
    }.padding(horizontal=12.dp),contentAlignment=Alignment.Center){
        Text("$ip  ⧉",style=MaterialTheme.typography.bodySmall.copy(fontFamily=FontFamily.Monospace))
    }
}

@Composable
internal fun Traffic(status: CoreStatus) {
    val history=remember(status.connectedSince){mutableStateListOf<Pair<Float,Float>>()}
    LaunchedEffect(status.sampleTime) {
        if(status.sampleTime>=status.connectedSince && status.sampleTime>0){
            if(history.size>=40)history.removeAt(0)
            history.add(status.download to status.upload)
        }
    }
    Text(status.traffic,style=MaterialTheme.typography.bodyMedium.copy(fontFamily=FontFamily.Monospace))
    Canvas(Modifier.fillMaxWidth().height(36.dp)){
        val peak=history.maxOfOrNull{maxOf(it.first,it.second)}?.coerceAtLeast(1f)?:1f
        val dx=size.width/40
        history.forEachIndexed{i,p ->
            val x=(40-history.size+i)*dx
            drawRect(Px.Green,Offset(x,size.height*(1-p.first/peak)),Size(dx*.46f,size.height*p.first/peak))
            drawRect(Px.TextDim,Offset(x+dx*.5f,size.height*(1-p.second/peak)),Size(dx*.3f,size.height*p.second/peak))
        }
    }
}

@Composable
internal fun TabGlyph(index:Int,ink:Color) {
    val rows=listOf("00100 01110 10101 10001 01110","11011 11011 00000 11011 11011",
        "10000 01000 00100 01000 10011","00000 00000 10101 00000 00000")[index]
    Canvas(Modifier.size(18.dp)){
        val d=size.width/5
        rows.split(' ').forEachIndexed{y,line->line.forEachIndexed{x,ch->
            if(ch=='1')drawRect(ink,Offset(x*d,y*d),Size(d,d))
        }}
    }
}

@Composable
internal fun ToggleRow(title:String,checked:Boolean,change:()->Unit){
    Row(Modifier.fillMaxWidth().heightIn(min=48.dp).toggleable(checked,role=Role.Switch){change()},
        verticalAlignment=Alignment.CenterVertically){
        Text(title,Modifier.weight(1f),style=MaterialTheme.typography.bodyMedium)
        Switch(checked,onCheckedChange=null)
    }
}

@Composable
internal fun ChoiceRow(title:String,value:String,onClick:()->Unit,modifier:Modifier=Modifier,enabled:Boolean=true){
    Row(modifier.fillMaxWidth().background(Px.Panel)
        .semantics { contentDescription="$title · $value" }
        .clickable(enabled=enabled, role=Role.Button,onClick=onClick)
        .heightIn(min=52.dp).padding(horizontal=14.dp,vertical=8.dp),
        verticalAlignment=Alignment.CenterVertically){
        Text(title,Modifier.weight(1f),style=MaterialTheme.typography.bodyMedium)
        Text(value,style=MaterialTheme.typography.bodyLarge.copy(color=if(enabled)Px.Green else Px.TextDim))
        if(enabled) Text("  ›",style=MaterialTheme.typography.bodyLarge.copy(color=Px.TextDim))
    }
}
