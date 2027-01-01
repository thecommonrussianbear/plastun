package app.plastun.ui

import android.app.Activity
import android.app.AlertDialog
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.plastun.BuildConfig
import app.plastun.ComponentInfo
import app.plastun.ComponentStatus
import app.plastun.core.Battery
import app.plastun.core.BundledResources
import app.plastun.core.CustomBridges
import app.plastun.core.DirectDomains
import app.plastun.core.LogTail
import app.plastun.core.Options
import app.plastun.core.Paths
import app.plastun.core.PreviewRevisions
import app.plastun.core.ProxyProfiles
import app.plastun.core.ReleaseChecks
import app.plastun.core.Tethering
import app.plastun.core.ResourceUpdater
import app.plastun.core.updateError
import app.plastun.core.SharedPolicy
import app.plastun.core.SourceSettings
import app.plastun.vpn.CoreService
import app.plastun.vpn.CorePhase
import app.plastun.vpn.CoreStatus
import app.plastun.vpn.Reconnector
import app.plastun.vpn.StatusView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

private enum class Tab(val label: String) { HOME("Сеть"), APPS("Приложения"), LOG("Журнал"), SETTINGS("Ещё") }

@Composable
fun PlastunApp() {
    val status = rememberCoreStatus()
    val activity=LocalContext.current
    val reconnecting by Reconnector.busy.collectAsState()
    var startRequested by remember { mutableStateOf(false) }
    if (status.phase.off && !reconnecting && !startRequested) CountryPreview()
    // The preview leaves composition and stops before dispatching ACTION_START.
    // Keep it alive through permission prompts, including a cancelled prompt.
    LaunchedEffect(startRequested, status.phase.off) {
        if (startRequested) {
            if (status.phase.off) {
                runCatching { CoreService.start(activity) }
                    .onSuccess { delay(STATUS_REPLY_MS) }
                    .onFailure { Toast.makeText(activity, "Не удалось запустить VPN", Toast.LENGTH_SHORT).show() }
            }
            startRequested = false
        }
    }
    val logs = remember(activity) { Paths(activity.applicationContext) }
    // The VPN service keeps its own maintenance loop when the UI is closed.
    LaunchedEffect(status.phase.off, logs) {
        if (status.phase.off) withContext(Dispatchers.IO) {
            while (true) {
                LogTail.cleanup(logs)
                delay(LogTail.INTERVAL_MS)
            }
        }
    }
    val offer by ReleaseChecks.offer.collectAsState()
    offer?.let { (message,url) ->
        DisposableEffect(activity,url) {
            val dialog=AlertDialog.Builder(activity).setTitle("Обновление Plastun").setMessage(message)
                .setPositiveButton("Открыть релиз"){_,_-> runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW,android.net.Uri.parse(url))) }; ReleaseChecks.offer.value=null }
                .setNegativeButton("Позже"){_,_->ReleaseChecks.offer.value=null}
                .setOnCancelListener{ReleaseChecks.offer.value=null}.show()
            onDispose { dialog.dismiss() }
        }
    }
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    Column(
        Modifier
            .fillMaxSize()
            .background(Px.Bg)
            .safeDrawingPadding(),
    ) {
        Header(status)
        Box(Modifier.weight(1f).fillMaxWidth()) {
            when (tab) {
                Tab.HOME -> HomeScreen(status) { startRequested = true }
                Tab.APPS -> AppsScreen()
                Tab.LOG -> LogScreen()
                Tab.SETTINGS -> SettingsScreen(status)
            }
        }
        TabBar(tab) { tab = it }
    }
}

@Composable
private fun Header(status: CoreStatus) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text("PLASTUN_", style = MaterialTheme.typography.headlineMedium, maxLines=1, modifier=Modifier.weight(1f))
        Lamp(lampColor(status), 10.dp)
    }
}

@Composable
private fun TabBar(current: Tab, onSelect: (Tab) -> Unit) {
    Row(Modifier.fillMaxWidth().background(Px.Panel)) {
        for (t in Tab.entries) {
            val selected = t == current
            Box(
                Modifier
                    .weight(if(t==Tab.APPS)1.45f else 1f)
                    .selectable(selected, role = Role.Tab) { onSelect(t) }
                    .heightIn(min = 48.dp)
                    .padding(vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                val ink=if(selected) Px.Green else Px.TextDim
                Column(horizontalAlignment=Alignment.CenterHorizontally,verticalArrangement=Arrangement.spacedBy(5.dp)){
                    TabGlyph(t.ordinal,ink)
                    Text(t.label,style=MaterialTheme.typography.bodySmall.copy(color=ink))
                }
            }
        }
    }
}

private fun lampColor(s: CoreStatus) = when (StatusView.of(s).lamp) {
    StatusView.Lamp.OK -> Px.Green
    StatusView.Lamp.ERROR -> Px.Red
    StatusView.Lamp.OFF -> Px.Border
    StatusView.Lamp.BUSY -> Px.Amber
}

@Composable
private fun ScreenColumn(content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        content = content,
    )
}

/** Keep the same probe across tab changes and unrelated settings writes. */
@Composable
private fun CountryPreview() {
    val context = LocalContext.current.applicationContext
    val paths = remember(context) { Paths(context) }
    val folder = remember(paths) { File(paths.singBox, "profiles") }
    val options = remember(paths) { Options(paths) }
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var revision by remember(paths) { mutableStateOf<PreviewRevisions.Keys?>(null) }
    LaunchedEffect(paths) {
        delay(600) // Allow the running service to answer ACTION_QUERY first.
        val revisions = PreviewRevisions(paths.settings)
        while (true) {
            revision = withContext(Dispatchers.IO) {
                runCatching { ProxyProfiles.prunePersonal(paths.settings, folder) }
                revisions.read()
            }
            delay(1500)
        }
    }
    val keys = revision ?: return
    if (keys.tor != null) DisposableEffect(keys.tor) {
        val cancelled = AtomicBoolean()
        val torJob = scope.launch(Dispatchers.IO) {
            while(!cancelled.get()){
                val wait=runCatching {
                    val settings=ProxyProfiles.load(paths.settings)
                    val snapshot=options.snapshot()
                    if(!app.plastun.tor.TorPreview.allowed(settings,snapshot.strictPrivacy,snapshot.whitelistMode))return@launch
                    BundledResources.install(context,paths)
                    app.plastun.tor.TorPreview.measure(context.applicationContext,paths,
                        app.plastun.ComponentInfo.lyrebirdExecutable(context),snapshot,settings){!cancelled.get()}
                    if(settings.optString("strategy")=="eco")1500000L else 900000L
                }.onFailure {
                    if(!cancelled.get())android.util.Log.w("PlastunPreview","Failed: "+it.javaClass.simpleName)
                }.getOrDefault(60000L)
                delay(wait)
            }
        }
        onDispose { cancelled.set(true); torJob.cancel() }
    }
    DisposableEffect(keys.vpn) {
        val cancelled = AtomicBoolean()
        val instance = java.util.concurrent.atomic.AtomicReference<app.plastun.core.libbox.PlastunPreview?>()
        val profileJob = scope.launch(Dispatchers.IO) {
            var retry=15000L
            while(!cancelled.get()){
                val started=android.os.SystemClock.elapsedRealtime()
                runCatching {
                    val snapshot = options.snapshot()
                    if (snapshot.strictPrivacy || cancelled.get()) return@launch
                    val extra = ProxyProfiles.outbound(paths.settings, folder, snapshot.exitCountry, true) ?: return@launch
                    if (ProxyProfiles.usesStarter(extra)) {
                        BundledResources.install(context.applicationContext, paths)
                        if(cancelled.get())return@launch
                        extra.put("starter",paths.resource(BundledResources.WHITELIST_VLESS).absolutePath)
                    }
                    val config = ProxyProfiles.previewConfig(extra)
                    val marker=File(folder,"done")
                    marker.delete()
                    val check=app.plastun.core.libbox.Libbox.newPlastunPreview()
                    instance.set(check)
                    if(cancelled.get())check.stop() else check.run(config.toString(),marker.absolutePath)
                }.onFailure { if(!cancelled.get())android.util.Log.w("Plastun","Preview unavailable") }
                instance.set(null)
                if(cancelled.get())break
                if(android.os.SystemClock.elapsedRealtime()-started>60000L)retry=15000L
                delay(retry)
                retry=(retry*2).coerceAtMost(300000L)
            }
        }
        onDispose {
            cancelled.set(true)
            instance.get()?.stop()
            profileJob.cancel()
        }
    }
}

// ---------------------------------------------------------------- home

@Composable
private fun HomeScreen(status: CoreStatus, startVpn: () -> Unit) {
    val context = LocalContext.current
    val options = remember { app.plastun.core.Options(Paths(context)) }
    val paths=remember{Paths(context)}
    val folder=remember{File(paths.singBox,"profiles")}
    val strict=remember { options.strictPrivacy }
    val initialProfile = remember(paths,strict) {
        if (strict) null else runCatching { ProxyProfiles.load(paths.settings) }.getOrNull()
    }
    var mode by remember { mutableStateOf(initialProfile?.optString("mode","auto") ?: "tor") }
    var path by remember { mutableStateOf(initialProfile?.let { ProxyProfiles.connection(it) } ?: "tor") }
    val standalone=path=="standalone"
    var selectedCountry by remember {mutableStateOf(options.exitCountry)}
    val activeMode=if(status.phase.active)status.profileMode else if(path=="vpn") mode else path
    var sweepText by remember { mutableStateOf("") }
    LaunchedEffect(activeMode,status.phase.off){
        sweepText=""
        val torScan=activeMode.lowercase() in setOf("mixed","tor")
        if(!strict && activeMode!="standalone" && (torScan || status.phase.off && withContext(Dispatchers.IO){runCatching{ProxyProfiles.load(paths.settings).optBoolean("preview_enabled",true)}.getOrDefault(false)})){
            val live=File(folder,if(torScan)"tor-live.json" else "progress.json")
            while(true){
                sweepText=withContext(Dispatchers.IO){
                    runCatching {
                        if(System.currentTimeMillis()-live.lastModified() in 0L..90000L)
                            JSONObject(live.readText()).let { if(torScan) it.optString("text") else ProxyProfiles.progressText(it) } else ""
                    }.getOrDefault("")
                }
                delay(1500)
            }
        }
    }
    val strictUdp = remember { strict || options.strictUdp }
    val allowLan = remember { !strict && options.allowLan }
    val exceptions=remember { runCatching{options.directDomains.size}.getOrDefault(0) }
    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) startVpn()
    }
    fun connect() {
        // First connect: also ask once to run without battery restrictions (Settings → Background activity for subsequent requests).
        val options = app.plastun.core.Options(Paths(context))
        val batteryAsked = runCatching { options.batteryAsked }.getOrDefault(false)
        if (!batteryAsked && !Battery.isUnrestricted(context)) {
            saveOption(context) { options.batteryAsked = true }
            runCatching { context.startActivity(Battery.requestIntent(context)) }
        }
        val request = VpnService.prepare(context)
        if (request != null) vpnPermission.launch(request) else startVpn()
    }

    ScreenColumn {
        val view = StatusView.of(status)
        val reconnecting by Reconnector.busy.collectAsState()
        Column(Modifier.fillMaxWidth(), horizontalAlignment=Alignment.CenterHorizontally,
            verticalArrangement=Arrangement.spacedBy(6.dp)) {
            Power(status,view) {
                when(view.action){
                    StatusView.Action.CONNECT -> connect()
                    StatusView.Action.STOP -> CoreService.stop(context,"app button")
                    StatusView.Action.NONE -> Unit
                }
            }
            when {
                status.phase.active -> {
                    if(!status.connected && status.torBootstrap in 1..99) PixelProgress(status.torBootstrap)
                    if(status.connected && activeMode !in listOf("tor","standalone"))
                        LiveRoute(status.torSummary.substringBefore('\n'))
                    if(!status.connected)Text(status.torSummary.substringBefore('\n'),style=MaterialTheme.typography.bodySmall)
                    if (status.connected && activeMode=="tor") {
                        val label = status.exitLabel.ifEmpty { "проверяем…" }
                        Text("Выход Tor (${if (status.fixedExit) "фикс." else "авто"}) · $label", style = MaterialTheme.typography.bodyMedium)
                    }
                    if (status.detail.isNotEmpty() && !status.connected) {
                        Text("> ${status.detail}", style = MaterialTheme.typography.bodySmall)
                    }
                }
                status.phase == CorePhase.FAILED -> Text(
                    "! ${status.error.orEmpty()}",
                    style = MaterialTheme.typography.bodyMedium.copy(color = Px.Red),
                )
                status.phase == CorePhase.STOPPING -> Text("Отключение…", style = MaterialTheme.typography.bodySmall)
                else -> Unit
            }
            if(status.connected && status.traffic.isNotEmpty() && status.sampleTime>=status.connectedSince) Traffic(status)
            if (status.phase.active && !remember(status.phase) { Battery.isUnrestricted(context) }) {
                Text(
                    "! Android может усыпить VPN: Ещё → СИСТЕМА И СВЕДЕНИЯ → РАБОТА В ФОНЕ → «Разрешить»",
                    style = MaterialTheme.typography.bodySmall.copy(color = Px.Amber),
                )
            }
            if (reconnecting) {
                Text("> переподключаюсь, чтобы применить настройки", style = MaterialTheme.typography.bodySmall.copy(color = Px.Amber))
            } else if (status.reconnectNeeded) {
                // Only if the automatic reconnect could not run (e.g. the app went to the background).
                Text(
                    "! настройки изменены — переподключитесь, чтобы применить",
                    style = MaterialTheme.typography.bodySmall.copy(color = Px.Amber),
                )
            }
        }

        val liveVpn = androidx.compose.runtime.rememberUpdatedState(status.connected && activeMode != "tor" && activeMode != "standalone")
        val countryScope=androidx.compose.runtime.rememberCoroutineScope()
        Column(Modifier.fillMaxWidth(),verticalArrangement=Arrangement.spacedBy(2.dp)) {
            ChoiceRow("Тип подключения",ProxyProfiles.typeLabel(path), {
                val choices=listOf("tor","standalone","vpn")
                fun choose(choice:String) {
                    if(saveOption(context){ mode = ProxyProfiles.selectConnection(paths.settings,choice) }) {
                        path=choice
                        Reconnector.settingsChanged(context,"mode")
                    }
                }
                AlertDialog.Builder(context).setTitle("Тип подключения")
                    .setItems(choices.map { ProxyProfiles.typeLabel(it)+"\n"+when(it){"vpn"->"Через удалённый сервер";"standalone"->"Напрямую, IP виден";else->"Через сеть Tor"} }.toTypedArray()){_,i->
                        val choice=choices[i]
                        if(choice=="standalone") AlertDialog.Builder(context)
                            .setTitle("Anti-DPI без VPN")
                            .setMessage("Сайты увидят ваш IP. Plastun обрабатывает TLS на телефоне. Удалённый прокси не используется.")
                            .setNegativeButton("Отмена",null)
                            .setPositiveButton("Выбрать"){_,_->choose(choice)}.show()
                        else choose(choice)
                    }.show()
            },Modifier.fillMaxWidth(),enabled=!strict)
            if(!standalone) ChoiceRow("Страна",selectedCountry.uppercase().ifBlank{"Авто"}, {
                showRouteChoices(context,countryScope,folder,mode,strict,selected=selectedCountry,live={liveVpn.value}){code->
                    if(saveOption(context){options.exitCountry=code}) {
                        selectedCountry=code
                        Reconnector.settingsChanged(context,"country")
                    }
                }
            }, Modifier.fillMaxWidth())
        }
        if(standalone) Text("Прямое соединение · IP не скрыт",style=MaterialTheme.typography.bodySmall,color=Px.Amber)
        if (activeMode!="standalone" && (status.connected || status.fixedExit && status.phase == CorePhase.CONNECTING)) {
            PixelButton(
                if (status.changingExit) "Проверяем выход…" else "Сменить сервер",
                {
                    if(activeMode!="tor") { saveOption(context){File(folder,"next").writeText("")} } else context.sendBroadcast(Intent(CoreService.ACTION_NEW_IDENTITY).setPackage(context.packageName))
                },
                Modifier.fillMaxWidth(),
                enabled = !status.changingExit,
            )
            if (status.exitMessage.isNotEmpty()) {
                Text("Смена выхода · ${status.exitMessage}", style = MaterialTheme.typography.bodySmall)
            }
        }

        val diagnostics=listOf(sweepText,if(status.phase.active)status.torSummary else "").filter{it.isNotBlank()}.joinToString("\n")
        if(diagnostics.isNotEmpty()) SettingsSection("Диагностика") {
            Text(diagnostics,style=MaterialTheme.typography.bodyMedium)
        }
        SettingsSection("Маршрутизация") {
            if(exceptions>0) RouteLine("Прямые домены ($exceptions)", "НАПРЯМУЮ")
            if(!strict) RouteLine("RU-домены и RU-IP", "НАПРЯМУЮ")
            RouteLine("локальная сеть", if (allowLan) "НАПРЯМУЮ" else "БЛОК")
            RouteLine("всё остальное (TCP)", ProxyProfiles.typeLabel(activeMode))
            RouteLine("QUIC к зарубежным сайтам", if (activeMode=="standalone" && !strictUdp) "ANTI-DPI" else "БЛОК → TCP")
            RouteLine("прочий UDP", if (strictUdp) "БЛОК" else "НАПРЯМУЮ")
        }
    }
}

@Composable
private fun RouteLine(what: String, how: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("> $what", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Text(how, style = MaterialTheme.typography.titleSmall)
    }
}

// ---------------------------------------------------------------- resources

private val RESOURCE_LABELS = ResourceUpdater.LABELS

private val directUpdateRunning = MutableStateFlow(false)
private val directUpdateStarted = AtomicBoolean(false)
private val directUpdateScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

private fun requestResourceUpdate(context: Context, vpnRunning: Boolean) {
    val app = context.applicationContext
    if (vpnRunning) {
        app.sendBroadcast(Intent(CoreService.ACTION_UPDATE_RESOURCES).setPackage(app.packageName))
        Toast.makeText(app, "Проверяю обновления…", Toast.LENGTH_SHORT).show()
        return
    }
    val saved = runCatching { Options(Paths(app)).snapshot() }.getOrElse {
        Toast.makeText(app, "Не удалось прочитать настройки обновления", Toast.LENGTH_LONG).show()
        return
    }
    if (saved.strictPrivacy && !saved.allowDirectResourceBootstrap) {
        directUpdateScope.launch { Paths(app).updateNote("Ресурсы · ручная проверка отложена до подключения Tor") }
        Toast.makeText(app, "Подключите Tor для обновления ресурсов", Toast.LENGTH_LONG).show()
        return
    }
    if (!directUpdateStarted.compareAndSet(false, true)) {
        Toast.makeText(app, "Обновление уже выполняется", Toast.LENGTH_SHORT).show()
        return
    }
    directUpdateRunning.value = true
    Toast.makeText(app, "Скачиваю напрямую, без VPN…", Toast.LENGTH_SHORT).show()
    // Process lifetime: switching tabs must not cancel a direct download.
    directUpdateScope.launch {
        val message = try {
            val paths = Paths(app)
            BundledResources.install(app, paths)
            val policy = Options(paths).snapshot()
            val results = ResourceUpdater(
                paths, log = { android.util.Log.i("Plastun", it) },
                privateDownloads = policy.strictPrivacy, allowDirectBootstrap = policy.allowDirectResourceBootstrap,
            ) { null }
                .updateDue(force = true)
            val succeeded = results.count { it.source != null }
            val changed = results.count { it.changed }
            when {
                results.isEmpty() -> "Нет ресурсов для обновления"
                succeeded == 0 -> "Не удалось скачать: все источники недоступны"
                succeeded < results.size -> "Готово напрямую: $succeeded из ${results.size}; изменено файлов: $changed"
                changed > 0 -> "Готово напрямую: изменено файлов: $changed"
                else -> "Все ресурсы уже актуальны"
            }
        } catch (e: Exception) {
            Paths(app).updateNote("Ресурсы · ошибка ручного обновления · ${updateError(e)}")
            android.util.Log.e("Plastun", "direct resource update failed: ${updateError(e)}")
            "Обновление не выполнено: ${updateError(e)}"
        } finally {
            directUpdateRunning.value = false
            directUpdateStarted.set(false)
        }
        withContext(Dispatchers.Main) {
            Toast.makeText(app, message, Toast.LENGTH_LONG).show()
        }
    }
}

@Composable
private fun ResourcesScreen(status: CoreStatus) {
    val context = LocalContext.current
    val paths = remember { Paths(context) }
    var state by remember { mutableStateOf(JSONObject()) }
    LaunchedEffect(Unit) {
        while (true) {
            state = withContext(Dispatchers.IO) {
                runCatching { JSONObject(File(paths.resources, "state.json").readText()) }.getOrDefault(JSONObject())
            }
            delay(2_000)
        }
    }
    val time = remember { SimpleDateFormat("dd.MM HH:mm", Locale.ROOT) }
    val running = status.phase.vpnUp
    val directUpdating by directUpdateRunning.collectAsState()
    ScreenColumn {
        PixelPanel("РЕСУРСЫ") {
            for ((name, label) in RESOURCE_LABELS) {
                val entry = state.optJSONObject(name)
                val ok = entry?.has("okAt") == true
                val failed = entry?.has("error") == true
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Lamp(
                        when {
                            ok && !failed -> Px.Green
                            failed -> Px.Amber
                            else -> Px.Border
                        },
                        10.dp,
                    )
                    Text(label, style = MaterialTheme.typography.bodyMedium)
                }
                val detail = when {
                    entry == null -> null
                    !ok -> "${entry.optString("summary")} · не обновлялись: ${entry.optString("error")}"
                    else -> "${entry.optString("summary")} · ${time.format(Date(entry.optLong("okAt")))} · ${entry.optString("source")}" +
                        if (failed) " · последняя попытка не удалась" else ""
                }
                if (detail != null) Text("  $detail", style = MaterialTheme.typography.bodySmall)
            }
            if (RESOURCE_LABELS.keys.any { state.optJSONObject(it) == null }) {
                Text("> без записи об обновлении — встроены в приложение", style = MaterialTheme.typography.bodySmall)
            }
        }
        PixelButton(
            if (directUpdating) "Скачивание…" else "Обновить сейчас",
            { requestResourceUpdate(context, running) },
            Modifier.fillMaxWidth(),
            enabled = !directUpdating,
        )
        Text(
            "> без VPN — напрямую; с VPN — сначала напрямую, затем через Tor\n" +
                "> мосты и VLESS: каждый час · геобазы: раз в сутки · GeoIP: раз в неделю",
            style = MaterialTheme.typography.bodySmall,
        )
        Text("> источники меняются в разделе «Ещё»", style = MaterialTheme.typography.bodySmall)
    }
}

// ---------------------------------------------------------------- log

private val logError=Regex("ошиб(?!ок 0(?: |$))|сбой|не удалось|таймаут|обрыв|→ нет маршрута|error|fail|timeout|denied|refused|panic",RegexOption.IGNORE_CASE)
private val scanCounts=Regex("обход [0-9]+, ([0-9]+/[0-9]+) · работают ([0-9]+)")
internal fun vpnEventTitle(line:String):String {
    val message=line.substringAfter(" VPN ").substringBefore(LogTail.VPN_ENDPOINT)
    val clock=line.substringBefore(' ').substringAfter('T',"").take(8)
    val title=when {
        message.startsWith("обход ") -> scanCounts.find(message)?.let {
            "Проверено ${it.groupValues[1]} · работают ${it.groupValues[2]}"
        } ?: "Проверка серверов"
        message.contains(" → ") -> {
            val reason=message.substringBefore(": ").replaceFirstChar{it.uppercase()}
            val next=message.substringAfterLast(" → ").split(' ').take(2).joinToString(" ")
            "$reason · $next"
        }
        else -> message.substringBefore(" | ")
    }
    return listOf(clock,title.take(100)).filter{it.isNotEmpty()}.joinToString("  ")
}

internal fun isLogError(line:String)=logError.containsMatchIn(line)

private enum class LogKind(val label: String) {
    EVENTS("События"), CHECKS("Проверки VPN"), UPDATES("Обновления"),
    TOR("TOR"), DAEMON("DAEMON"), SINGBOX("SING-BOX"), PT("LYREBIRD")
}

@Composable
private fun LogScreen() {
    val context = LocalContext.current
    val paths = remember { Paths(context) }
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var kind by rememberSaveable { mutableStateOf(if(Options(paths).strictPrivacy) LogKind.TOR else LogKind.EVENTS) }
    var onlyErrors by rememberSaveable { mutableStateOf(false) }
    var text by remember(kind) { mutableStateOf("") }
    LaunchedEffect(kind) {
        val file = when (kind) {
            LogKind.CHECKS -> return@LaunchedEffect
            LogKind.EVENTS -> {
                if(Options(paths).strictPrivacy)return@LaunchedEffect
                File(paths.singBox,"profiles/switches.log")
            }
            LogKind.TOR -> paths.torLog
            LogKind.DAEMON -> paths.torDaemonLog
            LogKind.SINGBOX -> paths.singBoxLog
            LogKind.PT -> File(paths.lyrebirdState, "lyrebird.log")
            LogKind.UPDATES -> null
        }
        while (true) {
            text = withContext(Dispatchers.IO) {
                runCatching {
                    val lines = if (file == null) LogTail.updates(paths, 400) else LogTail.lines(file, 150)
                    lines.filterNot { kind == LogKind.TOR && " resources: " in it }.joinToString("\n")
                }.getOrDefault("")
            }
            delay(2_000)
        }
    }
    val scroll = rememberScrollState()
    var followEnd by remember { mutableStateOf(true) }
    // Follow new output only while the reader is already at the end.
    LaunchedEffect(kind, scroll.maxValue) { if (followEnd && !scroll.isScrollInProgress) scroll.scrollTo(scroll.maxValue) }
    LaunchedEffect(scroll.isScrollInProgress) {
        if (!scroll.isScrollInProgress) followEnd = scroll.value >= scroll.maxValue - 32
    }
    Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        PixelButton("Журнал · ${kind.label} ▾", {
            AlertDialog.Builder(context)
                .setTitle("Выберите журнал")
                .setSingleChoiceItems(LogKind.entries.map { it.label }.toTypedArray(), kind.ordinal) { dialog, i ->
                    kind = LogKind.entries[i]
                    followEnd = true
                    dialog.dismiss()
                }.show()
        })
        if (kind == LogKind.CHECKS) {
            if (remember(paths) { Options(paths).strictPrivacy }) {
                Text("Проверки VPN скрыты в строгом режиме", style = MaterialTheme.typography.bodyMedium)
            } else VpnCheckLog(paths)
            return@Column
        }
        if(kind==LogKind.EVENTS && remember(paths){Options(paths).strictPrivacy}){
            Text("События VPN скрыты в строгом режиме",style=MaterialTheme.typography.bodyMedium)
            return@Column
        }
        ToggleRow("Только ошибки",onlyErrors){onlyErrors=!onlyErrors}
        val entries=remember(text,onlyErrors){
            text.lineSequence().filter { it.isNotBlank() && (!onlyErrors || isLogError(it)) }.toList()
        }
        if(kind==LogKind.EVENTS){
            val list=rememberLazyListState()
            LazyColumn(Modifier.weight(1f).fillMaxWidth(),state=list,reverseLayout=true){
                if(entries.isEmpty())item{Text("Нет событий VPN",style=MaterialTheme.typography.bodyMedium)}
                items(entries.size){ index ->
                    val line=entries[entries.lastIndex-index]
                    var open by remember(line){mutableStateOf(false)}
                    Column(Modifier.fillMaxWidth().clickable{open=!open}.heightIn(min=48.dp).padding(10.dp)){
                        Text(vpnEventTitle(line),
                            style=MaterialTheme.typography.bodyMedium.copy(color=if(isLogError(line))Px.Amber else Px.Text))
                        if(open) Text(line,style=MaterialTheme.typography.bodySmall)
                    }
                }
            }
            PixelButton("Копировать сводку без адресов",{
                val report="Plastun ${BuildConfig.VERSION_NAME} · Android API ${Build.VERSION.SDK_INT}\n"+
                    "Событий VPN в выборке: ${entries.size} · С признаками ошибок: ${entries.count{isLogError(it)}}"
                context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Plastun",report))
                Toast.makeText(context,"Сводка скопирована",Toast.LENGTH_SHORT).show()
            })
            return@Column
        }
        Box(Modifier.weight(1f).fillMaxWidth().background(Color0).verticalScroll(scroll).padding(8.dp)){
            Text(entries.joinToString("\n").ifEmpty{"Нет записей"},
                style=MaterialTheme.typography.bodySmall.copy(fontFamily=FontFamily.Monospace,color=Px.Text))
        }
        if (kind == LogKind.UPDATES) {
            PixelButton("Копировать обновления", {
                scope.launch {
                    val report = withContext(Dispatchers.IO) { LogTail.updateReport(paths) }
                    if (report.isEmpty()) {
                        Toast.makeText(context, "Проверок обновлений пока нет", Toast.LENGTH_SHORT).show()
                    } else {
                        context.getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText("Plastun · Обновления", report))
                        Toast.makeText(context, "Журнал обновлений скопирован", Toast.LENGTH_SHORT).show()
                    }
                }
            }, Modifier.fillMaxWidth())
        } else {
            PixelButton("Копировать все журналы", { scope.launch { copyLogs(context, paths) } }, Modifier.fillMaxWidth())
        }
    }
}

private val Color0 = androidx.compose.ui.graphics.Color(0xFF000000)

@Composable
private fun ColumnScope.VpnCheckLog(paths: Paths) {
    val context = LocalContext.current
    // Hostnames and the user's filter should not be persisted in the activity state.
    var query by remember { mutableStateOf("") }
    var rows by remember { mutableStateOf<List<String>?>(null) }
    LaunchedEffect(paths) {
        while (true) {
            rows = withContext(Dispatchers.IO) { LogTail.vpnChecks(paths.singBox.resolve("profiles")) }
            delay(2_000)
        }
    }
    val matches = remember(rows, query) { LogTail.matchingChecks(rows.orEmpty(), query) }
    BasicTextField(
        value = query,
        onValueChange = { query = it.take(250) },
        singleLine = true,
        textStyle = MaterialTheme.typography.bodyMedium.copy(color = Px.Text),
        cursorBrush = SolidColor(Px.Green),
        modifier = Modifier.fillMaxWidth().border(2.dp, Px.Border).padding(10.dp),
        decorationBox = { inner ->
            if (query.isEmpty()) Text("Поиск по ID, адресу или причине", style = MaterialTheme.typography.bodyMedium)
            inner()
        },
    )
    val list = rememberLazyListState()
    LaunchedEffect(query) { list.scrollToItem(0) }
    val frame = Modifier.fillMaxWidth().weight(1f).border(2.dp, Px.Border).background(Color0)
    if (matches.isEmpty()) {
        Box(frame.padding(10.dp)) {
            Text(when {
                rows == null -> "Загрузка проверок…"
                rows.isNullOrEmpty() -> "Проверок пока нет. Выберите VPN для фоновой проверки или нажмите «Подключить»."
                else -> "Совпадений нет. Измените фильтр."
            }, style = MaterialTheme.typography.bodyMedium)
        }
    } else {
        LazyColumn(frame, state = list, reverseLayout = true) {
            items(matches.size) { index ->
                val line = matches[matches.lastIndex - index]
                val address = line.substringAfter(LogTail.VPN_ENDPOINT, "")
                val detail = line.substringBefore(LogTail.VPN_ENDPOINT).replace(" | ", "\n")
                Column(Modifier.fillMaxWidth().padding(8.dp)) {
                    if (address.isNotEmpty()) Text(address,
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, color = Px.Green))
                    Text(detail, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, color = Px.Text))
                }
            }
        }
    }
    Text("В копию попадут последние ${minOf(50, matches.size)} из ${matches.size} · без адресов VPN",
        style = MaterialTheme.typography.bodySmall)
    PixelButton("Копировать проверки VPN", {
        val safe = LogTail.safeCheckRows(matches)
        val report = "Plastun ${BuildConfig.VERSION_NAME} · Android API ${Build.VERSION.SDK_INT} · VPN\n" + safe.joinToString("\n")
        context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Plastun VPN", report))
        Toast.makeText(context, "Скопировано без адресов · ${safe.size}", Toast.LENGTH_SHORT).show()
    }, Modifier.fillMaxWidth(), enabled = matches.isNotEmpty())
}

private suspend fun copyLogs(context: Context, paths: Paths) {
    fun tail(file: File, n: Int, filter: (String) -> Boolean = { true }) =
        runCatching {
            LogTail.lines(file, 5_000).filter(filter).takeLast(n).joinToString("\n") { it.substringBefore(LogTail.VPN_ENDPOINT) }
        }.getOrDefault("нет")
    val text = withContext(Dispatchers.IO) {
        buildString {
            appendLine("Plastun ${BuildConfig.VERSION_NAME}, Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.MANUFACTURER} ${Build.MODEL}")
            appendLine("--- VPN"); appendLine(tail(File(paths.singBox,"profiles/switches.log"), 60))
            appendLine("--- Обновления"); appendLine(LogTail.updates(paths, 150).joinToString("\n"))
            appendLine("--- tor"); appendLine(tail(paths.torLog, 400) { " resources: " !in it })
            appendLine("--- tor daemon"); appendLine(tail(paths.torDaemonLog, 300))
            appendLine("--- lyrebird"); appendLine(tail(File(paths.lyrebirdState, "lyrebird.log"), 100))
            appendLine("--- sing-box errors"); appendLine(tail(paths.singBoxLog, 60) { "ERROR" in it || "WARN" in it })
            appendLine("--- sing-box"); appendLine(tail(paths.singBoxLog, 120))
        }
    }
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Plastun log", text))
    Toast.makeText(context, "Журнал скопирован", Toast.LENGTH_SHORT).show()
}

// ---------------------------------------------------------------- settings

@Composable
private fun SettingsScreen(status: CoreStatus) {
    val context = LocalContext.current
    val paths = remember { Paths(context) }
    val settings = remember { SourceSettings(paths) }
    var resourcesOpen by rememberSaveable { mutableStateOf(false) }
    if(resourcesOpen){
        androidx.activity.compose.BackHandler { resourcesOpen=false }
        Column {
            PixelButton("‹  Назад к настройкам",{ resourcesOpen=false })
            ResourcesScreen(status)
        }
        return
    }
    ScreenColumn {
        ProfileSettings(paths, status)
        PixelButton("Ресурсы  ›",{resourcesOpen=true})
        SettingsSection("Anti-DPI") { AntiDpiPanel(paths) }
        SettingsSection("МОСТЫ И ВЫХОД TOR") {
            WhitelistPanel(paths)
            CustomBridgesPanel(paths)
            ExitCountryPanel(paths)
        }
        SettingsSection("Маршрутизация и приватность") {
            NetworkPolicyPanel(paths)
            AlwaysOnPanel()
        }
        SettingsSection("РАЗДАЧА И ДОСТУП") {
            SharePanel(paths)
            LanProxyPanel(paths)
        }
        SettingsSection("ИСТОЧНИКИ РЕСУРСОВ") {
            Text(
                "Один адрес на строку. Обычно загрузка идёт напрямую, затем через Tor. " +
                    "В строгом режиме — через Tor, до его запуска напрямую только с разрешения.\nМосты и VLESS-серверы собираются со ВСЕХ адресов " +
                    "и объединяются без повторов (порядок строк = приоритет).\nОстальные файлы " +
                    "берутся целиком с первого ответившего адреса.",
                style = MaterialTheme.typography.bodySmall,
            )
            for (resource in ResourceUpdater.RESOURCES) {
                SourceEditor(settings, resource.name, RESOURCE_LABELS.getValue(resource.name))
            }
        }
        SettingsSection("СИСТЕМА И СВЕДЕНИЯ") {
            BatteryPanel()
            NotificationPanel()
            AboutPanel()
        }
    }
}

/** A failed write must not update the switch or trigger a reconnect. */
private fun saveOption(context: Context, change: () -> Unit): Boolean {
    return try {
        change()
        true
    } catch (_: Exception) {
        Toast.makeText(context, "Не удалось сохранить настройку: файл повреждён или недоступен", Toast.LENGTH_LONG).show()
        false
    }
}

private fun optionError(context: Context) {
    Toast.makeText(context, "Настройки повреждены или недоступны", Toast.LENGTH_LONG).show()
}

/** Rare settings stay out of the main flow until explicitly requested. */
@Composable
private fun SettingsSection(title: String, content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(
            Modifier.fillMaxWidth().background(Px.Panel)
                .clickable { expanded = !expanded }
                .heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(title, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            Text(if (expanded) "−" else "+", style = MaterialTheme.typography.titleMedium)
        }
        androidx.compose.animation.AnimatedVisibility(visible=expanded) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
        }
    }
}

@Composable
private fun CustomBridgesPanel(paths: Paths) {
    val context = LocalContext.current
    val store = remember { CustomBridges(paths) }
    val options = remember { app.plastun.core.Options(paths) }
    var text by remember { mutableStateOf(store.text()) }
    var count by remember { mutableIntStateOf(CustomBridges.parse(text).bridges.size) }
    var only by remember { mutableStateOf(options.customBridgesOnly) }
    fun apply(newText: String) {
        val parsed = try {
            store.save(newText)
        } catch (_: java.io.IOException) {
            Toast.makeText(context, "Не удалось сохранить мосты", Toast.LENGTH_LONG).show()
            return
        }
        text = store.text()
        count = parsed.bridges.size
        val wasOnly = only
        if (count == 0 && only) {
            if (!saveOption(context) { options.customBridgesOnly = false }) {
                context.sendBroadcast(Intent(CoreService.ACTION_BRIDGES_CHANGED).setPackage(context.packageName))
                return
            }
            only = false
        }
        if (wasOnly) {
            Reconnector.settingsChanged(context, "custom bridge list")
        } else {
            context.sendBroadcast(Intent(CoreService.ACTION_BRIDGES_CHANGED).setPackage(context.packageName))
        }
        val message = buildString {
            append("Мостов: ${parsed.bridges.size}")
            if (parsed.rejected.isNotEmpty()) append("\nНе распознано: ${parsed.rejected.size} (${parsed.rejected.first().take(40)}…)")
        }
        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
    }
    PixelPanel("СВОИ МОСТЫ", accent = if (count > 0) Px.Amber else Px.GreenDim) {
        Text(
            if (count == 0) "> нет — используются скачанные" else "> $count шт. · пробуются первыми" + if (only) " · ТОЛЬКО СВОИ" else "",
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            "> по одному на строку, как выдают @GetBridgesBot или bridges.torproject.org: " +
                "obfs4 …, webtunnel …, snowflake …, IP:порт отпечаток. Слово «Bridge» в начале можно оставить. Смена режима и правки в режиме «Только свои» переподключают VPN.",
            style = MaterialTheme.typography.bodySmall,
        )
        PixelTextField(text, { text = it })
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            PixelButton("Сохранить", { apply(text) }, Modifier.weight(1f), height = 40.dp)
            PixelButton(
                "Вставить",
                {
                    val clip = context.getSystemService(ClipboardManager::class.java).primaryClip
                    val pasted = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                    if (pasted.isBlank()) {
                        Toast.makeText(context, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
                    } else {
                        apply(listOf(text.trim(), pasted.trim()).filter { it.isNotEmpty() }.joinToString("\n"))
                    }
                },
                Modifier.weight(1f),
                kind = PixelButtonKind.SECONDARY,
                height = 40.dp,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            PixelButton(
                if (only) "Все мосты" else "Только свои",
                {
                    if (!only && count == 0) {
                        Toast.makeText(context, "Сначала добавьте свои мосты", Toast.LENGTH_SHORT).show()
                    } else if (saveOption(context) { options.customBridgesOnly = !only }) {
                        only = !only
                        Reconnector.settingsChanged(context, "custom bridges only")
                    }
                },
                Modifier.weight(1f),
                kind = PixelButtonKind.SECONDARY,
                height = 40.dp,
            )
            PixelButton("Очистить", { apply("") }, Modifier.weight(1f), kind = PixelButtonKind.DANGER, height = 40.dp)
        }
    }
}

/**
 * Android requires a visible notification while a VPN runs in the background;
 * Plastun shows the connection state and a Disconnect button. Without the
 * permission the notification is hidden, the VPN works all the same, so the
 * app does not ask for it on start.
 */
@Composable
private fun BatteryPanel() {
    val context = LocalContext.current
    var unrestricted by remember { mutableStateOf(true) }
    LaunchedEffect(Unit) {
        while (true) {
            unrestricted = Battery.isUnrestricted(context)
            delay(2_000)
        }
    }
    PixelPanel("РАБОТА В ФОНЕ", accent = if (unrestricted) Px.GreenDim else Px.Amber) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Lamp(if (unrestricted) Px.Green else Px.Amber)
            Text(if (unrestricted) "БЕЗ ОГРАНИЧЕНИЙ" else "ОГРАНИЧЕНА", style = MaterialTheme.typography.titleSmall)
        }
        Text(
            "> чтобы Android не усыплял VPN на спящем телефоне (Tor теряет связь, страницы не грузятся)." +
                if (unrestricted) "" else "\n> Xiaomi, Huawei, Honor, Samsung: в настройках приложения ещё включи " +
                    "«Автозапуск» и «Без ограничений» / «Не оптимизировать».",
            style = MaterialTheme.typography.bodySmall,
        )
        if (!unrestricted) {
            PixelButton(
                "Разрешить",
                { runCatching { context.startActivity(Battery.requestIntent(context)) } },
                Modifier.fillMaxWidth(),
                kind = PixelButtonKind.PRIMARY,
                height = 40.dp,
            )
        }
        PixelButton(
            "Настройки приложения",
            { runCatching { context.startActivity(Battery.appSettingsIntent(context)) } },
            Modifier.fillMaxWidth(),
            kind = PixelButtonKind.SECONDARY,
            height = 40.dp,
        )
    }
}

@Composable
private fun NotificationPanel() {
    val context = LocalContext.current
    var enabled by remember { mutableStateOf(true) }
    LaunchedEffect(Unit) {
        while (true) {
            enabled = androidx.core.app.NotificationManagerCompat.from(context).areNotificationsEnabled()
            delay(2_000)
        }
    }
    fun openSettings() = context.startActivity(
        Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
            .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, context.packageName),
    )
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) openSettings()
    }
    PixelPanel("УВЕДОМЛЕНИЕ", accent = Px.GreenDim) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Lamp(if (enabled) Px.Green else Px.Border)
            Text(if (enabled) "ПОКАЗЫВАЕТСЯ" else "СКРЫТО", style = MaterialTheme.typography.titleSmall)
        }
        Text(
            "> пока VPN работает, Android требует постоянное уведомление: в нём состояние маршрута и " +
                "кнопка «Отключить». Других уведомлений Plastun не шлёт. Без разрешения оно " +
                "скрыто — VPN работает так же.",
            style = MaterialTheme.typography.bodySmall,
        )
        if (!enabled) {
            PixelButton(
                "Показывать",
                {
                    if (Build.VERSION.SDK_INT >= 33) request.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                    else openSettings()
                },
                Modifier.fillMaxWidth(),
                kind = PixelButtonKind.SECONDARY,
                height = 40.dp,
            )
        }
    }
}

@Composable
private fun SourceEditor(settings: SourceSettings, name: String, label: String) {
    val context = LocalContext.current
    var text by remember { mutableStateOf(settings.text(name)) }
    var custom by remember { mutableStateOf(settings.isCustom(name)) }
    PixelPanel(label.uppercase(), accent = if (custom) Px.Amber else Px.GreenDim) {
        Text(if (custom) "> свои источники" else "> по умолчанию", style = MaterialTheme.typography.bodySmall)
        PixelTextField(text, { text = it })
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            PixelButton(
                "Сохранить",
                {
                    val error = settings.save(name, text)
                    if (error != null) {
                        Toast.makeText(context, error, Toast.LENGTH_LONG).show()
                    } else {
                        custom = settings.isCustom(name)
                        text = settings.text(name)
                        Toast.makeText(context, "Сохранено", Toast.LENGTH_SHORT).show()
                    }
                },
                Modifier.weight(1f),
                height = 40.dp,
            )
            PixelButton(
                "Сброс",
                {
                    val error = settings.reset(name)
                    if (error != null) {
                        Toast.makeText(context, error, Toast.LENGTH_LONG).show()
                    } else {
                        custom = false
                        text = settings.text(name)
                    }
                },
                Modifier.weight(1f),
                kind = PixelButtonKind.DANGER,
                height = 40.dp,
            )
        }
    }
}

@Composable
private fun ExitCountryPanel(paths: Paths) {
    val context = LocalContext.current
    val options = remember(paths) { Options(paths) }
    var intervalMinutes by remember(paths) { androidx.compose.runtime.mutableIntStateOf(options.exitProbeIntervalMinutes) }
    var fixed by remember(paths) { mutableStateOf(options.fixedExit) }
    PixelPanel("ВЫХОД TOR") {
        PixelButton(if (fixed) "Режим: фиксированный" else "Режим: автоматический", {
            if (saveOption(context) { options.fixedExit = !fixed }) {
                fixed = !fixed
                Reconnector.settingsChanged(context, "Tor exit mode")
            }
        })
        Text(if (fixed) "Нода сохраняется до ручной смены. Если она недоступна, смените её на главном экране."
             else "Сравниваем выход с кандидатами через $intervalMinutes мин. после проверки. При улучшении IP может измениться.", style = MaterialTheme.typography.bodySmall)
        if (!fixed) PixelButton("Интервал проверки · $intervalMinutes мин.", {
            val field = android.widget.EditText(context).apply {
                inputType = android.text.InputType.TYPE_CLASS_NUMBER
                setText(intervalMinutes.toString())
                selectAll()
            }
            val dialog = AlertDialog.Builder(context)
                .setTitle("Интервал проверки выходных нод")
                .setMessage("От 1 до 1440 минут. Частые проверки расходуют больше трафика и заряда.")
                .setView(field)
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Сохранить", null)
                .show()
            dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val minutes = field.text.toString().toIntOrNull()
                if (minutes == null || minutes !in 1..1440) {
                    field.error = "Введите число от 1 до 1440"
                } else if (saveOption(context) { options.exitProbeIntervalMinutes = minutes }) {
                    intervalMinutes = minutes
                    context.sendBroadcast(Intent(CoreService.ACTION_EXIT_INTERVAL).setPackage(context.packageName))
                    dialog.dismiss()
                }
            }
        })
        Text("В режиме Авто проверяются все доступные выходы Tor. Каждый доступный выход проходит три замера скорости и проверку стабильности.",
            style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun NetworkPolicyPanel(paths: Paths) {
    val context = LocalContext.current
    val options = remember { app.plastun.core.Options(paths) }
    fun changed() = context.sendBroadcast(
        Intent(CoreService.ACTION_NETWORK_POLICY_CHANGED).setPackage(context.packageName),
    )
    SettingsSection("ЗАЩИТА И МАРШРУТИЗАЦИЯ") {
        var domains by rememberSaveable { mutableStateOf(options.directDomains.joinToString("\n")) }
        var domainError by rememberSaveable { mutableStateOf<String?>(null) }
        PixelPanel("ПРЯМЫЕ ДОМЕНЫ") {
            Text(
                "Один домен на строку. example.org включает и его поддомены. Пустой список удаляет исключения.",
                style = MaterialTheme.typography.bodySmall,
            )
            PixelTextField(domains, {
                domains = it
                domainError = null
            })
            domainError?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            PixelButton("Сохранить домены", {
                val normalized = try {
                    DirectDomains.normalize(domains.lineSequence().filterNot(String::isBlank).toList())
                } catch (e: IllegalArgumentException) {
                    domainError = e.message
                    null
                }
                if (normalized != null && saveOption(context) { options.directDomains = normalized }) {
                    domains = normalized.joinToString("\n")
                    domainError = null
                    changed()
                    Toast.makeText(context, "Прямые домены сохранены", Toast.LENGTH_SHORT).show()
                }
            })
        }
        PolicySwitch(
            "СТРОГАЯ ПРИВАТНОСТЬ",
            "DNS через Tor, блокировка UDP и только явные прямые домены. Нужна системная блокировка подключений без VPN. Применяется при переподключении.",
            remember { runCatching { options.strictPrivacy }.getOrDefault(false) },
            { options.strictPrivacy = it }, ::changed,
        )
        PolicySwitch(
            "ПРЯМАЯ ЗАГРУЗКА ДО ЗАПУСКА TOR",
            "Разрешить загрузку ресурсов напрямую, пока Tor недоступен в строгом режиме.",
            remember { runCatching { options.allowDirectResourceBootstrap }.getOrDefault(false) },
            { options.allowDirectResourceBootstrap = it }, ::changed,
        )
        PolicySwitch(
            "СТРОГИЙ UDP",
            "Блокировать зарубежный UDP вместо выхода напрямую. В режиме Anti-DPI это также отключает QUIC к зарубежным сайтам.",
            remember { runCatching { options.strictUdp }.getOrDefault(false) },
            { options.strictUdp = it }, ::changed,
        )
        PolicySwitch(
            "ДОСТУП К LAN",
            "Разрешить локальные адреса напрямую. Выключите, чтобы приложения в туннеле не видели роутер и устройства сети.",
            remember { runCatching { options.allowLan }.getOrDefault(true) },
            { options.allowLan = it }, ::changed,
        )
        PolicySwitch(
            "ВХОД В CAPTIVE PORTAL",
            "Когда Android обнаружит портал, временно пустить только системное окно авторизации вне VPN.",
            remember { runCatching { options.captivePortalBypass }.getOrDefault(true) },
            { options.captivePortalBypass = it }, ::changed,
        )
        PolicySwitch(
            "АДАПТИВНЫЕ МОСТЫ И МАРШРУТЫ",
            "В фоне проверять мосты и скорость Tor. При замедлении выбирать более быстрый маршрут для новых соединений. Проверки маршрута расходуют около 41 МБ в сутки без повторов.",
            remember { runCatching { options.adaptiveBridges }.getOrDefault(true) },
            { options.adaptiveBridges = it }, ::changed,
        )
    }
}

@Composable
private fun PolicySwitch(
    title: String,
    description: String,
    initial: Boolean,
    save: (Boolean) -> Unit,
    changed: () -> Unit,
) {
    val context = LocalContext.current
    var on by remember { mutableStateOf(initial) }
    PixelPanel(title, accent = if (on) Px.GreenDim else Px.Border) {
        Text(description, style = MaterialTheme.typography.bodySmall)
        ToggleRow(if(on)"Включено" else "Выключено",on) {
            if (saveOption(context) { save(!on) }) {
                on = !on
                changed()
            }
        }
    }
}

@Composable
private fun AlwaysOnPanel() {
    val context = LocalContext.current
    PixelPanel("ЗАЩИТА ОТ УТЕЧЕК ПРИ ОТКЛЮЧЕНИИ") {
        Text(
            "В системных настройках VPN включите «Постоянная VPN» и «Блокировать соединения без VPN». " +
                "Тогда Android не выпустит трафик наружу при остановке или перезапуске Plastun.",
            style = MaterialTheme.typography.bodySmall,
        )
        PixelButton(
            "Системные настройки VPN",
            {
                runCatching {
                    context.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
                }.onFailure { Toast.makeText(context, "Настройки VPN недоступны", Toast.LENGTH_LONG).show() }
            },
            Modifier.fillMaxWidth(),
            height = 40.dp,
        )
    }
}

@Composable
private fun WhitelistPanel(paths: Paths) {
    val context = LocalContext.current
    val options = remember { app.plastun.core.Options(paths) }
    var on by remember { mutableStateOf(options.whitelistMode) }
    PixelPanel("БЕЛЫЕ СПИСКИ", accent = if (on) Px.Amber else Px.GreenDim) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Lamp(if (on) Px.Amber else Px.Border)
            Text(if (on) "ВКЛЮЧЁН" else "ВЫКЛЮЧЕН", style = MaterialTheme.typography.titleSmall)
        }
        Text(
            "> для мобильного интернета, где работают только российские сервисы: Tor ходит к мостам " +
                "через VLESS-серверы из обновляемых подписок. Без vanilla-мостов: " +
                "obfs4, webtunnel, snowflake и meek_lite.\n> если VPN включён, Plastun сам переподключится",
            style = MaterialTheme.typography.bodySmall,
        )
        PixelButton(
            if (on) "Выключить" else "Включить",
            {
                if (saveOption(context) { options.whitelistMode = !on }) {
                    on = !on
                    Reconnector.settingsChanged(context, "white lists ${if (on) "on" else "off"}")
                }
            },
            Modifier.fillMaxWidth(),
            kind = if (on) PixelButtonKind.DANGER else PixelButtonKind.SECONDARY,
            height = 40.dp,
        )
    }
}

@Composable
private fun SharePanel(paths: Paths) {
    val context = LocalContext.current
    val options = remember { app.plastun.core.Options(paths) }
    var on by remember { mutableStateOf(options.shareEnabled) }
    var credentials by remember { mutableStateOf(runCatching { options.share }.getOrNull()) }
    var port by remember { mutableIntStateOf(credentials?.first ?: 0) }
    var addresses by remember { mutableStateOf(emptyList<String>()) }
    LaunchedEffect(Unit) {
        while (true) {
            addresses = withContext(Dispatchers.IO) { tetherAddresses() }
            delay(3_000)
        }
    }
    fun changed() = context.sendBroadcast(Intent(CoreService.ACTION_SHARE_CHANGED).setPackage(context.packageName))
    PixelPanel("РАЗДАЧА НА КОМПЬЮТЕР", accent = if (on) Px.Green else Px.GreenDim) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Lamp(if (on) Px.Green else Px.Border)
            Text(if (on) "ВКЛЮЧЕНА · порт ${if (port > 0) port else "—"}" else "ВЫКЛЮЧЕНА", style = MaterialTheme.typography.titleSmall)
        }
        Text(
            "> компьютер подключается к точке доступа или USB-модему телефона, на нём работает " +
                "sing-box, и весь его трафик идёт по тем же правилам: RU напрямую, остальное через Tor.\n" +
                "> 1. включи раздачу  2. отправь файлы на компьютер  3. Debian/Ubuntu: sudo bash plastun-linux.sh, " +
                "Windows: plastun-windows.ps1 от администратора",
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            if (addresses.isEmpty()) "> точка доступа / USB-модем: не включены"
            else "> телефон в локальной сети: ${addresses.joinToString()}",
            style = MaterialTheme.typography.bodySmall.copy(color = if (addresses.isEmpty()) Px.Amber else Px.Text),
        )
        PixelButton(
            if (on) "Выключить" else "Включить",
            {
                if (saveOption(context) { options.shareEnabled = !on }) {
                    on = !on
                    changed()
                }
            },
            Modifier.fillMaxWidth(),
            kind = if (on) PixelButtonKind.DANGER else PixelButtonKind.SECONDARY,
            height = 40.dp,
        )
        PixelButton(
            "Отправить файлы на компьютер",
            {
                val current = credentials
                if (current == null) optionError(context) else sharePcFiles(context, current)
            },
            Modifier.fillMaxWidth(),
            height = 40.dp,
        )
        PixelButton(
            "Новый ключ",
            {
                val generated = runCatching { options.regenerateShare() }.getOrNull()
                if (generated == null) {
                    optionError(context)
                } else {
                    credentials = generated
                    port = generated.first
                    changed()
                    Toast.makeText(context, "Ключ заменён — отправь файлы заново", Toast.LENGTH_LONG).show()
                }
            },
            Modifier.fillMaxWidth(),
            height = 40.dp,
        )
    }
}

@Composable
private fun LanProxyPanel(paths: Paths) {
    val context = LocalContext.current
    val options = remember { app.plastun.core.Options(paths) }
    var on by remember { mutableStateOf(options.lanProxy) }
    var hotspotOnly by remember { mutableStateOf(options.lanProxyHotspotOnly) }
    var addresses by remember { mutableStateOf(emptyList<String>()) }
    LaunchedEffect(hotspotOnly) {
        while (true) {
            addresses = withContext(Dispatchers.IO) { if (hotspotOnly) tetherAddresses() else lanAddresses() }
            delay(3_000)
        }
    }
    val port = app.plastun.vpn.SingBoxConfig.LAN_PROXY_PORT
    val host = addresses.firstOrNull()?.substringBefore(' ') ?: "IP-телефона"
    PixelPanel("ПРОКСИ ДЛЯ ТОЧКИ ДОСТУПА", accent = if (on) Px.Green else Px.GreenDim) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Lamp(if (on) Px.Green else Px.Border)
            Text(if (on) "ВКЛЮЧЁН · порт $port" else "ВЫКЛЮЧЕН", style = MaterialTheme.typography.titleSmall)
        }
        Text(
            "> без установки: на компьютере или другом телефоне в настройках Wi-Fi → прокси → вручную " +
                "укажи адрес телефона и порт $port. Браузеры и большинство программ пойдут по правилам " +
                "Plastun: RU напрямую, остальное через Tor. Это HTTP- и SOCKS5-прокси на одном порту.\n" +
                "> работает, пока Plastun подключён. Без пароля, поэтому пускает только " +
                (if (hotspotOnly) "устройства в точке доступа и USB-модеме телефона" else "адреса 192.168.x.x: точку доступа, USB-модем и домашний Wi-Fi") +
                ".\n" +
                "> git: git config --global http.proxy http://$host:$port\n" +
                "> ssh: ssh -o ProxyCommand='nc -X 5 -x $host:$port %h %p' …\n" +
                "> всё целиком, вместе с ssh и UDP, — «Раздача на компьютер»",
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            if (addresses.isEmpty()) {
                if (hotspotOnly) "> точка доступа / USB-модем: не включены" else "> точка доступа / USB-модем / Wi-Fi 192.168.x.x: не найдены"
            }
            else "> адрес телефона: ${addresses.joinToString()}",
            style = MaterialTheme.typography.bodySmall.copy(color = if (addresses.isEmpty()) Px.Amber else Px.Text),
        )
        PixelButton(
            if (on) "Выключить" else "Включить",
            {
                if (saveOption(context) { options.lanProxy = !on }) {
                    on = !on
                    context.sendBroadcast(Intent(CoreService.ACTION_SHARE_CHANGED).setPackage(context.packageName))
                }
            },
            Modifier.fillMaxWidth(),
            kind = if (on) PixelButtonKind.DANGER else PixelButtonKind.SECONDARY,
            height = 40.dp,
        )
        PixelButton(
            if (hotspotOnly) "Пускать и домашний Wi-Fi" else "Только точка доступа и USB",
            {
                if (saveOption(context) { options.lanProxyHotspotOnly = !hotspotOnly }) {
                    hotspotOnly = !hotspotOnly
                    context.sendBroadcast(Intent(CoreService.ACTION_SHARE_CHANGED).setPackage(context.packageName))
                }
            },
            Modifier.fillMaxWidth(),
            kind = PixelButtonKind.SECONDARY,
            height = 40.dp,
        )
    }
}

/** The phone's 192.168.x.x addresses (hotspot, USB/Bluetooth tethering, Wi-Fi), the ones the LAN proxy accepts. */
private fun lanAddresses(): List<String> = runCatching {
    java.net.NetworkInterface.getNetworkInterfaces().toList()
        .filter { it.isUp && !it.isLoopback }
        .flatMap { ni ->
            ni.inetAddresses.toList().filterIsInstance<java.net.Inet4Address>()
                .filter { it.hostAddress?.startsWith("192.168.") == true }
                .map { "${it.hostAddress} (${ni.name})" }
        }
}.getOrDefault(emptyList())

/** IPv4 addresses of the phone on its hotspot / USB / Bluetooth tethering interfaces. */
private fun tetherAddresses(): List<String> = Tethering.addresses().map { "${it.ip} (${it.interfaceName})" }

/** Writes the computer's config and installers and opens the share sheet. */
private fun sharePcFiles(context: Context, credentials: Pair<Int, String>) {
    val (port, key) = credentials
    val dir = File(context.cacheDir, "share").apply { deleteRecursively(); mkdirs() }
    val files = listOf(
        File(dir, "plastun-linux.sh").apply { writeText(app.plastun.share.PcConfig.linuxScript(port, key)) },
        // CRLF for Windows PowerShell.
        File(dir, "plastun-windows.ps1").apply {
            writeText(app.plastun.share.PcConfig.windowsScript(port, key).replace("\n", "\r\n"))
        },
        File(dir, "plastun-pc.json").apply { writeText(app.plastun.share.PcConfig.json(port, key)) },
    )
    val authority = "${context.packageName}.share"
    val uris = ArrayList(files.map { androidx.core.content.FileProvider.getUriForFile(context, authority, it) })
    val send = Intent(Intent.ACTION_SEND_MULTIPLE)
        .setType("*/*")
        .putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
        .putExtra(Intent.EXTRA_SUBJECT, "Plastun: файлы для компьютера")
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    context.startActivity(Intent.createChooser(send, "Отправить на компьютер").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
}

@Composable
private fun AntiDpiPanel(paths: Paths) {
    val context = LocalContext.current
    val options = remember { app.plastun.core.Options(paths) }
    var on by remember { mutableStateOf(options.antiDpi) }
    PixelPanel("АНТИ-DPI", accent = if (on) Px.GreenDim else Px.Amber) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Lamp(if (on) Px.Green else Px.Border)
            Text(if (on) "ВКЛЮЧЁН" else "ВЫКЛЮЧЕН", style = MaterialTheme.typography.titleSmall)
        }
        Text(
            "> подключения мостов webtunnel/obfs4/snowflake/meek идут через sing-box, " +
                "TLS ClientHello режется на фрагменты — DPI не видит SNI. " +
                "Vanilla-мосты tor подключает сам.\n> если VPN включён, Plastun сам переподключится",
            style = MaterialTheme.typography.bodySmall,
        )
        PixelButton(
            if (on) "Выключить" else "Включить",
            {
                if (saveOption(context) { options.antiDpi = !on }) {
                    on = !on
                    Reconnector.settingsChanged(context, "anti-DPI ${if (on) "on" else "off"}")
                }
            },
            Modifier.fillMaxWidth(),
            kind = if (on) PixelButtonKind.DANGER else PixelButtonKind.SECONDARY,
            height = 40.dp,
        )
    }
}

@Composable
private fun AboutPanel() {
    val context = LocalContext.current
    var components by remember { mutableStateOf<List<ComponentStatus>?>(null) }
    LaunchedEffect(Unit) {
        components = withContext(Dispatchers.IO) { ComponentInfo.probe(context.applicationContext) }
    }
    PixelPanel("О ПРИЛОЖЕНИИ") {
        Text("plastun ${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodyMedium)
        val list = components
        if (list == null) {
            Text("> проверка компонентов…", style = MaterialTheme.typography.bodySmall)
        } else {
            for (c in list) {
                Text(
                    "> ${c.name}: ${c.version ?: "ошибка: ${c.error}"}",
                    style = MaterialTheme.typography.bodySmall.copy(color = if (c.version != null) Px.TextDim else Px.Red),
                )
            }
        }
        Text("Шрифты Press Start 2P, DotGothic16 (SIL OFL 1.1)", style = MaterialTheme.typography.bodySmall)
    }
}

// ---------------------------------------------------------------- status

/**
 * Follows the :core process status broadcasts. The UI asks again every few
 * seconds; if a process that was on stops answering (crashed or killed by
 * Android), it is shown as off instead of hanging in its last state.
 */
@Composable
fun rememberCoreStatus(): CoreStatus {
    val context = LocalContext.current
    var status by remember { mutableStateOf(CoreStatus()) }
    var answeredAt by remember { mutableLongStateOf(0L) }
    DisposableEffect(Unit) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                status = CoreStatus.fromIntent(intent)
                answeredAt = android.os.SystemClock.elapsedRealtime()
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(CoreStatus.ACTION_STATUS), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        onDispose { context.unregisterReceiver(receiver) }
    }
    LaunchedEffect(Unit) {
        while (true) {
            val askedAt = android.os.SystemClock.elapsedRealtime()
            // A running core answers with its current status; with no core nobody answers.
            context.sendBroadcast(Intent(CoreStatus.ACTION_QUERY).setPackage(context.packageName))
            delay(STATUS_REPLY_MS)
            if (answeredAt < askedAt && !status.phase.off) status = CoreStatus()
            delay(STATUS_POLL_MS - STATUS_REPLY_MS)
        }
    }
    return status
}

private const val STATUS_POLL_MS = 5_000L
private const val STATUS_REPLY_MS = 3_000L

@Composable
private fun ProfileSettings(paths: Paths, status: CoreStatus) {
    val liveEnabled = androidx.compose.runtime.rememberUpdatedState(status.phase.vpnUp && status.profileMode !in setOf("tor","standalone"))
    val context=LocalContext.current
    val scope=androidx.compose.runtime.rememberCoroutineScope()
    val folder=File(paths.singBox,"profiles")
    var rev by remember {mutableIntStateOf(0)}
    val data=remember(rev){runCatching{ProxyProfiles.load(paths.settings)}.getOrDefault(JSONObject())}
    val prefs=context.getSharedPreferences("release-checks",Context.MODE_PRIVATE)
    fun change(key:String,value:Any){
        if(saveOption(context){ProxyProfiles.update(paths.settings,key,value)}){
            rev++;Reconnector.settingsChanged(context,"profiles")
        }
    }
    fun lines(key:String):List<String>{
        val a=data.optJSONArray(key)?:return emptyList()
        return (0 until a.length()).map{a.getString(it)}
    }
    fun notifyUser(text:String)=Toast.makeText(context,text,Toast.LENGTH_LONG).show()
    fun strictPrivacy()=runCatching{app.plastun.core.Options(paths).snapshot().strictPrivacy}.getOrDefault(true)
    val importer=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()){uri->
        if(uri!=null)scope.launch{
            runCatching {
                val added=withContext(Dispatchers.IO){
                    val rows=ProxyProfiles.readZip(requireNotNull(context.contentResolver.openInputStream(uri)))
                    ProxyProfiles.mergeImported(paths.settings,rows)
                }
                if(added>0){
                    rev++
                    Reconnector.settingsChanged(context,"profiles")
                    notifyUser("Добавлено серверов: "+added)
                }else notifyUser("Все серверы уже в списке")
            }.onFailure{notifyUser("Ошибка импорта ZIP")}
        }
    }
    val exporter=rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")){uri->
        if(uri!=null)scope.launch{
            runCatching{withContext(Dispatchers.IO){
                require(!strictPrivacy())
                ProxyProfiles.archive(folder,ProxyProfiles.load(paths.settings)).inputStream().use{src->
                    requireNotNull(context.contentResolver.openOutputStream(uri,"wt")).use{src.copyTo(it)}
                }
            }}.onFailure{notifyUser("Список пока недоступен")}
        }
    }
    SettingsSection("Подключение") {
        val protocol=data.optString("mode","auto")
        val prefsOptions=remember{app.plastun.core.Options(paths)}
        if(ProxyProfiles.connection(data)=="vpn" && !prefsOptions.strictPrivacy){
            PixelButton("Протокол VPN · "+ProxyProfiles.protocolLabel(protocol),{
                showRouteChoices(context,scope,folder,protocol,false,prefsOptions.exitCountry,live={liveEnabled.value}){change("mode",it)}
            })
        }
        PixelButton("Стратегия · "+SharedPolicy.STRATEGY_LABELS.getValue(data.optString("strategy","auto")),{
            AlertDialog.Builder(context).setItems(SharedPolicy.STRATEGY_LABELS.values.toTypedArray()){_,i->change("strategy",ProxyProfiles.strategies[i])}.show()
        })
        val preview=data.optBoolean("preview_enabled",true)
        ToggleRow("Проверка до подключения",preview){change("preview_enabled",!preview)}
    }
    SettingsSection("Серверы") {
        PixelButton("Обновление списков · "+data.optInt("interval",60)+" мин",{
            val minutes=listOf(5,15,30,60,180,360,720,1440)
            AlertDialog.Builder(context).setItems(minutes.map{it.toString()+" мин"}.toTypedArray()){_,i->
                change("interval",minutes[i])
            }.show()
        })
        PixelButton("Обновить списки",{
            if(strictPrivacy())notifyUser("В строгом режиме обновление списков прокси отключено")
            else if(saveOption(context){folder.mkdirs();File(folder,"refresh").writeText("")})
                notifyUser("Запрос сохранён. Списки обновятся при работе проверки.")
        })
        PixelButton("Личные серверы",{
            val edit=android.widget.EditText(context).apply{setText(lines("links").joinToString("\n"));setSingleLine(false)}
            AlertDialog.Builder(context).setTitle("Одна ссылка на строку").setView(edit)
                .setPositiveButton("Сохранить"){_,_->change("links",org.json.JSONArray(edit.text.lines().map{it.trim()}.filter{it.isNotBlank()}.distinct()))}
                .setNegativeButton("Отмена",null).show()
        })
        PixelButton("Импорт ZIP",{importer.launch(arrayOf("application/zip","application/octet-stream"))})
        PixelButton("Экспорт ZIP",{
            if(strictPrivacy())notifyUser("Экспорт отключён в строгом режиме")
            else exporter.launch("plastun.zip")
        })
        PixelButton("Рейтинг и источники",{
            if(strictPrivacy()){
                notifyUser("Рейтинг прокси отключён в строгом режиме")
                return@PixelButton
            }
            val reportFile=File(folder,"routes.json")
            val adapter=RouteAdapter(context)
            var stats=JSONObject()
            var ids=listOf<String>()
            // The standard dialog title can truncate the recheck count after two lines.
            val builder = AlertDialog.Builder(context)
            val progressTitle = android.widget.TextView(builder.context).apply {
                val inset = (16 * resources.displayMetrics.density).toInt()
                setPadding(inset, inset, inset, inset / 2)
                textSize = 16f
                text = "Рейтинг и источники"
            }
            val dialog=builder.setCustomTitle(progressTitle)
                .setNeutralButton("Источники"){_,_->
                    val sources=stats.optJSONObject("Sources")?:JSONObject()
                    val report=sources.keys().asSequence().sorted().joinToString("\n"){it+" · "+sources.optInt(it)}
                    AlertDialog.Builder(context).setTitle("Источники").setMessage(report.ifEmpty{"Нет результатов"}).show()
                }.setAdapter(adapter){_,i->
                val id=ids.getOrNull(i) ?: return@setAdapter
                AlertDialog.Builder(context).setItems(arrayOf("Закрепить","Избранное","Блокировать","Сбросить")){_,j->
                    val rules=lines("rules").filterNot{it.endsWith(":"+id)||j==0&&it.startsWith("pin:")}.toMutableList()
                    if(j<3) rules.add(listOf("pin","favorite","block")[j]+":"+id)
                    change("rules",org.json.JSONArray(rules))
                }.show()
            }.show()
            val refresh=scope.launch {
                var stamp=-1L
                var lastRoute: String? = null
                val routeFile = File(folder,"route.json")
                while(dialog.isShowing){
                    val enabledNow = liveEnabled.value
                    val updated=withContext(Dispatchers.IO){
                        val at=reportFile.lastModified()
                        val live = if (enabledNow) runCatching {
                            ProxyProfiles.liveVpn(JSONObject(routeFile.readText()))
                        }.getOrNull() else null
                        val routeText = live?.toString()
                        if(at==stamp && routeText==lastRoute)null else runCatching {
                            val data=if(reportFile.exists()) JSONObject(reportFile.readText()) else JSONObject()
                            val values = ProxyProfiles.rankingRows(data, live)
                            lastRoute = routeText
                            Triple(at,data,values)
                        }.getOrNull()
                    }
                    if(updated!=null && dialog.isShowing){
                        stamp=updated.first
                        stats=updated.second
                        ids=updated.third.map{it.first}
                        adapter.setNotifyOnChange(false)
                        adapter.clear()
                        adapter.addAll(updated.third.map{it.second})
                        adapter.notifyDataSetChanged()
                    }
                    val counters=withContext(Dispatchers.IO){
                        val file=File(folder,"progress.json")
                        if(file.lastModified()>=stamp)runCatching{JSONObject(file.readText())}.getOrNull() else null
                    }?:stats
                    if(dialog.isShowing)progressTitle.text = ProxyProfiles.progressText(counters, lastRoute != null)
                    delay(1000)
                }
            }
            dialog.setOnDismissListener { refresh.cancel() }
        })
        if (lines("rules").isNotEmpty()) {
            PixelButton("Сбросить правила", {
                AlertDialog.Builder(context)
                    .setTitle("Сбросить правила серверов?")
                    .setMessage("Будут удалены закрепления, избранное и блокировки серверов.")
                    .setNegativeButton("Отмена", null)
                    .setPositiveButton("Сбросить") { _, _ -> change("rules", org.json.JSONArray()) }
                    .show()
            }, kind = PixelButtonKind.DANGER)
        }
    }
    SettingsSection("Обновления приложения") {
        val enabled=prefs.getBoolean("enabled",true)
        ToggleRow("Автопроверка обновлений",enabled){prefs.edit().putBoolean("enabled",!enabled).apply();rev++}
        PixelButton("Проверить обновления",{scope.launch{
            runCatching{withContext(Dispatchers.IO){app.plastun.core.AppUpdates.check(BuildConfig.VERSION_NAME, paths, manual = true)}}.onSuccess{(msg,url)->
                if(url==null)notifyUser(msg) else ReleaseChecks.offer.value=msg to url
            }.onFailure{notifyUser("Не удалось проверить обновления")}
        }})
    }
}
