package app.plastun.ui

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import app.plastun.core.AppRules
import app.plastun.core.Paths
import app.plastun.vpn.CoreService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class AppEntry(val pkg: String, val label: String, val system: Boolean)

private enum class AppFilter(val label: String) { ALL("ВСЕ"), DIRECT("НАПРЯМУЮ"), TOR("TOR"), BLOCK("БЛОК") }

@Composable
fun AppsScreen() {
    val context = LocalContext.current
    val rules = remember { AppRules(Paths(context)) }
    var modes by remember { mutableStateOf(rules.all()) }
    var apps by remember { mutableStateOf<List<AppEntry>?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf(AppFilter.ALL) }
    var showSystem by rememberSaveable { mutableStateOf(false) }
    val icons = remember { mutableMapOf<String, ImageBitmap?>() }
    LaunchedEffect(Unit) { apps = withContext(Dispatchers.IO) { loadApps(context) } }

    fun change(updates: Map<String, AppRules.Mode>): Boolean {
        return try {
            rules.update(updates)
            modes = rules.all()
            context.sendBroadcast(Intent(CoreService.ACTION_APPS_CHANGED).setPackage(context.packageName))
            true
        } catch (_: Exception) {
            Toast.makeText(context, "Не удалось сохранить режим приложения", Toast.LENGTH_LONG).show()
            false
        }
    }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        BasicTextField(
            value = query,
            onValueChange = { query = it },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyMedium.copy(color = Px.Text),
            cursorBrush = SolidColor(Px.Green),
            modifier = Modifier.fillMaxWidth().border(2.dp, Px.Border).background(Px.Bg).padding(10.dp),
            decorationBox = { inner ->
                if (query.isEmpty()) Text("поиск_", style = MaterialTheme.typography.bodyMedium.copy(color = Px.TextDim))
                inner()
            },
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            for (f in AppFilter.entries) Chip(f.label, f == filter) { filter = f }
            Chip("СИСТ", showSystem) { showSystem = !showSystem }
        }
        val list = apps
        if (list == null) {
            Text("> чтение списка приложений…", style = MaterialTheme.typography.bodySmall)
            return@Column
        }
        val shown = remember(list, modes, showSystem, filter, query) {
            list.filter { app ->
                val mode = modes[app.pkg] ?: AppRules.Mode.RULES
                (showSystem || !app.system || mode != AppRules.Mode.RULES) &&
                    when (filter) {
                        AppFilter.ALL -> true
                        AppFilter.DIRECT -> mode == AppRules.Mode.DIRECT
                        AppFilter.TOR -> mode == AppRules.Mode.TOR
                        AppFilter.BLOCK -> mode == AppRules.Mode.BLOCK
                    } &&
                    (query.isBlank() || app.label.contains(query, true) || app.pkg.contains(query, true))
            }
        }
        Text("> ${shown.size} из ${list.size}", style = MaterialTheme.typography.bodySmall)
        LazyColumn(
            Modifier.fillMaxWidth().weight(1f).border(2.dp, Px.Border).background(Px.Panel),
        ) {
            if (shown.isEmpty()) item {
                Text("Нет совпадений. Проверьте поиск и фильтры.", Modifier.padding(12.dp),
                    style = MaterialTheme.typography.bodyMedium)
            }
            if (query.isBlank() && filter == AppFilter.ALL) item {
                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "> касание режима: ПРАВИЛА → НАПРЯМУЮ → TOR → БЛОК\n" +
                            "НАПРЯМУЮ — приложение вне VPN; TOR — внешний TCP через Tor, UDP блокируется; БЛОК — запрет трафика и DNS.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    PixelButton(
                        "Банки и госуслуги → напрямую",
                        {
                            val installed = list.map { it.pkg }.toSet()
                            val found = AppRules.RUSSIAN_SERVICES.filter { it in installed }
                            if (found.isEmpty()) {
                                Toast.makeText(context, "Не найдено", Toast.LENGTH_SHORT).show()
                            } else if (change(found.associateWith { AppRules.Mode.DIRECT })) {
                                Toast.makeText(context, "Напрямую: ${found.size}", Toast.LENGTH_SHORT).show()
                            }
                        },
                        Modifier.fillMaxWidth(),
                    )
                }
            }
            items(shown, key = { it.pkg }) { app ->
                val mode = modes[app.pkg] ?: AppRules.Mode.RULES
                AppRow(app, mode, icons) {
                    val next = AppRules.Mode.entries[(mode.ordinal + 1) % AppRules.Mode.entries.size]
                    change(mapOf(app.pkg to next))
                }
            }
        }
    }
}

@Composable
private fun Chip(label: String, selected: Boolean, onClick: () -> Unit) {
    Box(
        Modifier
            .border(2.dp, if (selected) Px.Green else Px.Border)
            .background(if (selected) Px.Green else Px.Bg)
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 7.dp),
    ) {
        Text(label, style = MaterialTheme.typography.titleSmall.copy(color = if (selected) Px.Bg else Px.Text))
    }
}

@Composable
private fun AppRow(app: AppEntry, mode: AppRules.Mode, icons: MutableMap<String, ImageBitmap?>, onToggle: () -> Unit) {
    val context = LocalContext.current
    val icon by produceState<ImageBitmap?>(icons[app.pkg], app.pkg) {
        if (!icons.containsKey(app.pkg)) {
            value = withContext(Dispatchers.IO) {
                runCatching { context.packageManager.getApplicationIcon(app.pkg).toBitmap(48, 48).asImageBitmap() }.getOrNull()
            }
            icons[app.pkg] = value
        }
    }
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onToggle).padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(Modifier.size(28.dp).background(Px.Bg)) {
            // Low-resolution icons drawn without smoothing: they look pixelated on purpose.
            icon?.let { Image(it, null, Modifier.fillMaxSize(), filterQuality = FilterQuality.None) }
        }
        Column(Modifier.weight(1f)) {
            Text(app.label, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(app.pkg, style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp), maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        val (label, color) = when (mode) {
            AppRules.Mode.RULES -> "ПРАВИЛА" to Px.GreenDim
            AppRules.Mode.DIRECT -> "НАПРЯМУЮ" to Px.Amber
            AppRules.Mode.TOR -> "TOR" to Px.Green
            AppRules.Mode.BLOCK -> "БЛОК" to Px.Red
        }
        Box(
            Modifier.width(92.dp).border(2.dp, color).background(if (mode == AppRules.Mode.RULES) Px.Bg else color)
                .padding(vertical = 6.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(label, style = MaterialTheme.typography.titleSmall.copy(color = if (mode == AppRules.Mode.RULES) Px.Text else Px.Bg))
        }
    }
}

/** Installed apps that can use the network, except Plastun itself. */
private fun loadApps(context: Context): List<AppEntry> {
    val pm = context.packageManager
    @Suppress("DEPRECATION")
    val packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
    return packages.asSequence()
        .filter { it.packageName != context.packageName }
        .filter { it.requestedPermissions?.contains(android.Manifest.permission.INTERNET) == true }
        .mapNotNull { info ->
            val ai = info.applicationInfo ?: return@mapNotNull null
            val system = ai.flags and ApplicationInfo.FLAG_SYSTEM != 0 && ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP == 0
            AppEntry(info.packageName, pm.getApplicationLabel(ai).toString(), system)
        }
        .sortedWith(compareBy({ it.system }, { it.label.lowercase() }))
        .toList()
}

