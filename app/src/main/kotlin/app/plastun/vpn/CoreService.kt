package app.plastun.vpn

import java.io.IOException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import app.plastun.BuildConfig
import app.plastun.tor.ExitRotation
import app.plastun.tor.ExitPin
import app.plastun.tor.TorSwitch
import app.plastun.ComponentInfo
import app.plastun.MainActivity
import app.plastun.R
import app.plastun.core.BundledResources
import app.plastun.core.CustomBridges
import app.plastun.core.AppRules
import app.plastun.core.Options
import app.plastun.core.Paths
import app.plastun.core.LogTail
import app.plastun.core.ResourceUpdater
import app.plastun.core.updateError
import app.plastun.core.SharedPolicy
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import app.plastun.core.libbox.CommandServer
import app.plastun.core.libbox.CommandServerHandler
import app.plastun.core.libbox.Libbox
import app.plastun.core.libbox.OverrideOptions
import app.plastun.core.libbox.SetupOptions
import app.plastun.core.libbox.SystemProxyStatus
import app.plastun.tor.Bridge
import app.plastun.tor.BridgeProbe
import app.plastun.tor.BridgeProbeHistory
import app.plastun.tor.BridgeSelector
import app.plastun.tor.BridgeStats
import app.plastun.tor.Lyrebird
import app.plastun.tor.TorConfig
import app.plastun.tor.TorController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import app.plastun.tor.RouteSelector
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * The VPN: runs in its own process (":core") with tor and sing-box.
 *
 * The process exits when the VPN stops, so tor and sing-box always start from
 * a clean process (tor cannot be started twice in one process).
 */
class CoreService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var paths: Paths
    private lateinit var tor: TorController
    private lateinit var monitor: DefaultNetworkMonitor
    private lateinit var platform: CorePlatform
    private var commandServer: CommandServer? = null
    private var lyrebird: Lyrebird? = null

    /** Only [dispatch] changes the phase; see [CoreMachine] for the lifecycle. */
    private val status = MutableStateFlow(CoreStatus(CorePhase.IDLE))
    private val phase: CorePhase get() = status.value.phase
    private val phaseLock = Any()

    /**
     * Applies [event] to the lifecycle. Returns false (and changes nothing) when
     * the event does not apply to the current phase, e.g. a start finishing
     * after the user pressed stop. [transform] adjusts the rest of the status.
     */
    private fun dispatch(event: CoreEvent, transform: (CoreStatus) -> CoreStatus = { it }): Boolean {
        synchronized(phaseLock) {
            val from = phase
            val to = CoreMachine.next(from, event)
            if (to == null) {
                Log.i(TAG, "ignored in $from: ${event.label}")
                return false
            }
            status.update { transform(it).copy(phase = to, connectedSince = when {
                to != CorePhase.CONNECTED -> 0L
                from == to -> it.connectedSince
                else -> SystemClock.elapsedRealtime()
            }) }
            tor.note("state: $from → $to (${event.label})")
        }
        return true
    }

    private data class ConnectOptions(
        val antiDpi: Boolean, val whitelist: Boolean, val exitCountry: String, val strictPrivacy: Boolean, val customOnly: Boolean, val fixedExit: Boolean,
    )

    @Volatile private var profileMode = "tor"
    private val privateRouting get() = connectOptions?.strictPrivacy == true

    /** Settings applied at the start of the current Tor connection. */
    @Volatile
    private var connectOptions: ConnectOptions? = null

    private fun Options.Snapshot.connectOptions() = ConnectOptions(antiDpi || strictPrivacy, whitelistMode, exitCountry, strictPrivacy, customBridgesOnly, fixedExit)

    @Volatile private var pin: ExitPin? = null

    private var exitTransports: Map<String, String> = emptyMap()
    @Volatile private var lastExitTest: Long? = null
    @Volatile private var scanPending=false
    @Volatile private var exitIntervalMs = 15 * 60_000L

    private fun refreshExitInterval() {
        exitIntervalMs = options.exitProbeIntervalMinutes * 60_000L
    }

    private fun exitTestDue(selection: ExitPin): Boolean {
        val last = lastExitTest ?: return true
        val interval = if (scanPending && !selection.fixed) 15000L else if (selection.current == ExitPin.PENDING || selection.needsCheck) 60_000L else exitIntervalMs
        return SystemClock.elapsedRealtime() - last >= interval
    }

    private fun exitProgress(message: String) {
        status.update { it.copy(exitMessage = message, changingExit = true) }
    }

    private suspend fun testedExits(selection: ExitPin, compare: Boolean): ExitPin.Selection {
        val network = monitor.currentNetwork ?: return ExitPin.Selection()
        val active = bridgeLock.withLock { bridgeBatches.getOrNull(batchIndex) } ?: return ExitPin.Selection()
        if(compare)scanPending=false
        val verify = compare && selection.needsCheck
        var groups:Map<String,List<String>> = emptyMap()
        val candidates = if (verify) emptyList() else {
            val consensus = tor.exitConsensus()
            val geo = paths.resource(BundledResources.TOR_GEOIP)
            tor.note("exit probe: bootstrap=${tor.state.value.bootstrap} geoipBytes=${geo.length()} consensusChars=${consensus.length}")
            val locations=mutableMapOf<String,String>()
            val choices=withContext(Dispatchers.IO){selection.choices(consensus,locations)}
            if(compare && !selection.fixed)
                groups=choices.groupBy{locations.getValue(it)}
            choices
        }
        tor.note("exit probe: candidates=${candidates.size} verify=$verify")
        if (candidates.isEmpty() && !verify) return ExitPin.Selection()
        val baseline = selection.current.takeIf { compare && it != ExitPin.PENDING }
        val ids = if (baseline == null) candidates else candidates + baseline
        exitProgress("Запуск отдельного Tor для проверки нод…")
        val probe = BridgeProbe(this, paths.resource(BundledResources.TOR_GEOIP),
            connectOptions?.exitCountry.orEmpty(), selection) { tor.note("exit probe: $it") }
        val current = { !phase.finishing && monitor.currentNetwork == network && tor.state.value.running }
        val ranked = try {
            probe.exits(active, exitTransports, ids, baseline, current, ::exitProgress,groups,
                runCatching{app.plastun.core.ProxyProfiles.load(paths.settings).optString("strategy")=="eco"}.getOrDefault(false)) { more -> if(compare)scanPending=more }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            tor.note("exit probe: unavailable ${e.javaClass.simpleName}")
            null
        }
        if (!current() || !bridgeLock.withLock { bridgeBatches.getOrNull(batchIndex) == active }) {
            return ExitPin.Selection()
        }
        tor.note("exit probe: successful=${ranked?.size ?: "unavailable"}")
        return selection.resolve(candidates, ranked, compare).also {
            if (it.fallback) {
                tor.note("exit probe: using Tor directory ranking")
                exitProgress("Тестовый Tor недоступен. Выбор по рейтингу Tor…")
            }
        }
    }

    private suspend fun activateExit(selection: ExitPin, id: String, fallback: Boolean): Boolean {
        if (phase.finishing || !TorSwitch.activate(selection,id,fallback,tor::pinExit)) return false
        clearExit()
        return true
    }

    private suspend fun exitLoop(selection: ExitPin) {
        while (!phase.finishing) {
            if (tor.state.value.running && monitor.currentNetwork != null &&
                selection.canProbe(tor.state.value.bootstrap) &&
                exitTestDue(selection) && exitLock.tryLock()) {
                try {
                    val result = testedExits(selection, true)
                    val winner = result.ids.firstOrNull()
                    val message = when {
                        winner == null && selection.needsCheck -> "Выход сохранён. Повтор проверки через минуту."
                        winner == null -> if (selection.current == ExitPin.PENDING) "Нет проверенных нод. Повтор через минуту."
                            else "Нет проверенных альтернатив. Выход сохранён."
                        winner == selection.current -> "Текущий выход проверен и сохранён"
                        activateExit(selection, winner, result.fallback) ->
                            if (result.fallback) "Выход по рейтингу Tor. Проверка продолжится в фоне."
                            else "Выбран выход по результатам замеров"
                        else -> "Tor не принял выбор выхода"
                    }
                    tor.note("exit probe: selected=${selection.current != ExitPin.PENDING}")
                    status.update { it.copy(exitMessage = message) }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    tor.note("exit probe: failed ${e.javaClass.simpleName}")
                    status.update { it.copy(exitMessage = "Проверка нод недоступна") }
                } finally {
                    lastExitTest = SystemClock.elapsedRealtime()
                    status.update { it.copy(changingExit = false) }
                    exitLock.unlock()
                }
            }
            delay(2_000)
        }
    }

    private val exitRotation = ExitRotation()
    private val exitLock = kotlinx.coroutines.sync.Mutex()

    private val exitDisplay = app.plastun.tor.ExitDisplay()

    private suspend fun readExitIp(): String? {
        if (phase.finishing || !tor.state.value.ready) return null
        return withContext(Dispatchers.IO) {
            runCatching {
                ExitRotation.parse(Libbox.plastunFetchWithIdentity(
                    ExitRotation.URL, paths.torSocks.absolutePath, 12, 4096L, "plastun-exit",
                ))
            }.getOrNull()
        }
    }

    private fun clearExit() {
        routeEpoch.incrementAndGet()
        synchronized(exitDisplay) {
            exitDisplay.invalidate()
            status.update { it.copy(exitLabel = "") }
        }
    }

    private fun refreshExit(now: Long, network: Network?) {
        if (exitLock.isLocked || network == null) return
        val ticket = exitDisplay.begin(now) ?: return
        scope.launch {
            val started=SystemClock.elapsedRealtime()
            val ip = readExitIp()
            val elapsed=(SystemClock.elapsedRealtime()-started).coerceAtLeast(1)
            val country = ip?.let { tor.exitCountry(it) }
            synchronized(exitDisplay) {
                val label = exitDisplay.complete(ticket, SystemClock.elapsedRealtime(), ip, country)
                if (label != null && tor.state.value.ready && monitor.currentNetwork == network && !exitLock.isLocked) {
                    status.update { it.copy(exitLabel = if(ip==null)label else "$label · $elapsed мс") }
                }
            }
        }
    }

    private suspend fun changeExit() {
        val selection = pin ?: return
        if (!tor.state.value.running || !exitLock.tryLock()) return
        try {
            val network = monitor.currentNetwork
            val tested = testedExits(selection, false)
            val choices = tested.ids
            if (choices.isEmpty()) {
                status.update { it.copy(exitMessage = "Нет проверенных альтернатив. Выход сохранён.") }
                return
            }
            val ids = choices.iterator()
            val result = exitRotation.rotate(
                fixedAttempts = choices.size,
                read = { readExitIp() },
                signal = {
                    monitor.currentNetwork == network && activateExit(selection, ids.next(), tested.fallback)
                },
                country = { tor.exitCountry(it) },
                report = { message -> status.update { it.copy(exitMessage = message, changingExit = true) } },
            )
            status.update { it.copy(exitMessage = if (tested.fallback) "По рейтингу Tor · $result" else result, changingExit = false) }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            status.update { it.copy(exitMessage = "Не удалось применить выход Tor", changingExit = false) }
        } finally {
            lastExitTest = SystemClock.elapsedRealtime()
            status.update { it.copy(changingExit = false) }
            clearExit()
            exitLock.unlock()
        }
    }

    private val queryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                ACTION_UPDATE_RESOURCES -> if (phase.vpnUp) {
                    scope.launch { runResourceUpdate(force = true) }
                }
                ACTION_BRIDGES_CHANGED -> if (phase.vpnUp) {
                    scope.launch {
                        runCatching { onCustomBridgesChanged() }
                            .onFailure { tor.logError("cannot apply custom bridges: $it") }
                    }
                }
                ACTION_APPS_CHANGED -> scope.launch { reloadSingBox("per-app rules changed") }
                ACTION_NETWORK_POLICY_CHANGED -> scope.launch {
                    runCatching {
                        val snapshot = options.snapshot()
                        val routingChanged = strictUdp != snapshot.strictUdp || allowLan != snapshot.allowLan ||
                            captivePortalBypass != snapshot.captivePortalBypass || directDomains != snapshot.directDomains
                        directDomains = snapshot.directDomains
                        strictUdp = snapshot.strictUdp
                        allowLan = snapshot.allowLan
                        captivePortalBypass = snapshot.captivePortalBypass
                        if (adaptiveBridges != snapshot.adaptiveBridges) {
                            adaptiveBridges = snapshot.adaptiveBridges
                            bridgeLock.withLock {
                                val batches = loadBridgeBatches(snapshot)
                                if (batches.isNotEmpty()) replaceBridgeBatches(batches)
                            }
                        }
                        if (routingChanged) reloadSingBox("network policy changed")
                    }.onFailure { tor.logError("cannot apply network policy: $it") }
                }
                ACTION_EXIT_INTERVAL -> refreshExitInterval()
                ACTION_NEW_IDENTITY -> scope.launch { changeExit() }
                ACTION_SHARE_CHANGED -> scope.launch {
                    try {
                        val snapshot = options.snapshot()
                        share = snapshot.share?.let { SingBoxConfig.Share(it.first, it.second) }
                        lanProxy = snapshot.lanProxy
                        lanProxySources = currentLanProxySources()
                        reloadSingBox(
                            "sharing ${if (share != null) "on, port ${share!!.port}" else "off"}, " +
                                "hotspot proxy ${if (lanProxy) "on, port ${SingBoxConfig.LAN_PROXY_PORT}" else "off"}",
                        )
                    } catch (e: Exception) {
                        tor.logError("cannot apply sharing settings: $e")
                    }
                }
                else -> broadcast(currentStatus())
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        paths = Paths(this)
        tor = TorController(this, paths.torLog)
        monitor = DefaultNetworkMonitor(this, log = { tor.note(it) }) { network ->
            runCatching { setUnderlyingNetworks(network?.let { arrayOf(it) }) }
            onNetworkChanged()
        }
        platform = CorePlatform(this, monitor) { tor.note(it) }
        guardTorServiceThreads()
        createNotificationChannel()
        ContextCompat.registerReceiver(
            this, queryReceiver,
            IntentFilter(CoreStatus.ACTION_QUERY).apply {
                addAction(ACTION_UPDATE_RESOURCES)
                addAction(ACTION_APPS_CHANGED)
                addAction(ACTION_BRIDGES_CHANGED)
                addAction(ACTION_SHARE_CHANGED)
                addAction(ACTION_NETWORK_POLICY_CHANGED)
                addAction(ACTION_EXIT_INTERVAL)
                addAction(ACTION_NEW_IDENTITY)
            },
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        scope.launch {
            status.combine(tor.state) { _, _ -> currentStatus() }.collect { s ->
                broadcast(s)
                if (s.phase.active) updateNotification(s)
            }
        }
        // tor's bootstrap drives CONNECTING ↔ CONNECTED.
        scope.launch {
            tor.state.map { it.ready }.distinctUntilChanged().collect { ready ->
                if (profileMode == "tor") dispatch(if (ready) CoreEvent.TorReady else CoreEvent.TorLost)
                if (ready) bridgeLock.withLock {
                    bridgeBatches.getOrNull(batchIndex)?.let { bridgeStats.record(it, success = true) }
                }
            }
        }
        // tor stopped by itself while the VPN runs: start everything again in a new process.
        scope.launch {
            var wasRunning = false
            tor.state.map { it.running }.distinctUntilChanged().collect { running ->
                if (wasRunning && !running && phase.vpnUp) onTorDied()
                wasRunning = running
            }
        }
    }

    /**
     * TorService's helper threads throw on some configurations (e.g. it parses
     * a TCP port number out of the SOCKS listener). On Android an uncaught
     * exception in any thread kills the process, which took the whole VPN
     * down. tor itself runs in another thread and keeps working, so such
     * exceptions are logged instead.
     */
    private fun guardTorServiceThreads() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, e ->
            if (e.stackTrace.any { it.className.startsWith("org.torproject.jni.") }) {
                Log.e(TAG, "TorService thread ${thread.name} failed", e)
                tor.logError("TorService thread failed: $e")
            } else {
                previous?.uncaughtException(thread, e)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                val source = intent.getStringExtra(EXTRA_SOURCE) ?: "unknown"
                tor.note("stop requested: $source")
                stopCore(source)
            }
            // ACTION_START from the UI, SERVICE_INTERFACE when Android starts an always-on VPN.
            else -> startCore()
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        tor.note("stop: Android revoked the VPN (another VPN app started or permission withdrawn)")
        stopCore("VPN revoked by Android")
    }

    private fun startCore() {
        if (CoreMachine.next(phase, CoreEvent.Start) == null) {
            if (phase.finishing) {
                // "Connect" pressed while this connection is still shutting down: this
                // process cannot start tor again, so the next one starts after it exits.
                restartAfterExit = true
                tor.note("start requested while ${phase.name.lowercase()}: starting again after this process exits")
                // A start by startForegroundService must be answered with startForeground.
                runCatching { enterForeground() }
            } else {
                Log.i(TAG, "start ignored in $phase") // e.g. always-on VPN repeating its start
            }
            return
        }
        // One log per connection; everything after this point appends to it.
        paths.ensure()
        paths.torLog.writeText("")
        // sing-box appends to its log forever; start each connection with an empty one.
        runCatching { paths.singBoxLog.writeText("") }
        dispatch(CoreEvent.Start) { CoreStatus(torSummary = "запуск") }
        enterForeground()
        scope.launch { logTrimLoop() }
        scope.launch {
            try {
                val snapshot = options.snapshot()
                refreshExitInterval()
                pin = ExitPin(paths.settings, snapshot.exitCountry,
                    paths.resource(BundledResources.TOR_GEOIP), snapshot.fixedExit)
                val (antiDpi, whitelistMode, exitCountry) = snapshot.connectOptions().also { connectOptions = it }
                if (privateRouting) {
                    check(Build.VERSION.SDK_INT >= 29 && isLockdownEnabled) {
                        "Для строгой приватности включите Always-on VPN и «Блокировать соединения без VPN» (Android 10+)"
                    }
                }
                strictUdp = snapshot.strictUdp
                directDomains = snapshot.directDomains
                allowLan = snapshot.allowLan
                captivePortalBypass = snapshot.captivePortalBypass
                adaptiveBridges = snapshot.adaptiveBridges
                BundledResources.install(this@CoreService, paths)

                // White lists: bridges only through VLESS servers, so no vanilla bridges.
                val profile = if (privateRouting) null else app.plastun.core.ProxyProfiles.load(paths.settings)
                profileMode = profile?.let {
                    when (val path=app.plastun.core.ProxyProfiles.connection(it)) {
                        "vpn" -> it.optString("mode","auto")
                        else -> path
                    }
                } ?: "tor"
                val torApps = appRules.packages(AppRules.Mode.TOR).isNotEmpty()
                val needsTor = app.plastun.core.ProxyProfiles.needsTor(profileMode,torApps)
                whitelist = if (needsTor && whitelistMode) loadWhitelist() else emptyList()
                if (needsTor && whitelistMode) {
                    check(whitelist.isNotEmpty()) { "режим белых списков: нет пригодных VLESS-серверов" }
                    publishWhitelistFeed(whitelist)
                }
                monitor.start()
                withTimeoutOrNull(2_000) { monitor.firstPublish.await() }
                val batches = if (needsTor) loadBridgeBatches(snapshot) else emptyList()
                check(!needsTor || batches.isNotEmpty()) {
                    when {
                        snapshot.customBridgesOnly -> "включено «только свои мосты», но своих мостов нет"
                        whitelist.isNotEmpty() -> "нет мостов obfs4/webtunnel"
                        else -> "нет мостов Tor"
                    }
                }
                if (customBatchCount > 0) {
                    tor.note("custom bridges: $customBatchCount own sets first" + if (snapshot.customBridgesOnly) " (only own bridges)" else "")
                }
                bridgeBatches = batches
                batchIndex = 0

                share = snapshot.share?.let { SingBoxConfig.Share(it.first, it.second) }
                lanProxy = snapshot.lanProxy
                lanProxySources = currentLanProxySources()

                // sing-box first: with anti-DPI or white lists, lyrebird's bridge connections go through it.
                ptProxy = if (needsTor && (antiDpi || whitelist.isNotEmpty())) newPtProxy() else null
                tor.note(
                    "starting sing-box" +
                        (if (whitelist.isNotEmpty()) " (white-list mode, ${whitelist.size} VLESS servers)" else "") +
                        (if (ptProxy != null && whitelist.isEmpty()) " (anti-DPI on)" else "") +
                        (if (share != null) " (sharing to a computer on port ${share!!.port})" else "") +
                        (if (lanProxy) " (hotspot proxy on port ${SingBoxConfig.LAN_PROXY_PORT})" else ""),
                )
                setupLibbox()
                reloadLock.withLock {
                    if (phase.finishing) return@launch
                    val server = Libbox.newCommandServer(commandHandler, platform)
                    commandServer = server
                    server.start()
                    val config = singBoxConfig()
                    server.startOrReloadService(config, OverrideOptions())
                    appliedSingBoxConfig = config
                }
                tor.note("sing-box started, VPN is up")
                // Stopped while sing-box was starting: the stop tears everything down.
                if (!dispatch(CoreEvent.VpnUp)) return@launch
                // The network may have changed while sing-box was starting.
                onNetworkChanged()

                if (profileMode == "standalone") {
                    status.update { it.copy(torSummary="Anti-DPI · прямой выход, IP не скрыт",torBootstrap=100) }
                    dispatch(CoreEvent.VpnReady)
                } else if (profileMode != "tor") launch { profileLoop() }
                if (needsTor) {
                    paths.torSocks.delete()
                    routeFile.delete()
                    paths.torDaemonLog.delete()
                    paths.lyrebirdState.resolve("lyrebird.log").delete()
                    val pt = Lyrebird(ComponentInfo.lyrebirdExecutable(this@CoreService), paths.lyrebirdState) {
                        tor.note(it)
                    }
                    lyrebird = pt
                    val transports = startLyrebird(pt)
                    exitTransports = transports
                    bridgeLock.withLock {
                        if (phase.finishing) return@launch
                        val first = bridgeBatches[0]
                        tor.start(
                            TorConfig.build(
                                socksSocket = paths.torSocks,
                                transports = transports,
                                geoip = paths.resource(BundledResources.TOR_GEOIP),
                                bridges = first,
                                logFile = paths.torDaemonLog,
                                exitCountry = exitCountry,
                                exitFingerprint = pin?.configured,
                            ),
                            first,
                        )
                        status.update { it.copy(detail = batchLabel(0, bridgeBatches.size)) }
                        batchIndex = 0
                    }
                    pin?.let { selection ->
                        launch(Dispatchers.IO) { exitLoop(selection) }
                    }
                    launch { bridgeWatchdog() }
                    launch { bridgeHealthLoop(transports, exitCountry) }
                    launch(Dispatchers.IO) { routeLoop() }
                }
                launch { resourceLoop() }
                launch { speedLoop() }
                launch { tetheringLoop() }
            } catch (e: Throwable) {
                if (e is kotlinx.coroutines.CancellationException || phase.finishing) {
                    // Stopping already: whatever broke on the way out is not a failure.
                    Log.i(TAG, "start interrupted by stop", e)
                } else {
                    Log.e(TAG, "start failed", e)
                    tor.logError("start failed: $e")
                    val message = e.message ?: e.toString()
                    if (dispatch(CoreEvent.Fail(message)) { it.copy(error = message) }) tearDown()
                }
            }
        }
    }

    private fun enterForeground() {
        ServiceCompat.startForeground(
            this, NOTIFICATION_ID, buildNotification(status.value),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0,
        )
    }

    /**
     * Polls tor's bootstrap phase every few seconds (a fallback for missed
     * events) and, while tor is bootstrapping, switches to the next bridge set whenever the
     * current one shows no progress for [STALL_MS]. Blocked or dead bridges
     * leave tor stuck at a low percentage forever.
     */
    private suspend fun bridgeWatchdog() {
        var network: Network? = null
        var networkSince = 0L
        while (!phase.finishing) {
            delay(5_000)
            tor.pollBootstrap()
            val current = monitor.currentNetwork
            val now = SystemClock.elapsedRealtime()
            if (network != current || current == null || monitor.captivePortal) {
                network = current
                networkSince = now
            }
            if (current == null || monitor.captivePortal) continue
            bridgeLock.withLock {
                val t = tor.state.value
                if (phase.finishing || !t.running || t.ready) return@withLock
                // A bridge change invalidates the measurements in testedExits().
                if (exitLock.isLocked && pin?.current == ExitPin.PENDING) {
                    networkSince = now
                    return@withLock
                }
                if (now - maxOf(t.lastProgressAt, networkSince) < STALL_MS) return@withLock
                bridgeBatches.getOrNull(batchIndex)?.let { bridgeStats.record(it, success = false) }
                val next = (batchIndex + 1) % bridgeBatches.size
                applyBridgeBatch(next)
            }
        }
    }

    private val routeEpoch = java.util.concurrent.atomic.AtomicLong()
    private val routeFile get() = java.io.File(paths.torSocks.absolutePath + ".route")

    private suspend fun routeLoop() {
        val selector = RouteSelector()
        var active = 0
        var context: Triple<Network?, List<Bridge>?, Long>? = null
        while (!phase.finishing) {
            delay(2_000)
            if (!adaptiveBridges || !tor.state.value.ready || bridgeProfile() == null ||
                pin?.let { it.fixed && it.current == ExitPin.PENDING } == true) {
                context = null
                continue
            }
            val batch = bridgeLock.withLock { bridgeBatches.getOrNull(batchIndex) }
            val token = Triple(monitor.currentNetwork, batch, routeEpoch.get())
            val now = SystemClock.elapsedRealtime()
            if (context != token) {
                context = token
                selector.reset(now)
            }
            if (now < selector.due) continue
            fun valid() = !phase.finishing && adaptiveBridges && tor.state.value.ready &&
                token.first == monitor.currentNetwork && bridgeProfile() != null && token.third == routeEpoch.get()
            suspend fun sample(id: Int): Long? {
                currentCoroutineContext().ensureActive()
                if (!valid() || bridgeLock.withLock { bridgeBatches.getOrNull(batchIndex) != batch }) return null
                val start = SystemClock.elapsedRealtime()
                val bytes = try {
                    Libbox.plastunFetchWithIdentity(SharedPolicy.BRIDGE_DOWNLOAD_URL,
                        paths.torSocks.absolutePath, 10, SharedPolicy.BRIDGE_DOWNLOAD_BYTES.toLong(),
                        "plastun-route-$id").size
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    return null
                }
                return (SystemClock.elapsedRealtime() - start).coerceAtLeast(1)
                    .takeIf { valid() && bytes == SharedPolicy.BRIDGE_DOWNLOAD_BYTES }
            }
            val elapsed = sample(active)
            if (!valid() || !selector.observe(SystemClock.elapsedRealtime(), elapsed)) continue
            val winner = selector.compare(active) { sample(it) }
            if (winner == null) {
                if (valid() && pin?.fixed == false && !exitLock.isLocked &&
                    bridgeLock.withLock { bridgeBatches.getOrNull(batchIndex) == batch }) {
                    lastExitTest = null
                }
                continue
            }
            currentCoroutineContext().ensureActive()
            bridgeLock.withLock {
                if (!valid() || bridgeBatches.getOrNull(batchIndex) != batch) return@withLock
                try {
                    val tmp = java.io.File(paths.torSockets, "route.next")
                    tmp.writeText(winner.first.toString())
                    if (valid() && tmp.renameTo(routeFile)) {
                        active = winner.first
                        selector.promoted(SystemClock.elapsedRealtime(), winner.second)
                        tor.note("Faster Tor route selected for new connections")
                    }
                } catch (_: java.io.IOException) {
                    tor.logError("Could not save Tor route selection")
                }
            }
        }
    }

    private val probeHistory by lazy { BridgeProbeHistory(paths.settings.resolve("bridge-probe-history.json")) }
    private var probeCandidates: List<Bridge> = emptyList()
    private var personalCandidates: Set<Bridge> = emptySet()

    private fun bridgeProfile(): String? {
        if (monitor.currentNetwork == null || monitor.captivePortal) return null
        val type = monitor.networkType ?: return null
        val options = connectOptions ?: return null
        return buildString {
            append("$type|${options.antiDpi}|${options.whitelist}")
            if (options.strictPrivacy) append("|private")
            if (options.exitCountry.isNotEmpty()) append("|${options.exitCountry}")
        }
    }

    /** The candidate process may take over a minute to start; it never owns the health loop. */
    private suspend fun bridgeHealthLoop(transports: Map<String, String>, exitCountry: String) {
        val probe = BridgeProbe(this, paths.resource(BundledResources.TOR_GEOIP), exitCountry, pin)
        var network: Network? = null
        var failures = 0
        val recovery = RouteRecovery()
        var lastTick = SystemClock.elapsedRealtime()
        var nextHealth = 0L
        var nextProbe = 0L
        var nextPromotion = 0L
        var active: List<Bridge>? = null
        var probation: Pair<List<Bridge>, List<Bridge>>? = null
        var measurement: Deferred<Pair<Bridge, BridgeProbe.Sample?>>? = null
        while (!phase.finishing) {
            delay(2_000)
            val tick = SystemClock.elapsedRealtime()
            val resumed = tick - lastTick > 30_000L
            lastTick = tick
            val profile = bridgeProfile()
            if (!adaptiveBridges || exitLock.isLocked) measurement?.cancel()
            if (pin?.let { it.fixed && it.current == ExitPin.PENDING } == true) continue
            if (resumed || profile == null) recovery.clear()
            if (!tor.state.value.ready || profile == null) {
                measurement?.cancel()
                clearExit()
                if (profile == null) network = null
                nextHealth = 0L
                continue
            }
            val currentNetwork = monitor.currentNetwork
            val activeBatch = bridgeLock.withLock { bridgeBatches.getOrNull(batchIndex) }
            val now = SystemClock.elapsedRealtime()
            val changedNetwork = currentNetwork != network
            if (changedNetwork) recovery.clear()
            if (resumed || changedNetwork || activeBatch != active) {
                clearExit()
                measurement?.cancel()
                network = currentNetwork
                active = activeBatch
                failures = 0
                nextHealth = now
                nextProbe = now + SharedPolicy.BRIDGE_HEALTH_INTERVAL * 1000L
            }
            val stillCurrent = {
                !phase.finishing && monitor.currentNetwork == currentNetwork &&
                    bridgeProfile() == profile && tor.state.value.ready
            }
            if (profileMode=="tor" && failures == 0 && !recovery.recovering) refreshExit(now, currentNetwork)
            if (now >= nextHealth) {
                nextHealth = now + SharedPolicy.BRIDGE_HEALTH_INTERVAL * 1000L
                val trial = probation?.takeIf { it.first == activeBatch }
                val validating = trial != null
                val healthy = BridgeProbe.healthy(
                    paths.torSocks,
                    fresh = validating || resumed || changedNetwork || failures > 0 || recovery.recovering,
                    stillCurrent = stillCurrent,
                )
                if (!stillCurrent()) continue
                if (probation != null) {
                    if (validating && healthy) tor.note("new Tor route passed verification")
                    probation = null
                }
                if (healthy) recovery.clear()
                failures = if (healthy) 0 else failures + 1
                if (!healthy) {
                    clearExit()
                    if (pin != null) status.update { it.copy(exitLabel = "Нет связи. Можно сменить ноду вручную.") }
                }
                if (!healthy) {
                    if (connectOptions?.whitelist == true) runCatching {
                        whitelistFeed.resolveSibling("${whitelistFeed.name}.reject")
                            .writeText(SystemClock.elapsedRealtime().toString())
                    }
                    measurement?.cancel()
                    nextHealth = minOf(nextHealth, SystemClock.elapsedRealtime() + 10_000)
                }
                val exhausted = failures >= SharedPolicy.BRIDGE_FAILURE_THRESHOLD
                val reset = !healthy && !validating && recovery.failed(now, exhausted)
                if ((!healthy && validating) || exhausted) {
                    failures = 0
                    if (reset && stillCurrent()) {
                        tor.note("Tor unreachable after repeated recovery rounds; restarting VPN")
                        restartAfterExit = true
                        stopCore("persistent Tor outage")
                        return
                    }
                    tor.note("Tor health recovery: requested new circuits: ${tor.newIdentity()}")
                    bridgeLock.withLock {
                        if (!stillCurrent() || bridgeBatches.getOrNull(batchIndex) != activeBatch) return@withLock
                        if (trial != null && trial.second !in bridgeBatches) bridgeBatches = bridgeBatches + listOf(trial.second)
                        if (bridgeBatches.size < 2) return@withLock
                        val fallback = trial?.let { bridgeBatches.indexOf(it.second) } ?: ((batchIndex + 1) % bridgeBatches.size)
                        if (trial != null) probeHistory.record(profile, trial.first.single(), null)
                        tor.note("Tor health checks failed; restoring a fallback bridge set")
                        if (!applyBridgeBatch(fallback)) onTorDied()
                    }
                    // Force a due-list check without re-downloading resources on every packet failure.
                    scope.launch { runResourceUpdate(force = false, recovery = true) }
                }
            } else if (measurement?.isCompleted == true) {
                val job = checkNotNull(measurement)
                measurement = null
                if (job.isCancelled || !adaptiveBridges || failures != 0) continue
                val (candidate, sample) = job.await()
                if(sample==null && !BridgeProbe.healthy(paths.torSocks,fresh=true,stillCurrent=stillCurrent))continue
                bridgeLock.withLock {
                    if (!stillCurrent() || candidate !in probeCandidates ||
                        bridgeBatches.getOrNull(batchIndex) != activeBatch) return@withLock
                    if(sample==null && (recovery.recovering || !tor.state.value.ready))return@withLock
                    probeHistory.record(profile, candidate, sample?.elapsedMs)
                    if(sample==null && probeHistory.available(profile,listOf(candidate),true).isEmpty()){
                        val custom=CustomBridges(paths)
                        val text=custom.text()
                        val kept=text.lines().filterNot{Bridge.parse(it)==candidate}
                        if(kept.size!=text.lines().size && custom.text()==text){
                            runCatching{custom.save(kept.joinToString("\n"))}.onSuccess{probeCandidates=probeCandidates-candidate}
                        }
                    }
                    if (sample?.faster == true && activeBatch != null &&
                        (batchIndex >= customBatchCount || candidate in personalCandidates) && promoteBridge(candidate)) {
                        probation = listOf(candidate) to activeBatch
                        nextPromotion = SystemClock.elapsedRealtime() + SharedPolicy.BRIDGE_PROMOTION_COOLDOWN * 1000L
                    }
                }
            } else if (!exitLock.isLocked && adaptiveBridges && measurement == null && now >= nextProbe && failures == 0 && !recovery.recovering) {
                nextProbe = now + SharedPolicy.BRIDGE_PROBE_INTERVAL * 1000L
                val (candidates, mayPromote) = bridgeLock.withLock {
                    val eligible = probeCandidates.filter {
                        (it.isVanilla || it.transport in transports) && activeBatch != listOf(it)
                    }
                    val downloadedActive = batchIndex >= customBatchCount && activeBatch != null
                    eligible to (downloadedActive && now >= nextPromotion)
                }
                val candidate = probeHistory.next(profile, candidates) ?: continue
                measurement = scope.async {
                    val sample = try {
                        probe.measure(candidate, transports, paths.torSocks.takeIf { mayPromote || (candidate in personalCandidates && now >= nextPromotion) }, stillCurrent)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        tor.logError("bridge probe unavailable: ${e.javaClass.simpleName}")
                        throw CancellationException("bridge probe unavailable")
                    }
                    candidate to sample
                }
            }
        }
        measurement?.cancel()
    }

    private val bridgeLock = kotlinx.coroutines.sync.Mutex()
    private var bridgeBatches: List<List<Bridge>> = emptyList()
    private var batchIndex = 0

    /** Advances the cursor even after a rejected batch so the next try can use a different set. */
    private suspend fun applyBridgeBatch(index: Int): Boolean {
        batchIndex = index
        if (!tor.setBridges(bridgeBatches[index])) return false
        status.update { it.copy(detail = batchLabel(index, bridgeBatches.size)) }
        return true
    }

    /** The previous set is the first fallback if the newly selected bridge stops working. */
    private suspend fun promoteBridge(candidate: Bridge): Boolean {
        val (updated,index)=TorSwitch.promote(bridgeBatches,batchIndex,candidate,tor::setBridges) ?: return false
        bridgeBatches=updated
        batchIndex=index
        customBatchCount=bridgeBatches.takeWhile { it.isNotEmpty() && it.all { b -> b in personalCandidates } }.size
        status.update { it.copy(detail = batchLabel(batchIndex, bridgeBatches.size)) }
        tor.note("checking the candidate on the live route; fresh circuits requested: ${tor.newIdentity()}")
        return true
    }

    private suspend fun replaceBridgeBatches(batches: List<List<Bridge>>) {
        val active = bridgeBatches.getOrNull(batchIndex)
        val t = tor.state.value
        if (t.ready && active != null) {
            val updated = batches.toMutableList()
            if (active !in updated) updated.add(customBatchCount.coerceAtMost(updated.size), active)
            bridgeBatches = updated
            batchIndex = updated.indexOf(active)
        } else {
            bridgeBatches = batches
            batchIndex = -1
            if (t.running && !t.ready) applyBridgeBatch(0)
        }
    }

    /**
     * The user's own bridges come first, in their own sets; then the downloaded
     * ones, unless the user chose to use only their own. In white-list mode only
     * pluggable-transport bridges (they go through VLESS; vanilla ones cannot).
     */
    private fun loadBridgeBatches(snapshot: Options.Snapshot = options.snapshot()): List<List<Bridge>> {
        fun usable(b: Bridge) = (!privateRouting && whitelist.isEmpty()) || !b.isVanilla
        val personal = CustomBridges(paths).bridges().filter(::usable)
        val profile=if(snapshot.adaptiveBridges)bridgeProfile() else null
        val own=probeHistory.available(profile,personal,true)
        // Explicit user order always wins over learned statistics.
        personalCandidates=own.toSet()
        val ownBatches = BridgeSelector.batches(own)
        customBatchCount = ownBatches.size
        if (snapshot.customBridgesOnly) {
            probeCandidates = own
            return ownBatches
        }
        val downloaded = Bridge.parseAll(paths.resource(BundledResources.BRIDGES).readText())
            .filter { usable(it) && it !in own }
        probeCandidates = (own+downloaded).distinct()
        val ranked = if (snapshot.adaptiveBridges) probeHistory.ranked(bridgeProfile(), downloaded) else emptyList()
        val rankedSet = ranked.toSet()
        val remaining = BridgeSelector.batches(probeHistory.available(profile,downloaded).filterNot { it in rankedSet })
        val downloadedBatches = bridgeStats.prioritize(remaining, snapshot.adaptiveBridges)
        return ownBatches + ranked.map { listOf(it) } + downloadedBatches
    }

    private var customBatchCount = 0

    /** The user edited their bridges: use them right away unless tor is already connected. */
    private suspend fun onCustomBridgesChanged() = bridgeLock.withLock {
        if (phase.finishing) return@withLock
        val batches = loadBridgeBatches()
        if (batches.isEmpty()) {
            tor.note("custom bridges: none usable, keeping the current sets")
            return@withLock
        }
        tor.note("custom bridges: $customBatchCount own sets, ${batches.size} sets in all")
        replaceBridgeBatches(batches)
        if (connectOptions?.whitelist == true) publishWhitelistFeed(loadWhitelist())
    }

    private val appRules by lazy { AppRules(paths) }
    private val options by lazy { Options(paths) }
    private val bridgeStats by lazy { BridgeStats(java.io.File(paths.settings, "bridge-stats.json")) }

    @Volatile
    private var strictUdp = false

    @Volatile
    private var directDomains = emptyList<String>()

    @Volatile
    private var allowLan = true

    @Volatile
    private var captivePortalBypass = true

    @Volatile
    private var adaptiveBridges = true

    @Volatile
    private var ptProxy: SingBoxConfig.PtProxy? = null

    @Volatile
    private var whitelist: List<org.json.JSONObject> = emptyList()
    private val whitelistFeed get() = paths.settings.resolve("vless-bridge-pool.json")

    @Synchronized
    private fun publishWhitelistFeed(servers: List<org.json.JSONObject>) {
        val downloaded = if (options.customBridgesOnly) emptyList()
            else paths.resource(BundledResources.BRIDGES).readLines()
        val targets = downloaded.asSequence().filter { it.startsWith("webtunnel ") }
            .mapNotNull { line -> line.split(' ').firstOrNull { it.startsWith("url=https://") }?.removePrefix("url=") }
            .distinct().take(16).toList()
        val content = org.json.JSONObject().put("servers", org.json.JSONArray(servers))
            .put("targets", org.json.JSONArray(targets)).toString()
        val file = whitelistFeed
        if (file.isFile && file.readText() == content) return
        file.parentFile?.mkdirs()
        val temp = file.resolveSibling("${file.name}.tmp")
        try {
            temp.writeText(content)
            check(temp.renameTo(file)) { "cannot commit VLESS feed" }
        } finally {
            temp.delete()
        }
    }

    @Volatile
    private var share: SingBoxConfig.Share? = null

    @Volatile
    private var lanProxy = false

    @Volatile
    private var lanProxySources: List<String> = SingBoxConfig.LAN_PROXY_SOURCES

    /** Hotspot-only: the current tethering subnets (none while the hotspot is off); else 192.168.0.0/16. */
    private fun currentLanProxySources(): List<String> =
        if (options.snapshot().lanProxyHotspotOnly) app.plastun.core.Tethering.addresses().map { it.subnet }.distinct().sorted()
        else SingBoxConfig.LAN_PROXY_SOURCES

    /** Follows the hotspot being turned on and off, for the hotspot-only proxy. */
    private suspend fun tetheringLoop() {
        while (!phase.finishing) {
            kotlinx.coroutines.delay(10_000)
            if (!lanProxy) continue
            val now = try {
                currentLanProxySources()
            } catch (e: Exception) {
                tor.logError("cannot refresh hotspot proxy settings: $e")
                null
            } ?: continue
            if (now == lanProxySources) continue
            lanProxySources = now
            reloadSingBox("hotspot proxy accepts ${now.ifEmpty { listOf("nobody") }.joinToString()}")
        }
    }

    /** Up to 20 usable VLESS servers from the white-list subscriptions, in list order. */
    private fun loadWhitelist(): List<org.json.JSONObject> =
        paths.resource(BundledResources.WHITELIST_VLESS).useLines { lines ->
            lines
                .mapIndexedNotNull { i, line -> app.plastun.vpn.VlessLink.parse(line, "wl-$i") }
                .filter { !privateRouting || it.optJSONObject("tls")?.optBoolean("enabled") == true }
                .take(20)
                .toList()
        }

    /**
     * Starts lyrebird with the anti-DPI proxy; lyrebird tests the proxy at start,
     * so retry a few times, and fall back to direct bridge connections rather
     * than failing the whole connection.
     */
    private suspend fun startLyrebird(pt: Lyrebird): Map<String, String> = withContext(Dispatchers.IO) {
        val proxy = ptProxy?.url ?: return@withContext pt.start(proxy = null)
        val via = if (whitelist.isNotEmpty()) "white lists" else "anti-DPI"
        var last: Throwable? = null
        repeat(3) { attempt ->
            val result = runCatching { pt.start(proxy = proxy) }
            result.getOrNull()?.let { return@withContext it }
            last = result.exceptionOrNull()
            tor.note("lyrebird with $via failed (${attempt + 1}/3): ${last?.message}")
            pt.stop()
            kotlinx.coroutines.delay(1_000)
        }
        check(!privateRouting) { "Не удалось запустить транспорт моста в строгом режиме" }
        // On a white-list network direct bridge connections cannot work: say so.
        check(whitelist.isEmpty()) {
            "белые списки: транспорт мостов не смог подключиться через VLESS-серверы " +
                "(${last?.message ?: "нет ответа"}). Проверьте мобильный интернет, обновите " +
                "ресурсы в разделе «Ещё → Ресурсы» или выключите режим белых списков."
        }
        tor.logError("anti-DPI unavailable, bridges connect directly")
        pt.start(proxy = null)
    }

    /** A free local port and random credentials for the anti-DPI entry. */
    private fun newPtProxy(): SingBoxConfig.PtProxy {
        val port = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val random = java.security.SecureRandom()
        fun token() = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        return SingBoxConfig.PtProxy(port, token(), token())
    }

    private fun resourceUpdater(): ResourceUpdater {
        val privacy = options.snapshot()
        return ResourceUpdater(
            paths, log = { tor.note(it) },
            privateDownloads = privateRouting || privacy.strictPrivacy,
            allowDirectBootstrap = privacy.allowDirectResourceBootstrap,
        ) { if (tor.state.value.ready) paths.torSocks.absolutePath else null }
    }
    private val updateLock = kotlinx.coroutines.sync.Mutex()

    /** Checks resources right away and then every 15 minutes while the VPN runs. */
    private suspend fun resourceLoop() {
        if (privateRouting && !options.allowDirectResourceBootstrap) {
            while (!phase.finishing && !tor.state.value.ready) delay(2_000)
        }
        while (!phase.finishing) {
            runResourceUpdate(force = false)
            val due = SystemClock.elapsedRealtime() + 15 * 60_000L
            while (!phase.finishing && SystemClock.elapsedRealtime() < due) delay(15_000L)
        }
    }

    private suspend fun runResourceUpdate(force: Boolean, recovery: Boolean = false) = updateLock.withLock {
        val results = withContext(Dispatchers.IO) {
            runCatching { resourceUpdater().updateDue(force, recovery) }
                .onFailure {
                    tor.logError("resource update failed: ${updateError(it)}")
                    paths.updateNote("Ресурсы · ошибка обновления · ${updateError(it)}")
                }
                .getOrDefault(emptyList())
        }
        broadcast(currentStatus())
        if (phase.finishing) return@withLock
        val changed = results.filter { it.changed }.map { it.name }.toSet()
        if (BundledResources.BRIDGES in changed) {
            runCatching {
                bridgeLock.withLock {
                    if (!phase.finishing) {
                        val batches = loadBridgeBatches()
                        if (batches.isNotEmpty()) {
                            replaceBridgeBatches(batches)
                            tor.note("resources: new bridge list, ${batches.size} sets")
                            paths.updateNote("Мосты Tor · применено наборов ${batches.size}")
                        } else {
                            paths.updateNote("Мосты Tor · после обновления нет подходящих наборов")
                        }
                    }
                }
            }.onFailure {
                tor.logError("cannot apply updated bridges: ${updateError(it)}")
                paths.updateNote("Мосты Tor · не удалось применить список · ${updateError(it)}")
            }
        }
        // The local rule-set watcher applies validated files in-place, without restarting TUN.
        if (connectOptions?.whitelist == true &&
            (BundledResources.WHITELIST_VLESS in changed || BundledResources.BRIDGES in changed)) {
            runCatching { publishWhitelistFeed(loadWhitelist()) }
                .onFailure {
                    tor.logError("cannot publish VLESS candidates: ${updateError(it)}")
                    paths.updateNote("VLESS · не удалось применить список · ${updateError(it)}")
                }
        }
    }

    private fun batchLabel(index: Int, total: Int) =
        (if (index < customBatchCount) "свои мосты, " else "") + "набор мостов ${index + 1} из $total"

    private fun stopCore(source: String) {
        if (dispatch(CoreEvent.Stop(source)) { CoreStatus(torSummary = it.torSummary) }) {
            tearDown()
        } else if (phase == CorePhase.IDLE) {
            // Stop before any start (e.g. the notification of a dead process): just exit.
            stopSelf()
        }
    }

    /** Releases everything; runs once, after the move to STOPPING or FAILED. */
    private fun tearDown() {
        scope.launch {
            reloadLock.withLock {
                commandServer?.let { server ->
                    runCatching { server.closeService() }
                    runCatching { server.close() }
                }
                commandServer = null
                platform.closeTun()
            }
            monitor.stop()
            tor.stop()
            lyrebird?.stop()
            lyrebird = null
            dispatch(CoreEvent.Stopped)
            broadcast(currentStatus())
            ServiceCompat.stopForeground(this@CoreService, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /** Set when a new connection must start once this process has exited. */
    @Volatile
    private var restartAfterExit = false

    private fun onTorDied() {
        val now = System.currentTimeMillis()
        if (now - options.lastAutoRestart < AUTO_RESTART_MIN_MS) {
            // It died again right after a restart: do not loop, show the error.
            val message = "Tor остановился сам дважды за 2 минуты; подключитесь заново или пришлите журнал"
            tor.logError("tor stopped again soon after a restart")
            if (dispatch(CoreEvent.Fail(message)) { it.copy(error = message) }) tearDown()
            return
        }
        try {
            options.lastAutoRestart = now
        } catch (e: Exception) {
            val message = "Tor остановился, а настройки автоперезапуска недоступны; подключитесь заново"
            tor.logError("cannot record the automatic restart: $e")
            if (dispatch(CoreEvent.Fail(message)) { it.copy(error = message) }) tearDown()
            return
        }
        tor.logError("tor stopped by itself; restarting the VPN")
        restartAfterExit = true
        stopCore("tor stopped, restarting")
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(queryReceiver) }
        scope.cancel()
        if (restartAfterExit) {
            // The main process waits until this one has exited, then starts the VPN.
            sendBroadcast(Intent(this, RestartReceiver::class.java).setAction(RestartReceiver.ACTION))
        }
        super.onDestroy()
        // A fresh process for the next start: tor cannot be restarted in-process.
        Process.killProcess(Process.myPid())
    }

    private suspend fun profileLoop() {
        val file = java.io.File(paths.singBox,"profiles/route.json")
        val power = getSystemService(android.os.PowerManager::class.java)
        var readErrors = 0
        var restoring = false
        while (phase.vpnUp) {
            val snapshot = withContext(Dispatchers.IO) {
                runCatching{app.plastun.core.ProxyProfiles.prunePersonal(paths.settings,requireNotNull(file.parentFile))}
                runCatching {
                    val r = org.json.JSONObject(file.readText())
                    if (r.getString("Protocol").isEmpty()) return@runCatching if (r.optBoolean("Recovering")) "RECOVERING" else ""
                    val routeLabel = if (r.optString("IP").isBlank()) "${r.getString("Protocol").uppercase()} · IP уточняется…"
                    else "${r.getString("Protocol").uppercase()} · ${r.optString("Country").ifBlank { "Страна не определена" }} · ${r.getLong("MS")} мс · ${r.getString("IP")}"
                    if (r.optBoolean("Limited")) "Ограниченное соединение · $routeLabel" else routeLabel
                }.getOrNull()
            }
            if (snapshot == null && phase == CorePhase.CONNECTED) {
                if (++readErrors < 3) {
                    delay(250L)
                    continue
                }
                tor.note("VPN: не удалось прочитать состояние маршрута")
            } else readErrors = 0
            if (snapshot == "RECOVERING" || phase == CorePhase.CONNECTED && snapshot.isNullOrEmpty()) restoring = true
            val label = snapshot.orEmpty().takeUnless { it == "RECOVERING" }.orEmpty()
            if (label.isNotEmpty()) restoring = false
            val progress = withContext(Dispatchers.IO) {
                runCatching {
                    val data = org.json.JSONObject(java.io.File(file.parentFile, "progress.json").readText())
                    val total = data.optInt("Total")
                    val checked = data.optInt("Checked")
                    val counts = app.plastun.core.ProxyProfiles.progressText(data, label.isNotEmpty() && !label.startsWith("TOR"))
                    when {
                        label.isNotEmpty() && total > 0 -> "$label\nОбход №${data.optInt("Pass",1)} · $counts"
                        label.isNotEmpty() -> label
                        data.optBoolean("Loading") && checked == total -> if (total == 0) "Загрузка списков VPN…" else "$counts · Загрузка списков VPN…"
                        total == 0 -> "Нет серверов VPN. Обновите списки или добавьте сервер."
                        checked >= total -> "Подходящий VPN не найден. Повторяем проверку…\n$counts"
                        else -> counts
                    }
                }.getOrDefault(label.ifEmpty { "Поиск серверов VPN…" })
            }
            if (label.isNotEmpty() && phase == CorePhase.CONNECTING) dispatch(CoreEvent.VpnReady)
            if (label.isEmpty() && phase == CorePhase.CONNECTED) {
                if (snapshot != null) tor.note("VPN: потерян активный маршрут, поиск замены. Туннель остаётся включён.")
                dispatch(CoreEvent.VpnLost)
            }
            val summary = if (restoring) "Восстановление соединения\n$progress" else progress
            status.update { it.copy(torSummary=summary,torBootstrap=if (label.isEmpty()) 0 else 100) }
            delay(if (phase == CorePhase.CONNECTING) 200L else if (power.isInteractive) 1000L else 5000L)
        }
    }

    private fun currentStatus(): CoreStatus {
        val s = status.value
        if (!s.phase.active) return s
        if (profileMode != "tor") return s.copy(profileMode=profileMode,traffic=speedText)
        val t = tor.state.value
        return s.copy(
            traffic = speedText,
            fixedExit = pin?.fixed ?: SharedPolicy.FIXED_EXIT,
            torBootstrap = t.bootstrap,
            torSummary = t.summary,
            reconnectNeeded = s.phase.vpnUp && runCatching { options.snapshot().connectOptions() != connectOptions }.getOrDefault(false),
        )
    }

    private var widgetLabel = ""
    private fun broadcast(s: CoreStatus) {
        val label = StatusView.of(s).title + if(s.connected) "\n" + (if(s.profileMode=="tor") s.exitLabel else s.torSummary) else ""
        if(label!=widgetLabel) {
            widgetLabel=label
            runCatching { PlastunWidget.display(this,label) }
        }
        sendBroadcast(s.toIntent(Intent(CoreStatus.ACTION_STATUS).setPackage(packageName)))
    }

    private val reloadLock = kotlinx.coroutines.sync.Mutex()
    private var appliedSingBoxConfig: String? = null

    /** Rebuilds the config and reloads sing-box; serialized, and only after the first start. */
    private suspend fun reloadSingBox(reason: String) {
        // Before VPN_UP a reload would race with sing-box's first start.
        if (!phase.vpnUp) return
        reloadLock.withLock {
            if (!phase.vpnUp) return
            val server = commandServer ?: return
            tor.note("reloading sing-box: $reason")
            val previous = appliedSingBoxConfig
            val oldIpv6 = configIpv6
            val oldCaptive = configCaptivePortal
            val updated = singBoxConfig()
            if (updated == previous) return@withLock
            var attempted = false
            try {
                Libbox.checkConfig(updated)
                attempted = true
                server.startOrReloadService(updated, OverrideOptions())
                appliedSingBoxConfig = updated
            } catch (e: Exception) {
                configIpv6 = oldIpv6
                configCaptivePortal = oldCaptive
                tor.logError("sing-box reload failed: ${e.javaClass.simpleName}")
                if (attempted && previous != null) {
                    runCatching { server.startOrReloadService(previous, OverrideOptions()) }
                        .onFailure { onTorDied() }
                }
            }
        }
    }

    /** IPv6 of the physical network the running config was built for. */
    @Volatile
    private var configIpv6 = false

    @Volatile
    private var configCaptivePortal = false

    /** Rebuilds when IPv6 or the system captive-portal state changes. */
    private fun onNetworkChanged() {
        if (!phase.vpnUp) return
        val captive = !privateRouting && captivePortalBypass && monitor.captivePortal
        if (monitor.hasIpv6 == configIpv6 && captive == configCaptivePortal) return
        scope.launch {
            reloadSingBox(
                "network IPv6=${monitor.hasIpv6}, captive portal bypass=${captivePortalBypass && monitor.captivePortal}",
            )
        }
    }

    private fun singBoxConfig(): String = app.plastun.core.ProxyProfiles.apply(baseSingBoxConfig(),paths,options.exitCountry,privateRouting)

    private fun baseSingBoxConfig(): String = SingBoxConfig.build(
        SingBoxConfig.Params(
            torSocksSocket = paths.torSocks.absolutePath,
            geoipRu = paths.resource(BundledResources.GEOIP_RU).absolutePath,
            geositeRu = paths.resource(BundledResources.GEOSITE_RU).absolutePath,
            geositeRuInside = paths.resource(BundledResources.GEOSITE_RU_INSIDE).absolutePath,
            excludedPackages = (
                listOf(packageName) + if (privateRouting) emptyList() else (
                    appRules.packages(AppRules.Mode.DIRECT) +
                        if (captivePortalBypass && monitor.captivePortal) CAPTIVE_PORTAL_PACKAGES else emptyList()
                )
                ).distinct(),
            torPackages = appRules.packages(AppRules.Mode.TOR),
            blockedPackages = appRules.packages(AppRules.Mode.BLOCK),
            strictUdp = strictUdp,
            strictPrivacy = privateRouting,
            directDomains = directDomains,
            allowLan = allowLan,
            logFile = paths.singBoxLog.absolutePath,
            // Release: errors only, no list of visited sites on the phone.
            // Debug (and the emulator test): every connection and its route.
            logLevel = if (BuildConfig.DEBUG) "info" else "error",
            cacheFile = java.io.File(paths.singBox, "cache.db").absolutePath,
            ipv6 = monitor.hasIpv6.also { configIpv6 = it },
            ptProxy = ptProxy.also { configCaptivePortal = !privateRouting && captivePortalBypass && monitor.captivePortal },
            whitelist = whitelist,
            whitelistFeed = whitelistFeed.absolutePath.takeIf { whitelist.isNotEmpty() && !options.customBridgesOnly },
            share = share.takeUnless { privateRouting },
            lanProxy = lanProxy && !privateRouting,
            lanProxySources = lanProxySources,
        ),
    )

    private fun setupLibbox() {
        if (libboxReady) return
        Libbox.setup(
            SetupOptions().apply {
                setBasePath(paths.singBox.absolutePath)
                setWorkingPath(paths.singBox.absolutePath)
                setTempPath(paths.tmp.absolutePath)
                // 0 = command server on a unix socket in basePath, not on a TCP port.
                setCommandServerListenPort(0)
                setFixAndroidStack(Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
                setLogMaxLines(3000)
                setDebug(BuildConfig.DEBUG)
                setAppVersion(BuildConfig.VERSION_NAME)
            },
        )
        libboxReady = true
    }

    private val commandHandler = object : CommandServerHandler {
        override fun serviceStop() {
            tor.note("stop requested by sing-box")
            stopCore("sing-box")
        }
        override fun serviceReload() {
            scope.launch { reloadSingBox("requested by sing-box") }
        }
        override fun getSystemProxyStatus() = SystemProxyStatus()
        override fun setSystemProxyEnabled(enabled: Boolean) {}
        override fun connectSSHAgent(): Int = throw UnsupportedOperationException()
        override fun triggerNativeCrash() {}
        override fun writeDebugMessage(message: String) = Log.d(TAG, message).let {}
    }

    private suspend fun logTrimLoop() = withContext(Dispatchers.IO) {
        while (!phase.finishing) {
            LogTail.cleanup(paths)
            delay(LogTail.INTERVAL_MS)
        }
    }

    @Volatile
    private var speedText = ""

    /**
     * Download/upload speed for the notification. Every byte of the VPN goes
     * through this app's own sockets (tor, lyrebird, direct connections), so
     * the app's traffic counters are the real speed on the phone's network,
     * tor's overhead included. Not updated while the screen is off.
     */
    private suspend fun speedLoop() {
        val uid = android.os.Process.myUid()
        val power = getSystemService(android.os.PowerManager::class.java)
        var rx = android.net.TrafficStats.getUidRxBytes(uid)
        var tx = android.net.TrafficStats.getUidTxBytes(uid)
        var at = android.os.SystemClock.elapsedRealtime()
        while (!phase.finishing) {
            kotlinx.coroutines.delay(if(power.isInteractive) SPEED_INTERVAL_MS else 10000L)
            val nowRx = android.net.TrafficStats.getUidRxBytes(uid)
            val nowTx = android.net.TrafficStats.getUidTxBytes(uid)
            val now = android.os.SystemClock.elapsedRealtime()
            if (nowRx < 0 || nowTx < 0) return // counters not supported
            val seconds = (now - at).coerceAtLeast(1) / 1000.0
            speedText = "↓ ${formatSpeed((nowRx - rx) / seconds)} · ↑ ${formatSpeed((nowTx - tx) / seconds)}"
            status.update { it.copy(sampleTime=now, download=((nowRx-rx)/seconds).coerceAtLeast(0.0).toFloat(),
                upload=((nowTx-tx)/seconds).coerceAtLeast(0.0).toFloat()) }
            rx = nowRx; tx = nowTx; at = now
            val s = currentStatus()
            if (s.connected && power.isInteractive) { updateNotification(s); broadcast(s) }
        }
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Подключение", NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false)
            },
        )
    }

    private fun buildNotification(s: CoreStatus): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this, 1,
            Intent(this, CoreService::class.java).setAction(ACTION_STOP).putExtra(EXTRA_SOURCE, "notification"),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val view = StatusView.of(s)
        val text = if (s.connected && speedText.isNotEmpty()) "${view.notification} · $speedText" else view.notification
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .addAction(0, if (view.action == StatusView.Action.STOP) view.actionLabel else "Отключить", stop)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private fun updateNotification(s: CoreStatus) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(s))
    }

    companion object {
        const val ACTION_START = "app.plastun.action.START"
        const val ACTION_STOP = "app.plastun.action.STOP"
        const val ACTION_UPDATE_RESOURCES = "app.plastun.action.UPDATE_RESOURCES"
        const val ACTION_APPS_CHANGED = "app.plastun.action.APPS_CHANGED"
        const val ACTION_BRIDGES_CHANGED = "app.plastun.action.BRIDGES_CHANGED"
        const val ACTION_SHARE_CHANGED = "app.plastun.action.SHARE_CHANGED"
        const val ACTION_NETWORK_POLICY_CHANGED = "app.plastun.action.NETWORK_POLICY_CHANGED"
        const val ACTION_EXIT_INTERVAL = "app.plastun.action.EXIT_INTERVAL"
        const val ACTION_NEW_IDENTITY = "app.plastun.action.NEW_IDENTITY"
        private val CAPTIVE_PORTAL_PACKAGES = listOf(
            "com.android.captiveportallogin",
            "com.android.networkstack",
            "com.android.networkstack.tethering",
            "com.google.android.networkstack",
        )
        private const val EXTRA_SOURCE = "source"
        private const val TAG = "CoreService"
        private const val CHANNEL_ID = "core"
        private const val NOTIFICATION_ID = 1
        private const val STALL_MS = 90_000L
        private const val SPEED_INTERVAL_MS = 2_000L
        private const val AUTO_RESTART_MIN_MS = 2 * 60_000L


        /** Libbox.setup is process-wide and may run only once per process. */
        @Volatile
        private var libboxReady = false

        fun start(context: Context) = ContextCompat.startForegroundService(
            context, Intent(context, CoreService::class.java).setAction(ACTION_START),
        )

        /** [source] goes to the log: who asked to stop. */
        fun stop(context: Context, source: String) {
            context.startService(
                Intent(context, CoreService::class.java).setAction(ACTION_STOP).putExtra(EXTRA_SOURCE, source),
            )
        }
    }
}
