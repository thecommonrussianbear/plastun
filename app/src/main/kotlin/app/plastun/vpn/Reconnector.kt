package app.plastun.vpn

import android.app.ActivityManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.core.app.NotificationCompat
import app.plastun.MainActivity
import app.plastun.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Starts the VPN again in a fresh :core process. tor cannot be restarted
 * inside one process, so every restart is: stop (or wait for the stop),
 * wait until the :core process has exited, start.
 *
 * Runs in the app's main process. Used when connect-time settings change
 * (anti-DPI, white lists) and, through [RestartReceiver], when the :core
 * process asks for a restart on its way out (tor stopped, or "connect" was
 * pressed while the previous connection was still shutting down).
 */
object Reconnector {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var job: Job? = null

    private val _busy = MutableStateFlow(false)

    /** A reconnect is in progress (the screen says so instead of "turned off"). */
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    /**
     * Call after a connect-time setting changed. [what] goes to the log.
     * Does nothing when the VPN is off: the setting applies at the next connect.
     */
    fun settingsChanged(context: Context, what: String) {
        val app = context.applicationContext
        if (!coreRunning(app)) return
        run(app, stopFirst = "settings changed ($what), reconnecting", delayMs = DEBOUNCE_MS) {}
    }

    /** The :core process is exiting and asked to be started again; [done] runs at the end. */
    fun startAfterExit(context: Context, done: () -> Unit) =
        run(context.applicationContext, stopFirst = null, delayMs = 0, done = done)

    private fun run(app: Context, stopFirst: String?, delayMs: Long, done: () -> Unit) {
        job?.cancel()
        job = scope.launch {
            _busy.value = true
            try {
                delay(delayMs) // more toggles may follow
                if (stopFirst != null) {
                    if (!coreRunning(app)) return@launch // turned off meanwhile
                    CoreService.stop(app, stopFirst)
                }
                val deadline = android.os.SystemClock.elapsedRealtime() + EXIT_TIMEOUT_MS
                while (coreRunning(app) && android.os.SystemClock.elapsedRealtime() < deadline) delay(250)
                if (coreRunning(app)) {
                    Log.w(TAG, "the VPN process did not exit; not starting again")
                    return@launch
                }
                runCatching { CoreService.start(app) }.onFailure {
                    // Android may forbid starting a foreground service from the background.
                    Log.w(TAG, "cannot start the VPN again", it)
                    notifyDisconnected(app)
                }
            } finally {
                // A cancelled predecessor must not clear the state of its replacement.
                if (job == coroutineContext[Job]) {
                    job = null
                    _busy.value = false
                }
                done()
            }
        }
    }

    /** The VPN process is alive (it exits only after the VPN has stopped). */
    private fun coreRunning(context: Context): Boolean {
        val name = "${context.packageName}:core"
        return context.getSystemService(ActivityManager::class.java)
            .runningAppProcesses.orEmpty().any { it.processName == name }
    }

    private fun notifyDisconnected(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL_ID, "Отключения", NotificationManager.IMPORTANCE_DEFAULT))
        val open = PendingIntent.getActivity(
            context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        nm.notify(
            NOTIFICATION_ID,
            NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle("Plastun отключился")
                .setContentText("Android не дал подключиться заново в фоне — нажмите, чтобы открыть")
                .setContentIntent(open)
                .setAutoCancel(true)
                .build(),
        )
    }

    private const val TAG = "Reconnector"
    private const val DEBOUNCE_MS = 1_500L
    private const val EXIT_TIMEOUT_MS = 30_000L
    private const val CHANNEL_ID = "disconnects"
    private const val NOTIFICATION_ID = 2
}

/** The :core process asks, on its way out, to be started again (main process). */
class RestartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pending = goAsync()
        Reconnector.startAfterExit(context) { pending.finish() }
    }

    companion object {
        const val ACTION = "app.plastun.action.RESTART_CORE"
    }
}
