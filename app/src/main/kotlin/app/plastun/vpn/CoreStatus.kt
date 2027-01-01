package app.plastun.vpn

import android.content.Intent
import app.plastun.core.SharedPolicy

/** State of the :core process, sent to the UI as a package-local broadcast. */
data class CoreStatus(
    val phase: CorePhase = CorePhase.STOPPED,
    val torBootstrap: Int = 0,
    val torSummary: String = "",
    /** Why the start failed; set only in [CorePhase.FAILED]. */
    val error: String? = null,
    /** The bridge batch Tor is trying, e.g. "bridge batch 2 of 16". */
    val detail: String = "",
    /** Settings that apply only at connect time (anti-DPI, white lists) changed since this connection started. */
    val reconnectNeeded: Boolean = false,
    val fixedExit: Boolean = SharedPolicy.FIXED_EXIT,
    val exitLabel: String = "",
    val exitMessage: String = "",
    val changingExit: Boolean = false,
    val profileMode: String = "tor",
    val traffic: String = "",
    val upload: Float = 0f,
    val download: Float = 0f,
    val sampleTime: Long = 0L,
    val connectedSince: Long = 0L,
) {
    val connected: Boolean get() = phase == CorePhase.CONNECTED

    fun toIntent(intent: Intent): Intent = intent
        .putExtra("profile_mode",profileMode).putExtra("traffic",traffic)
        .putExtra("upload",upload)
        .putExtra("download",download)
        .putExtra("sampleTime",sampleTime)
        .putExtra("connectedSince",connectedSince)
        .putExtra("fixed_exit", fixedExit)
        .putExtra("exit_label", exitLabel)
        .putExtra("exit_message", exitMessage)
        .putExtra("changing_exit", changingExit)
        .putExtra(EXTRA_PHASE, phase.name)
        .putExtra(EXTRA_TOR_BOOTSTRAP, torBootstrap)
        .putExtra(EXTRA_TOR_SUMMARY, torSummary)
        .putExtra(EXTRA_ERROR, error)
        .putExtra(EXTRA_DETAIL, detail)
        .putExtra(EXTRA_RECONNECT, reconnectNeeded)

    companion object {
        const val ACTION_STATUS = "app.plastun.action.STATUS"
        const val ACTION_QUERY = "app.plastun.action.QUERY_STATUS"

        private const val EXTRA_PHASE = "phase"
        private const val EXTRA_TOR_BOOTSTRAP = "tor_bootstrap"
        private const val EXTRA_TOR_SUMMARY = "tor_summary"
        private const val EXTRA_ERROR = "error"
        private const val EXTRA_DETAIL = "detail"
        private const val EXTRA_RECONNECT = "reconnect_needed"

        fun fromIntent(intent: Intent) = CoreStatus(
            profileMode = intent.getStringExtra("profile_mode") ?: "tor",
            traffic = intent.getStringExtra("traffic").orEmpty(),
            upload = intent.getFloatExtra("upload",0f),
            download = intent.getFloatExtra("download",0f),
            sampleTime = intent.getLongExtra("sampleTime",0L),
            connectedSince = intent.getLongExtra("connectedSince",0L),
            fixedExit = intent.getBooleanExtra("fixed_exit", SharedPolicy.FIXED_EXIT),
            exitLabel = intent.getStringExtra("exit_label").orEmpty(),
            exitMessage = intent.getStringExtra("exit_message").orEmpty(),
            changingExit = intent.getBooleanExtra("changing_exit", false),
            phase = runCatching { CorePhase.valueOf(intent.getStringExtra(EXTRA_PHASE)!!) }.getOrDefault(CorePhase.STOPPED),
            torBootstrap = intent.getIntExtra(EXTRA_TOR_BOOTSTRAP, 0),
            torSummary = intent.getStringExtra(EXTRA_TOR_SUMMARY).orEmpty(),
            error = intent.getStringExtra(EXTRA_ERROR),
            detail = intent.getStringExtra(EXTRA_DETAIL).orEmpty(),
            reconnectNeeded = intent.getBooleanExtra(EXTRA_RECONNECT, false),
        )
    }
}
