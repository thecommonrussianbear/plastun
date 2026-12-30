package app.plastun.vpn

/**
 * The VPN's lifecycle as one explicit state machine.
 *
 * ```
 *          Start           VpnUp             TorReady
 *  IDLE ──────▶ STARTING ──────▶ CONNECTING ───────▶ CONNECTED
 *                  │                 │  ▲    TorLost     │
 *                  │                 │  └───────────────┘
 *                  ├── Stop ──▶ STOPPING ── Stopped ──▶ STOPPED
 *                  └── Fail ──▶ FAILED
 *        (Stop and Fail apply the same way to CONNECTING and CONNECTED)
 * ```
 *
 * One machine per :core process. The process exits after STOPPED or FAILED
 * (tor cannot be started twice in one process), so both are final here; the
 * next connection is a new process starting again from IDLE.
 *
 * - IDLE: the process exists but nothing was started (shown as "off").
 * - STARTING: resources, sing-box and tor are being launched; no VPN yet.
 * - CONNECTING: the VPN is up, Russian sites work, foreign traffic waits for
 *   tor (kill-switch) while it bootstraps through the bridges.
 * - CONNECTED: Tor has bootstrapped. Separate HTTPS checks monitor the route.
 * - FAILED: start failed; the error stays on screen until the next connection.
 *
 * Any event not in the table is ignored (for example a late "VPN is up" from
 * a start that was cancelled by Stop), so a stop can never be overwritten by
 * a start still in flight, and a failure while stopping is not an error.
 *
 * Pure Kotlin: the whole table is unit-tested (CoreMachineTest), and every
 * accepted transition is written to tor.log as
 * "state: FROM → TO (event)" — the line tests and AI agents look for.
 */
enum class CorePhase {
    IDLE, STARTING, CONNECTING, CONNECTED, STOPPING, STOPPED, FAILED;

    /** The VPN process is doing something; Stop makes sense. */
    val active: Boolean get() = this == STARTING || this == CONNECTING || this == CONNECTED

    /** The tun interface and sing-box are up. */
    val vpnUp: Boolean get() = this == CONNECTING || this == CONNECTED

    /** Leaving or left: background loops stop, no more reloads. */
    val finishing: Boolean get() = this == STOPPING || this == STOPPED || this == FAILED

    /** Off from the user's point of view: the next action is "connect". */
    val off: Boolean get() = this == IDLE || this == STOPPED || this == FAILED
}

sealed interface CoreEvent {
    val label: String

    data object Start : CoreEvent { override val label = "start" }
    data object VpnUp : CoreEvent { override val label = "VPN is up" }
    data object VpnReady : CoreEvent { override val label = "VPN route verified" }
    data object VpnLost : CoreEvent { override val label = "VPN route lost" }
    data object TorReady : CoreEvent { override val label = "tor bootstrapped" }
    data object TorLost : CoreEvent { override val label = "tor lost its connection" }
    data class Stop(val source: String) : CoreEvent { override val label = "stop: $source" }
    data class Fail(val error: String) : CoreEvent { override val label = "failed: $error" }
    data object Stopped : CoreEvent { override val label = "stopped" }
}

object CoreMachine {
    /** The next phase, or null when [event] does not apply to [phase] and must be ignored. */
    fun next(phase: CorePhase, event: CoreEvent): CorePhase? = when (event) {
        CoreEvent.Start -> if (phase == CorePhase.IDLE) CorePhase.STARTING else null
        CoreEvent.VpnUp -> if (phase == CorePhase.STARTING) CorePhase.CONNECTING else null
        CoreEvent.VpnReady, CoreEvent.TorReady -> if (phase == CorePhase.CONNECTING) CorePhase.CONNECTED else null
        CoreEvent.VpnLost, CoreEvent.TorLost -> if (phase == CorePhase.CONNECTED) CorePhase.CONNECTING else null
        is CoreEvent.Stop -> if (phase.active) CorePhase.STOPPING else null
        is CoreEvent.Fail -> if (phase.active) CorePhase.FAILED else null
        CoreEvent.Stopped -> if (phase == CorePhase.STOPPING) CorePhase.STOPPED else null
    }
}
