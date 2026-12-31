package app.plastun

import app.plastun.vpn.CoreEvent
import app.plastun.vpn.CoreMachine
import app.plastun.vpn.CorePhase
import app.plastun.vpn.CorePhase.CONNECTED
import app.plastun.vpn.CorePhase.CONNECTING
import app.plastun.vpn.CorePhase.FAILED
import app.plastun.vpn.CorePhase.IDLE
import app.plastun.vpn.CorePhase.STARTING
import app.plastun.vpn.CorePhase.STOPPED
import app.plastun.vpn.CorePhase.STOPPING
import app.plastun.vpn.CoreStatus
import app.plastun.vpn.StatusView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreMachineTest {
    @org.junit.Test fun limitedVpnRemainsStoppable() {
        val view = StatusView.of(CoreStatus(CorePhase.CONNECTED, profileMode="auto", torSummary="Ограниченное соединение · VMESS"))
        assertEquals("ОГРАНИЧЕНО", view.title)
        assertEquals(StatusView.Action.STOP, view.action)
    }

    @Test fun routeRecoveryKeepsTunnel(){
        val status=CoreStatus(CONNECTING,profileMode="auto",torSummary="Восстановление соединения")
        assertTrue(status.phase.vpnUp)
        assertFalse(status.connected)
        assertEquals("ВОССТАНОВЛЕНИЕ",StatusView.of(status).title)
    }
    private val stop = CoreEvent.Stop("test")
    private val fail = CoreEvent.Fail("boom")
    private val events = listOf(
        CoreEvent.Start, CoreEvent.VpnUp, CoreEvent.TorReady, CoreEvent.TorLost, CoreEvent.VpnReady, CoreEvent.VpnLost, stop, fail, CoreEvent.Stopped,
    )

    /** Every allowed transition; everything else must be ignored. */
    private val allowed = mapOf(
        (IDLE to CoreEvent.Start) to STARTING,
        (STARTING to CoreEvent.VpnUp) to CONNECTING,
        (CONNECTING to CoreEvent.TorReady) to CONNECTED,
        (CONNECTED to CoreEvent.TorLost) to CONNECTING,
        (CONNECTING to CoreEvent.VpnReady) to CONNECTED,
        (CONNECTED to CoreEvent.VpnLost) to CONNECTING,
        (STARTING to stop) to STOPPING,
        (CONNECTING to stop) to STOPPING,
        (CONNECTED to stop) to STOPPING,
        (STARTING to fail) to FAILED,
        (CONNECTING to fail) to FAILED,
        (CONNECTED to fail) to FAILED,
        (STOPPING to CoreEvent.Stopped) to STOPPED,
    )

    @Test
    fun `the whole transition table`() {
        for (phase in CorePhase.entries) for (event in events) {
            assertEquals("$phase + ${event.label}", allowed[phase to event], CoreMachine.next(phase, event))
        }
    }

    @Test
    fun `a stop cannot be overwritten by a start still in flight`() {
        val stopping = CoreMachine.next(STARTING, stop)!!
        assertNull(CoreMachine.next(stopping, CoreEvent.VpnUp))
        assertNull(CoreMachine.next(stopping, fail))
        assertNull(CoreMachine.next(stopping, CoreEvent.TorReady))
    }

    @Test
    fun `a finished process never starts again`() {
        assertNull(CoreMachine.next(STOPPED, CoreEvent.Start))
        assertNull(CoreMachine.next(FAILED, CoreEvent.Start))
    }

    @Test
    fun `happy path`() {
        var p = IDLE
        for (e in listOf(CoreEvent.Start, CoreEvent.VpnUp, CoreEvent.TorReady, stop, CoreEvent.Stopped)) p = CoreMachine.next(p, e)!!
        assertEquals(STOPPED, p)
    }

    @Test
    fun `screen, tile and notification agree`() {
        for (phase in CorePhase.entries) {
            val view = StatusView.of(CoreStatus(phase, torBootstrap = 42, torSummary = "мосты", error = "нет сети"))
            assertEquals(phase.toString(), phase.off, view.action == StatusView.Action.CONNECT)
            assertEquals(phase.toString(), phase.active, view.action == StatusView.Action.STOP)
            assertTrue(view.title.isNotBlank() && view.tileSubtitle.isNotBlank() && view.notification.isNotBlank())
        }
        assertEquals("TOR 42%", StatusView.of(CoreStatus(CONNECTING, torBootstrap = 42)).title)
        assertEquals("Tor 42%", StatusView.of(CoreStatus(CONNECTING, torBootstrap = 42)).notification)
        assertEquals("Ошибка: нет сети", StatusView.of(CoreStatus(FAILED, error = "нет сети")).notification)
        assertEquals(StatusView.Lamp.OK, StatusView.of(CoreStatus(CONNECTED)).lamp)
        assertFalse(CoreStatus(CONNECTING).connected)
    }
}
