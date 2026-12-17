package app.plastun

import app.plastun.vpn.RouteRecovery
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteRecoveryTest {
    @Test fun persistentFailureRequiresTimeAndRepeatedRounds() {
        val recovery = RouteRecovery()
        repeat(3) { assertFalse(recovery.failed(it * 30_000L, true)) }
        assertFalse(recovery.failed(180_000, false))
        assertTrue(recovery.failed(180_001, true))
        recovery.clear()
        assertFalse(recovery.recovering)
        assertFalse(recovery.failed(999_999, true))
    }
}
