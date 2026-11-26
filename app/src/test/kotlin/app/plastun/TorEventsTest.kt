package app.plastun

import app.plastun.tor.TorController
import app.plastun.tor.redactProxyCredentials
import net.freehaven.tor.control.TorControlCommands
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TorEventsTest {
    /** jtorctl rejects unknown names with IllegalArgumentException, which once broke tor startup. */
    @Test
    fun `subscribed events are known to jtorctl`() {
        val known = TorControlCommands.EVENT_NAMES.toSet()
        for (event in TorController.EVENTS) {
            assertTrue("$event is not in jtorctl EVENT_NAMES", event in known)
        }
    }

    @Test
    fun `lyrebird output never exposes SOCKS credentials`() {
        assertEquals(
            "PROXY-ERROR socks5://***@127.0.0.1:9050; retry socks5://***@127.0.0.1:9050",
            redactProxyCredentials("PROXY-ERROR socks5://user:secret@127.0.0.1:9050; retry socks5://other:secret@127.0.0.1:9050"),
        )
        assertEquals("CMETHODS DONE", redactProxyCredentials("CMETHODS DONE"))
    }
}

class TorSocksNameTest {
    /**
     * Mirrors org.torproject.jni.TorService.getPortFromGetInfo, which runs on
     * "net/listeners/socks" and crashed the process for a plain socket path.
     */
    private fun torServiceParse(value: String) =
        Integer.parseInt(value.substring(value.lastIndexOf(':') + 1, value.length - 1))

    @Test
    fun `socks socket path survives TorService port parsing`() {
        val path = "/data/user/0/app.plastun/files/tor/${app.plastun.core.Paths.TOR_SOCKS_NAME}"
        torServiceParse("\"unix:$path\"")
    }

    @Test(expected = NumberFormatException::class)
    fun `a plain socket name would crash TorService`() {
        torServiceParse("\"unix:/data/user/0/app.plastun/files/tor/socks\"")
    }
}
