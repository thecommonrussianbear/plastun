package app.plastun

import app.plastun.core.Options
import app.plastun.core.PreviewRevisions
import java.io.File
import java.nio.file.Files
import org.junit.Assert.*
import org.junit.Test

class PreviewRevisionsTest {
    private fun settings(block: (File, Options, PreviewRevisions) -> Unit) {
        val dir = Files.createTempDirectory("preview-revisions").toFile()
        try {
            block(dir, Options(dir), PreviewRevisions(dir))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun permissionPromptDoesNotRestartPendingDownload() = settings { _, options, revisions ->
        val start = requireNotNull(revisions.read())
        options.batteryAsked = true
        assertEquals(start, revisions.read())
        options.lastAutoRestart = 42L
        options.allowLan = !options.allowLan
        assertEquals(start, revisions.read())
        options.exitCountry = "DE"
        assertNotEquals(start.vpn, revisions.read()?.vpn)
    }

    @Test fun changingTorBridgesKeepsTheVpnSweep() = settings { dir, options, revisions ->
        val start = requireNotNull(revisions.read())
        File(dir, "bridges.txt").writeText("127.0.0.1:4443")
        val changed = requireNotNull(revisions.read())
        assertEquals(start.vpn, changed.vpn)
        assertNotEquals(start.tor, changed.tor)
        options.whitelistMode = true
        assertEquals(start.vpn, revisions.read()?.vpn)
        assertNull(revisions.read()?.tor)
    }

    @Test fun newProfileStartsFreshButTouchingTheSameListDoesNot() = settings { dir, _, revisions ->
        val start = requireNotNull(revisions.read())
        val profile = File(dir, "profiles.json")
        profile.writeText("""{"mode":"vless"}""")
        val changed = requireNotNull(revisions.read())
        assertNotEquals(start.vpn, changed.vpn)
        assertTrue(profile.setLastModified(profile.lastModified() + 10_000))
        assertEquals(changed, revisions.read())
        profile.writeText("""{"mode":"tor"}""")
        assertNotEquals(changed.vpn, revisions.read()?.vpn)
    }

    @Test fun strictOrCorruptSettingsStopBothPreviews() = settings { dir, options, revisions ->
        assertNotNull(revisions.read())
        options.strictPrivacy = true
        assertNull(revisions.read())
        File(dir, "options.json").writeText("{")
        assertNull(revisions.read())
    }
}
