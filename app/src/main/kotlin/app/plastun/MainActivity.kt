package app.plastun

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import app.plastun.ui.PlastunApp
import app.plastun.ui.PlastunTheme
import app.plastun.vpn.CoreService

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Always dark: light status/navigation icons on the terminal background.
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.BLACK),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.BLACK),
        )
        handleTestIntent(intent)
        setContent { PlastunTheme { PlastunApp() } }
    }

    override fun onStart() {
        super.onStart()
        app.plastun.core.ReleaseChecks.visible = true
        app.plastun.core.ReleaseChecks.start(this)
    }
    override fun onStop() {
        app.plastun.core.ReleaseChecks.visible = false
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleTestIntent(intent)
    }

    /** Debug builds only: "am start ... --ez connect|disconnect true", "--ez anti_dpi false" (scripts/e2e.sh). */
    private fun handleTestIntent(intent: Intent?) {
        if (!BuildConfig.DEBUG || intent == null) return
        if (intent.getBooleanExtra("connect", false) && VpnService.prepare(this) == null) CoreService.start(this)
        if (intent.getBooleanExtra("disconnect", false)) CoreService.stop(this, "e2e test")
        // "--ez anti_dpi false": the same path as the switch in Settings (auto-reconnect).
        if (intent.hasExtra("anti_dpi")) {
            try {
                app.plastun.core.Options(app.plastun.core.Paths(this)).antiDpi = intent.getBooleanExtra("anti_dpi", true)
                app.plastun.vpn.Reconnector.settingsChanged(this, "anti-DPI from e2e")
            } catch (e: Exception) {
                Log.e("Plastun", "cannot apply the anti-DPI test setting", e)
            }
        }
    }
}
