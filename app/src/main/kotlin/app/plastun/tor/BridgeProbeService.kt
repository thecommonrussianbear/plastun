package app.plastun.tor

import android.content.Context
import android.content.Intent
import android.os.Process
import org.torproject.jni.TorService
import java.io.File

/** TorService caches its configuration paths and native state for its process lifetime. */
class BridgeProbeService : TorService() {
    override fun getApplicationContext(): Context = this

    override fun getDir(name: String, mode: Int): File =
        super.getDir(if (name == TorService::class.java.simpleName) DIRECTORY else name, mode)

    override fun getCacheDir(): File = File(super.getCacheDir(), DIRECTORY).apply { mkdirs() }

    override fun sendBroadcast(intent: Intent) {
        if (intent.action != ACTION_STATUS && intent.action != ACTION_ERROR) super.sendBroadcast(intent)
    }

    override fun onDestroy() {
        try {
            super.onDestroy()
        } finally {
            Process.killProcess(Process.myPid())
        }
    }

    companion object {
        const val DIRECTORY = "BridgeProbe"
    }
}
