package app.plastun

import android.content.Context
import app.plastun.core.libbox.Libbox
import org.torproject.jni.TorService
import java.io.File
import java.util.concurrent.TimeUnit

/** Result of probing one bundled native component. */
data class ComponentStatus(val name: String, val version: String?, val error: String? = null)

/**
 * Checks that every native component shipped in the APK is present and loadable:
 * sing-box (libbox, JNI), tor (tor-android, JNI) and lyrebird (executable the app runs).
 */
object ComponentInfo {

    fun probe(context: Context): List<ComponentStatus> = listOf(
        probeSingBox(),
        probeTor(),
        probeLyrebird(context),
    )

    private fun probeSingBox(): ComponentStatus = runCatching {
        ComponentStatus("sing-box", Libbox.version())
    }.getOrElse { ComponentStatus("sing-box", null, it.toString()) }

    private fun probeTor(): ComponentStatus = runCatching {
        ComponentStatus("tor", TorService.VERSION_NAME)
    }.getOrElse { ComponentStatus("tor", null, it.toString()) }

    private fun probeLyrebird(context: Context): ComponentStatus {
        val exe = lyrebirdExecutable(context)
        if (!exe.canExecute()) return ComponentStatus("lyrebird", null, "not executable: $exe")
        return runCatching {
            val process = ProcessBuilder(exe.path, "-version").redirectErrorStream(true).start()
            // Wait first (the output is one line, it fits the pipe), so a hung
            // lyrebird is killed instead of blocking the read forever.
            if (!process.waitFor(5, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                error("no answer in 5 s")
            }
            val output = process.inputStream.bufferedReader().readText().trim()
            ComponentStatus("lyrebird", output.lineSequence().firstOrNull()?.ifBlank { null })
        }.getOrElse { ComponentStatus("lyrebird", null, it.toString()) }
    }

    fun lyrebirdExecutable(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, "liblyrebird.so")
}
