package app.plastun.core

import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.util.Locale

/**
 * Per-app routing chosen by the user, shared by both processes through a file.
 *
 *  - [Mode.DIRECT]: the app is excluded from the VPN entirely (its traffic never
 *    enters the tunnel; banks and government apps prefer that).
 *  - [Mode.TOR]: external traffic goes through tor, Russian sites too; local
 *    networks stay direct like they do for every app.
 *  - [Mode.BLOCK]: all traffic, including DNS, is rejected inside the tunnel.
 *  - [Mode.RULES] (default): Russian traffic direct, the rest through tor.
 */
class AppRules(paths: Paths) {
    enum class Mode { RULES, DIRECT, TOR, BLOCK }

    private val file = File(paths.settings, "apps.json")

    fun all(): Map<String, Mode> = runCatching { parse(readStrict()) }.getOrDefault(emptyMap())

    /** Core routing is strict: damaged rules must not silently revert to defaults. */
    fun packages(mode: Mode): List<String> = parse(readStrict()).filterValues { it == mode }.keys.sorted()

    fun update(changes: Map<String, Mode>) {
        val json = readStrict()
        parse(json) // Do not preserve a damaged entry while changing another package.
        for ((pkg, mode) in changes) {
            if (mode == Mode.RULES) json.remove(pkg) else json.put(pkg, mode.name.lowercase(Locale.ROOT))
        }
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, "${file.name}.tmp")
        try {
            tmp.writeText(json.toString(2))
            check(tmp.renameTo(file)) { "cannot replace ${file.name}" }
        } finally {
            tmp.delete()
        }
    }

    private fun parse(json: JSONObject): Map<String, Mode> {
        val result = mutableMapOf<String, Mode>()
        for (pkg in json.keys()) {
            val value = json.opt(pkg)
            val mode = if (pkg.isNotBlank() && value is String) {
                runCatching { Mode.valueOf(value.uppercase(Locale.ROOT)) }.getOrNull()
            } else {
                null
            }
            if (mode == null) throw IOException("invalid app rule in ${file.name}")
            if (mode != Mode.RULES) result[pkg] = mode
        }
        return result
    }

    private fun readStrict(): JSONObject {
        if (!file.exists()) return JSONObject()
        try {
            return JSONObject(file.readText())
        } catch (e: org.json.JSONException) {
            throw IOException("cannot parse ${file.name}", e)
        }
    }

    companion object {
        /**
         * Russian banks and government services: offered as "direct" with one
         * tap. Only packages that are installed are changed.
         */
        val RUSSIAN_SERVICES = listOf(
            "ru.sberbankmobile",
            "com.idamob.tinkoff.android",
            "ru.vtb24.mobilebanking.android",
            "ru.alfabank.mobile.android",
            "ru.rostel",
            "ru.nspk.mirpay",
        )
    }
}
