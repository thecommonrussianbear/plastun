package app.plastun.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * User-editable download sources of the updatable resources: one URL per line.
 *
 * Bridges and VLESS servers are collected from every custom URL and merged (in line order,
 * without duplicates); the other resources are binary files, so their URLs
 * are tried in order until one answers. Stored as JSON in a file that both
 * app processes read.
 */
class SourceSettings(paths: Paths) {
    private val file = File(paths.settings, "sources.json")

    /** URLs of [name]: the user's list if set, otherwise the defaults. */
    fun urls(name: String): List<String> = custom(name) ?: defaults(name)

    /** Updates do not silently replace a damaged custom source list with defaults. */
    internal fun customUrlsForUpdate(name: String): List<String>? = custom(readStrict(), name)

    fun isCustom(name: String) = custom(name) != null

    fun text(name: String): String = urls(name).joinToString("\n")

    /** Saves edited text; returns an error message for invalid input. Blank text resets to defaults. */
    fun save(name: String, text: String): String? {
        val urls = parse(text)
        for ((index, value) in urls.withIndex()) {
            val uri = runCatching { java.net.URI(value) }.getOrNull()
            if (uri == null || uri.scheme !in listOf("https", "http") || uri.host.isNullOrBlank() ||
                uri.rawUserInfo != null || (uri.port != -1 && uri.port !in 1..65535)
            ) return "Адрес №${index + 1} должен быть HTTP(S) без логина и пароля, с допустимым портом"
        }
        return try {
            val all = readStrict()
            if (urls.isEmpty() || urls == defaults(name)) {
                all.remove(name)
            } else {
                all.put(name, JSONArray(urls))
            }
            write(all)
            null
        } catch (_: IOException) {
            "Не удалось сохранить источники"
        }
    }

    fun reset(name: String): String? = save(name, "")

    private fun custom(name: String): List<String>? = custom(read(), name)

    private fun custom(json: JSONObject, name: String): List<String>? {
        val array = json.optJSONArray(name) ?: return null
        return (0 until array.length()).map { array.optString(it) }.filter { it.isNotBlank() }.ifEmpty { null }
    }

    private fun defaults(name: String) = ResourceUpdater.RESOURCES.first { it.name == name }.urls

    private fun read(): JSONObject = runCatching { readStrict() }.getOrDefault(JSONObject())

    private fun readStrict(): JSONObject {
        if (!file.exists()) return JSONObject()
        try {
            val json = JSONObject(file.readText())
            validate(json)
            return json
        } catch (e: org.json.JSONException) {
            throw IOException("cannot parse ${file.name}", e)
        }
    }

    /** Unknown keys stay forward-compatible; all known resource lists must be usable as written. */
    private fun validate(json: JSONObject) {
        for (resource in ResourceUpdater.RESOURCES) {
            if (!json.has(resource.name)) continue
            val array = json.opt(resource.name) as? JSONArray ?: invalid(resource.name)
            for (index in 0 until array.length()) {
                val url = array.opt(index) as? String
                if (url.isNullOrBlank() || !url.startsWith("https://") && !url.startsWith("http://")) {
                    invalid(resource.name)
                }
            }
        }
    }

    private fun invalid(name: String): Nothing = throw IOException("invalid $name in ${file.name}")

    private fun write(json: JSONObject) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, "${file.name}.tmp")
        try {
            tmp.writeText(json.toString(2))
            if (!tmp.renameTo(file)) throw IOException("cannot save sources")
        } finally {
            tmp.delete()
        }
    }

    companion object {
        /** One URL per line; blank lines and surrounding spaces are ignored. */
        fun parse(text: String): List<String> = text.split(Regex("\\s+")).filter { it.isNotEmpty() }
    }
}
