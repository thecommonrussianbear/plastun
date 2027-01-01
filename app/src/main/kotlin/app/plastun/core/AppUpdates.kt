package app.plastun.core

import java.net.URI
import javax.net.ssl.HttpsURLConnection
import org.json.JSONObject

object AppUpdates {
    private const val repo = "thecommonrussianbear/plastun"
    private val pattern = Regex("""(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-dev|-reality\.(?:0|[1-9][0-9]{0,8}))?""")
    private fun version(value: String): List<Int> {
        val match=requireNotNull(pattern.matchEntire(value))
        return (1..3).map { match.groupValues[it].toInt() } + if(match.groupValues[4].isEmpty()) 1 else 0
    }
    fun compare(current: String, release: JSONObject): Pair<String,String?> {
        val tag=release.getString("tag_name")
        require(tag.startsWith("v") && !tag.contains('-') && release.get("draft")==false && release.get("prerelease")==false)
        val latest=tag.drop(1)
        val newer=version(latest).zip(version(current)).firstOrNull{it.first!=it.second}?.let{it.first>it.second} ?: false
        return if(newer) "Доступна $latest" to "https://github.com/$repo/releases/tag/$tag" else "Обновлений нет" to null
    }
    internal fun check(
        current: String, paths: Paths, manual: Boolean = false, download: () -> ByteArray = ::fetch,
    ): Pair<String,String?> {
        val started = System.nanoTime()
        val source = if (manual) "вручную" else "автоматически"
        val installed = current.takeIf { pattern.matches(it) } ?: "неизвестна"
        paths.updateNote("Plastun · проверка версии $source · установлена $installed · GitHub Releases")
        return try {
            val body = download()
            paths.updateNote("Plastun · HTTP 200 · получено ${body.size} байт · проверка релиза")
            val release = JSONObject(String(body, Charsets.UTF_8))
            val result = compare(current, release)
            // Only use the tag after compare has checked its format and release flags.
            val latest = release.getString("tag_name").drop(1)
            val status = if (result.second == null) "обновлений нет" else "доступно обновление"
            paths.updateNote("Plastun · установлена $installed · последний релиз $latest · $status · ${elapsed(started)}")
            result
        } catch (e: Exception) {
            paths.updateNote("Plastun · ошибка проверки версии · ${updateError(e)} · ${elapsed(started)}")
            throw e
        }
    }

    private fun fetch(): ByteArray {
        val conn=URI("https://api.github.com/repos/$repo/releases/latest").toURL().openConnection() as HttpsURLConnection
        try {
            conn.instanceFollowRedirects=false
            conn.connectTimeout=8000
            conn.readTimeout=8000
            conn.setRequestProperty("User-Agent","Plastun")
            val code = conn.responseCode
            if (code != 200) throw java.io.IOException("HTTP $code")
            val data=ByteArray(1048577)
            var size=0
            conn.inputStream.use { stream ->
                while(size<data.size) {
                    val n=stream.read(data,size,data.size-size)
                    if(n<0)break
                    size+=n
                }
            }
            if (size == data.size) throw java.io.IOException("larger than 1048576 bytes")
            return data.copyOf(size)
        } finally { conn.disconnect() }
    }
}
