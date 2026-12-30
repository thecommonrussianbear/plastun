package app.plastun.core

import java.net.URI
import javax.net.ssl.HttpsURLConnection
import org.json.JSONObject

object AppUpdates {
    private const val repo = "thecommonrussianbear/plastun"
    private val pattern = Regex("""(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-dev)?""")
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
    fun check(current: String): Pair<String,String?> {
        val conn=URI("https://api.github.com/repos/$repo/releases/latest").toURL().openConnection() as HttpsURLConnection
        try {
            conn.instanceFollowRedirects=false
            conn.connectTimeout=8000
            conn.readTimeout=8000
            conn.setRequestProperty("User-Agent","Plastun")
            require(conn.responseCode==200){"GitHub HTTP ${conn.responseCode}"}
            val data=ByteArray(1048577)
            var size=0
            conn.inputStream.use { stream ->
                while(size<data.size) {
                    val n=stream.read(data,size,data.size-size)
                    if(n<0)break
                    size+=n
                }
            }
            require(size<data.size)
            return compare(current,JSONObject(String(data,0,size,Charsets.UTF_8)))
        } finally { conn.disconnect() }
    }
}
