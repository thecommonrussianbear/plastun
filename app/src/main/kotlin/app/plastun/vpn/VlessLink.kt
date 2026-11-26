package app.plastun.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

/**
 * Turns a "vless://uuid@host:port?params#name" link (v2ray share format, as in
 * igareck's white-list subscriptions) into a sing-box VLESS outbound.
 * Links that sing-box cannot use (e.g. xhttp transport) give null.
 */
object VlessLink {
    private val FINGERPRINTS = setOf("chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized")

    fun parse(link: String, tag: String): JSONObject? = runCatching { parseOrThrow(link.trim(), tag) }.getOrNull()

    private fun parseOrThrow(link: String, tag: String): JSONObject? {
        if (!link.startsWith("vless://")) return null
        val uri = URI(link.substringBefore('#'))
        val uuid = uri.rawUserInfo?.let(::decode)?.takeIf { it.isNotBlank() } ?: return null
        val host = uri.host?.removePrefix("[")?.removeSuffix("]") ?: return null
        val port = uri.port.takeIf { it in 1..65535 } ?: return null
        val q = query(uri.rawQuery)

        val out = JSONObject()
            .put("type", "vless").put("tag", tag)
            .put("server", host).put("server_port", port)
            .put("uuid", uuid)
            .put("packet_encoding", "xudp")
        q["flow"]?.takeIf { it == "xtls-rprx-vision" }?.let { out.put("flow", it) }

        when (q["security"] ?: "none") {
            "tls", "reality" -> {
                val tls = JSONObject().put("enabled", true)
                    .put("server_name", q["sni"]?.takeIf { it.isNotBlank() } ?: q["host"]?.takeIf { it.isNotBlank() } ?: host)
                val fp = q["fp"]?.lowercase().takeIf { it in FINGERPRINTS } ?: "chrome"
                tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp))
                q["alpn"]?.takeIf { it.isNotBlank() }?.let { tls.put("alpn", JSONArray(it.split(','))) }
                if (q["security"] == "reality") {
                    val pbk = q["pbk"]?.takeIf { it.isNotBlank() } ?: return null
                    tls.put(
                        "reality",
                        JSONObject().put("enabled", true).put("public_key", pbk).put("short_id", q["sid"].orEmpty()),
                    )
                }
                out.put("tls", tls)
            }
            "none", "" -> {}
            else -> return null
        }

        when (q["type"] ?: "tcp") {
            "tcp", "raw" -> if ((q["headerType"] ?: "none") != "none") return null
            "ws" -> {
                var path = q["path"]?.ifBlank { "/" } ?: "/"
                val ws = JSONObject().put("type", "ws")
                // "?ed=2048" in the path means early data in Sec-WebSocket-Protocol.
                Regex("""([?&])ed=(\d+)(?=&|$)""").find(path)?.let { m ->
                    ws.put("max_early_data", m.groupValues[2].toInt())
                    ws.put("early_data_header_name", "Sec-WebSocket-Protocol")
                    val remainder = path.substring(m.range.last + 1)
                    val delimiter = if (m.groupValues[1] == "?" && remainder.isNotEmpty()) "?" else ""
                    path = (path.substring(0, m.range.first) + delimiter +
                        if (delimiter.isEmpty()) remainder else remainder.removePrefix("&")).ifEmpty { "/" }
                }
                ws.put("path", path)
                q["host"]?.takeIf { it.isNotBlank() }?.let { ws.put("headers", JSONObject().put("Host", it)) }
                out.put("transport", ws)
            }
            "grpc" -> out.put(
                "transport",
                JSONObject().put("type", "grpc").put("service_name", q["serviceName"].orEmpty()),
            )
            "httpupgrade" -> out.put(
                "transport",
                JSONObject().put("type", "httpupgrade").put("path", q["path"]?.ifBlank { "/" } ?: "/").apply {
                    q["host"]?.takeIf { it.isNotBlank() }?.let { put("host", it) }
                },
            )
            else -> return null // xhttp, kcp, quic…: not supported by sing-box
        }
        return out
    }

    private fun query(raw: String?): Map<String, String> =
        raw.orEmpty().split('&').filter { it.contains('=') }.associate { part ->
            decode(part.substringBefore('=')) to decode(part.substringAfter('='))
        }

    private fun decode(s: String): String = URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
}
