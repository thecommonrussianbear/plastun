package app.plastun.core

import app.plastun.core.libbox.Libbox
import app.plastun.tor.Bridge
import app.plastun.vpn.VlessLink
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.Executors

/**
 * Keeps the runtime resources fresh: tor bridges, VLESS servers for the
 * white-list mode, the Russian geoip/geosite rule-sets and tor's GeoIP database.
 *
 * Each part is downloaded from the first valid mirror, directly or through Tor.
 * Bridge and VLESS parts are merged in catalog order. A download replaces the current file only after
 * validation (format, minimum size, no sudden shrinking), atomically; the
 * previous copy is kept as "<name>.prev".
 */
class ResourceUpdater(
    private val paths: Paths,
    private val log: (String) -> Unit,
    private val privateDownloads: Boolean = false,
    private val allowDirectBootstrap: Boolean = false,
    /** tor's SOCKS unix socket when tor is ready, else null. */
    private val torSocks: () -> String?,
) {
    internal var fetch: (url: String, socks: String, timeoutSeconds: Int, maxBytes: Long) -> ByteArray =
        { url, socks, timeoutSeconds, maxBytes -> Libbox.plastunFetch(url, socks, timeoutSeconds, maxBytes) }

    internal var checkRuleSet: (ByteArray) -> Unit = { Libbox.plastunValidateRuleSet(it) }

    enum class Kind { BRIDGES, RULE_SET, TOR_GEOIP, VLESS }

    data class Resource(
        val name: String,
        val kind: Kind,
        val intervalMs: Long,
        val mirrors: List<List<String>>,
        val minBytes: Int,
        /** Per download: big files through tor bridges need minutes. */
        val timeoutSeconds: Int = 60,
    ) {
        val urls: List<String> get() = mirrors.flatten()
    }

    data class Result(val name: String, val changed: Boolean, val source: String?)

    private val settings = SourceSettings(paths)

    /** Updates every resource that is due (all of them with [force]). */
    fun updateDue(force: Boolean = false, recovery: Boolean = false): List<Result> {
        if (privateDownloads && !allowDirectBootstrap && torSocks() == null) return emptyList()
        paths.resources.mkdirs()
        // The UI process can update without the VPN while :core is starting its own update.
        RandomAccessFile(File(paths.resources, "update.lock"), "rw").use { stream ->
            stream.channel.use { channel ->
                channel.lock().use {
                    return updateDueLocked(force, recovery)
                }
            }
        }
    }

    private fun updateDueLocked(force: Boolean, recovery: Boolean): List<Result> {
        // A damaged state file must not be replaced by an empty update history.
        val state = readStateStrict()
        val now = System.currentTimeMillis()
        val results = ArrayList<Result>()
        for (resource in RESOURCES) {
            if (recovery && resource.kind !in setOf(Kind.BRIDGES, Kind.VLESS)) continue
            val entry = state.optJSONObject(resource.name) ?: JSONObject()
            // After a failure, retry soon instead of waiting a full interval.
            val interval = when {
                recovery -> 10 * 60_000L
                entry.has("error") -> RETRY_MS
                else -> resource.intervalMs
            }
            if (!force && now - entry.optLong("checkedAt", 0) in 0L until interval) continue
            val result = try {
                update(resource)
            } catch (e: Exception) {
                // One broken download or destination must not block all remaining resources.
                log("resources: ${resource.name} update failed: $e")
                Result(resource.name, false, null)
            }
            val checkedAt = System.currentTimeMillis()
            entry.put("checkedAt", checkedAt)
            if (result.source != null) {
                entry.put("okAt", checkedAt).put("source", result.source).remove("error")
                if (result.changed) entry.put("changedAt", checkedAt)
            } else {
                entry.put("error", "все источники недоступны")
            }
            entry.put("summary", summary(resource))
            state.put(resource.name, entry)
            results += result
        }
        if (results.isNotEmpty()) writeState(state)
        return results
    }

    internal fun update(resource: Resource): Result {
        val custom = settings.customUrlsForUpdate(resource.name)
        val viaTor = torSocks()
        val throughTor = viaTor?.let { it to "через Tor" }
        val routes = when {
            !privateDownloads -> listOfNotNull("" to "напрямую", throughTor)
            throughTor != null -> listOf(throughTor)
            allowDirectBootstrap -> listOf("" to "напрямую")
            else -> return Result(resource.name, false, null)
        }
        val parts = custom?.map { listOf(it) } ?: resource.mirrors
        val got = when (resource.kind) {
            Kind.BRIDGES -> mergeLines(resource, parts, routes) { line -> Bridge.parse(line)?.line }
            Kind.VLESS -> mergeLines(resource, parts, routes, interleave = custom == null) { line ->
                line.trim().takeIf { it.startsWith("vless://") && VlessLink.parse(it, "x") != null }
            }
            else -> firstAnswer(resource, custom ?: resource.urls, routes, resource.timeoutSeconds) {
                it.takeIf { validate(resource, it) == null }
            }
        }
        if (got == null) {
            log("resources: ${resource.name}: no source reachable")
            return Result(resource.name, false, null)
        }
        val (data, source) = got
        val problem = validate(resource, data)
        if (problem != null) {
            log("resources: ${resource.name} from $source rejected: $problem")
            return Result(resource.name, false, null)
        }
        val target = paths.resource(resource.name)
        val changed = !target.exists() || !sha256(target.readBytes()).contentEquals(sha256(data))
        if (changed) install(target, data)
        log("resources: ${resource.name} ${if (changed) "updated" else "up to date"} ($source, ${data.size} B)")
        return Result(resource.name, changed, source)
    }

    private fun <T : Any> firstAnswer(
        resource: Resource,
        urls: List<String>,
        routes: List<Pair<String, String>>,
        timeoutSeconds: Int,
        accept: (ByteArray) -> T?,
    ): Pair<T, String>? {
        for ((socks, how) in routes) {
            for (url in urls) {
                if (privateDownloads && !url.startsWith("https://")) continue
                val data = runCatching { fetch(url, socks, timeoutSeconds, MAX_BYTES) }
                    .onFailure { log("resources: ${resource.name} ${host(url)} $how: ${it.javaClass.simpleName}") }
                    .getOrNull() ?: continue
                val accepted = accept(data)
                if (accepted != null) return accepted to "${host(url)}, $how"
                log("resources: ${resource.name} ${host(url)} $how: invalid file")
            }
        }
        return null
    }

    /**
     * Fetches independent parts concurrently. Interleaved subscriptions each get candidates
     * into the first 20 servers used by whitelist mode.
     */
    private fun mergeLines(
        resource: Resource,
        parts: List<List<String>>,
        routes: List<Pair<String, String>>,
        interleave: Boolean = false,
        accept: (String) -> String?,
    ): Pair<ByteArray, String>? {
        val lists = ArrayList<List<String>>()
        val sources = LinkedHashSet<String>()
        val pool = Executors.newFixedThreadPool(MIRROR_CONCURRENCY)
        try {
            for (batch in parts.chunked(MIRROR_CONCURRENCY)) {
                val downloads = batch.map { mirrors ->
                    pool.submit<Pair<List<String>, String>?> {
                        firstAnswer(resource, mirrors, routes, 40) { body ->
                            String(body).lineSequence().mapNotNull(accept).distinct().toList().takeIf { it.isNotEmpty() }
                        }
                    }
                }
                for (download in downloads) {
                    val (accepted, source) = download.get() ?: continue
                    lists += accepted
                    sources += source
                }
            }
        } finally {
            pool.shutdownNow()
        }
        if (lists.isEmpty()) return null
        val lines = if (interleave) {
            (0 until lists.maxOf { it.size }).flatMap { index -> lists.mapNotNull { it.getOrNull(index) } }
        } else {
            lists.flatten()
        }
        val label = if (sources.size <= 2) sources.joinToString() else "${sources.size} источников"
        return lines.distinct().joinToString("\n", postfix = "\n").toByteArray() to label
    }

    private fun validate(resource: Resource, data: ByteArray): String? {
        if (data.size < resource.minBytes) return "too small (${data.size} B)"
        val current = paths.resource(resource.name)
        if (current.exists() && data.size < current.length() / 2) return "less than half of the current file"
        return when (resource.kind) {
            Kind.BRIDGES -> {
                val count = Bridge.parseAll(String(data)).size
                if (count < MIN_BRIDGES) "only $count bridges" else null
            }
            Kind.VLESS -> {
                val count = String(data).lineSequence().count { it.startsWith("vless://") }
                if (count < 3) "only $count VLESS servers" else null
            }
            Kind.RULE_SET -> runCatching { checkRuleSet(data) }.exceptionOrNull()?.let { "invalid sing-box rule-set" }
            Kind.TOR_GEOIP -> {
                val sample = String(data, 0, minOf(data.size, 4096))
                if (validGeoIpSample(resource.name, sample)) null else "not a tor geoip file"
            }
        }
    }

    private fun install(target: File, data: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.tmp")
        try {
            tmp.writeBytes(data)
            if (target.exists()) target.copyTo(File(target.parentFile, "${target.name}.prev"), overwrite = true)
            check(tmp.renameTo(target)) { "cannot replace ${target.name}" }
        } finally {
            tmp.delete()
        }
    }

    private fun summary(resource: Resource): String {
        val file = paths.resource(resource.name)
        if (!file.exists()) return "нет"
        return when (resource.kind) {
            Kind.BRIDGES -> "${Bridge.parseAll(file.readText()).size} мостов"
            Kind.VLESS -> "${file.readLines().count { it.startsWith("vless://") }} серверов"
            else -> "${file.length() / 1024} КБ"
        }
    }

    /** Display fallback; the update path uses [readStateStrict]. */
    fun readState(): JSONObject = runCatching { readStateStrict() }.getOrDefault(JSONObject())

    private fun readStateStrict(): JSONObject {
        val file = stateFile()
        if (!file.exists()) return JSONObject()
        try {
            val json = JSONObject(file.readText())
            validateState(json)
            return json
        } catch (e: org.json.JSONException) {
            throw IOException("cannot parse state.json", e)
        }
    }

    /** Unknown records and fields stay forward-compatible; known update metadata must be valid. */
    private fun validateState(state: JSONObject) {
        for (resource in RESOURCES) {
            if (!state.has(resource.name)) continue
            val entry = state.opt(resource.name) as? JSONObject ?: invalidState(resource.name)
            for (key in STATE_TIMESTAMPS) {
                if (!entry.has(key)) continue
                val value = entry.opt(key)
                if (!isInteger(value) || (value as Number).toLong() < 0) invalidState(resource.name)
            }
            for (key in STATE_TEXT) {
                if (entry.has(key) && entry.opt(key) !is String) invalidState(resource.name)
            }
        }
    }

    private fun invalidState(name: String): Nothing = throw IOException("invalid $name in state.json")

    private fun writeState(state: JSONObject) {
        val tmp = File(paths.resources, "state.json.tmp")
        try {
            tmp.writeText(state.toString(2))
            check(tmp.renameTo(stateFile())) { "cannot replace state.json" }
        } finally {
            tmp.delete()
        }
    }

    private fun stateFile() = File(paths.resources, "state.json")

    companion object {
        private const val HOUR = 3_600_000L
        private const val RETRY_MS = HOUR / 2
        private const val MIRROR_CONCURRENCY = 6
        private const val MAX_BYTES = 32L * 1024 * 1024
        private const val MIN_BRIDGES = 5
        private val GEOIP_LINE = Regex("""^\d+,\d+,[A-Z]{2}$""")
        private val GEOIP6_LINE = Regex("""^[0-9a-fA-F:]+,[0-9a-fA-F:]+,[A-Z]{2}$""")

        internal fun validGeoIpSample(name: String, sample: String): Boolean =
            sample.lineSequence().any { line ->
                if (name != SharedPolicy.TOR_GEOIP6) GEOIP_LINE.matches(line)
                else GEOIP6_LINE.matches(line) && line.split(',').take(2).all { address ->
                    ':' in address && runCatching {
                        java.net.InetAddress.getByName(address) is java.net.Inet6Address
                    }.getOrDefault(false)
                }
            }

        private val STATE_TIMESTAMPS = listOf("checkedAt", "okAt", "changedAt")
        private val STATE_TEXT = listOf("source", "error", "summary")

        val RESOURCES = SharedPolicy.resources()

        private fun isInteger(value: Any?): Boolean = value is Byte || value is Short || value is Int || value is Long

        private fun host(url: String) = runCatching { java.net.URI(url).host }.getOrNull() ?: "unknown host"

        private fun sha256(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)
    }
}
