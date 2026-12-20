package app.plastun.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.util.Locale

/** Simple switches shared by both processes (files/settings/options.json). */
class Options(settingsDir: File) {
    constructor(paths: Paths) : this(paths.settings)

    private val file = File(settingsDir, "options.json")

    /**
     * Anti-DPI: bridge connections of lyrebird (webtunnel, obfs4, snowflake,
     * meek) go through sing-box, which splits the TLS ClientHello into small
     * fragments so DPI cannot read the SNI. Applied at the next connect.
     */
    var antiDpi: Boolean
        get() = read().optBoolean(ANTI_DPI, SharedPolicy.ANTI_DPI)
        set(value) = setOption(ANTI_DPI, value)

    /**
     * White-list mode (mobile internet that only lets Russian services through):
     * lyrebird reaches the bridges through VLESS servers from the white-list
     * subscriptions; vanilla bridges are not used. Applied at the next connect.
     */
    var whitelistMode: Boolean
        get() = read().optBoolean(WHITELIST, SharedPolicy.WHITELIST)
        set(value) = setOption(WHITELIST, value)

    /** Use only the user's own bridges ([CustomBridges]), never the downloaded ones. */
    var customBridgesOnly: Boolean
        get() = read().optBoolean(CUSTOM_ONLY, SharedPolicy.CUSTOM_ONLY)
        set(value) = setOption(CUSTOM_ONLY, value)

    /** Reject non-Russian UDP instead of sending it outside Tor. */
    var strictUdp: Boolean
        get() = read().optBoolean(STRICT_UDP, SharedPolicy.STRICT_UDP)
        set(value) = setOption(STRICT_UDP, value)

    var strictPrivacy: Boolean
        get() = read().optBoolean(STRICT_PRIVACY, SharedPolicy.STRICT_PRIVACY)
        set(value) = setOption(STRICT_PRIVACY, value)

    var allowDirectResourceBootstrap: Boolean
        get() = read().optBoolean(DIRECT_BOOTSTRAP, SharedPolicy.ALLOW_DIRECT_RESOURCE_BOOTSTRAP)
        set(value) = setOption(DIRECT_BOOTSTRAP, value)

    /** Domains and their subdomains that use the direct route. */
    var directDomains: List<String>
        get() = read().let(::domainsFrom)
        set(value) = setOption(DIRECT_DOMAINS, JSONArray(DirectDomains.normalize(value)))

    /** Keep a single Tor exit per country preference. Applied on connect. */
    var fixedExit: Boolean
        get() = read().optBoolean(FIXED_EXIT, SharedPolicy.FIXED_EXIT)
        set(value) = setOption(FIXED_EXIT, value)

    var exitProbeIntervalMinutes: Int
        get() = read().optInt(EXIT_INTERVAL, 15)
        set(value) {
            require(value in 1..1440)
            setOption(EXIT_INTERVAL, value)
        }

    var exitProbeCount: Int
        get() = read().optInt(EXIT_PROBE_COUNT, 5)
        set(value) {
            require(value in listOf(3, 5, 10))
            setOption(EXIT_PROBE_COUNT, value)
        }

    var exitCountry: String
        get() = read().let(::exitCountryFrom)
        set(value) = setOption(EXIT_COUNTRY, normalizeExitCountry(value))

    /** Allow apps in the tunnel to reach private/local addresses directly. */
    var allowLan: Boolean
        get() = read().optBoolean(ALLOW_LAN, SharedPolicy.ALLOW_LAN)
        set(value) = setOption(ALLOW_LAN, value)

    /** Exclude the system captive-portal login while Android reports a portal. */
    var captivePortalBypass: Boolean
        get() = read().optBoolean(CAPTIVE_PORTAL, SharedPolicy.CAPTIVE_PORTAL)
        set(value) = setOption(CAPTIVE_PORTAL, value)

    /** Prefer downloaded bridge sets that recently completed Tor bootstrap. */
    var adaptiveBridges: Boolean
        get() = read().optBoolean(ADAPTIVE_BRIDGES, SharedPolicy.ADAPTIVE_BRIDGES)
        set(value) = setOption(ADAPTIVE_BRIDGES, value)

    /** Plain HTTP/SOCKS proxy for devices on the hotspot (no setup on them). */
    var lanProxy: Boolean
        get() = read().optBoolean(LAN_PROXY, false)
        set(value) = setOption(LAN_PROXY, value)

    /** The "no battery restrictions" dialog was shown once on connect; subsequent requests are available in Settings. */
    var batteryAsked: Boolean
        get() = read().optBoolean(BATTERY_ASKED, false)
        set(value) = setOption(BATTERY_ASKED, value)

    /** Settings applied only when connecting: anti-DPI and white-list mode, in one read. */
    fun connectTime(): Pair<Boolean, Boolean> =
        read().let { it.optBoolean(ANTI_DPI, SharedPolicy.ANTI_DPI) to it.optBoolean(WHITELIST, SharedPolicy.WHITELIST) }

    /**
     * The hotspot proxy accepts only the hotspot / USB / Bluetooth tethering
     * subnets, not the home Wi-Fi the phone is connected to. On by default.
     */
    var lanProxyHotspotOnly: Boolean
        get() = read().optBoolean(LAN_PROXY_HOTSPOT_ONLY, true)
        set(value) = setOption(LAN_PROXY_HOTSPOT_ONLY, value)

    /** When the VPN last restarted itself after tor stopped (ms), to avoid restart loops. */
    var lastAutoRestart: Long
        get() = read().optLong(LAST_AUTO_RESTART, 0)
        set(value) = setOption(LAST_AUTO_RESTART, value)

    /** Sharing to a computer over the phone's hotspot or USB tethering. */
    var shareEnabled: Boolean
        get() = read().optBoolean(SHARE, false)
        set(value) = setOption(SHARE, value)

    /** Port and Shadowsocks-2022 key of the share entry, generated once. */
    val share: Pair<Int, String>
        get() {
            val json = read()
            return shareFrom(json) ?: edit { shareFrom(it) ?: generateShare(it) }
        }

    fun regenerateShare(): Pair<Int, String> = edit(::generateShare)

    /**
     * Settings used by the core process. Unlike the display-only getters, this
     * read is strict: a damaged file must not silently change routing policy.
     */
    internal data class Snapshot(
        val antiDpi: Boolean,
        val whitelistMode: Boolean,
        val customBridgesOnly: Boolean,
        val strictUdp: Boolean,
        val strictPrivacy: Boolean,
        val allowDirectResourceBootstrap: Boolean,
        val directDomains: List<String>,
        val fixedExit: Boolean,
        val exitCountry: String,
        val allowLan: Boolean,
        val captivePortalBypass: Boolean,
        val adaptiveBridges: Boolean,
        val lanProxy: Boolean,
        val lanProxyHotspotOnly: Boolean,
        val shareEnabled: Boolean,
        val share: Pair<Int, String>?,
    )

    internal fun snapshot(): Snapshot {
        val json = readStrict()
        val shareEnabled = json.optBoolean(SHARE, false)
        val credentials = if (shareEnabled) {
            shareFrom(json) ?: edit { shareFrom(it) ?: generateShare(it) }
        } else {
            null
        }
        return Snapshot(
            antiDpi = json.optBoolean(ANTI_DPI, SharedPolicy.ANTI_DPI),
            whitelistMode = json.optBoolean(WHITELIST, SharedPolicy.WHITELIST),
            customBridgesOnly = json.optBoolean(CUSTOM_ONLY, SharedPolicy.CUSTOM_ONLY),
            strictUdp = json.optBoolean(STRICT_UDP, SharedPolicy.STRICT_UDP),
            strictPrivacy = json.optBoolean(STRICT_PRIVACY, SharedPolicy.STRICT_PRIVACY),
            allowDirectResourceBootstrap = json.optBoolean(DIRECT_BOOTSTRAP, SharedPolicy.ALLOW_DIRECT_RESOURCE_BOOTSTRAP),
            directDomains = domainsFrom(json),
            fixedExit = json.optBoolean(FIXED_EXIT, SharedPolicy.FIXED_EXIT),
            exitCountry = exitCountryFrom(json),
            allowLan = json.optBoolean(ALLOW_LAN, SharedPolicy.ALLOW_LAN),
            captivePortalBypass = json.optBoolean(CAPTIVE_PORTAL, SharedPolicy.CAPTIVE_PORTAL),
            adaptiveBridges = json.optBoolean(ADAPTIVE_BRIDGES, SharedPolicy.ADAPTIVE_BRIDGES),
            lanProxy = json.optBoolean(LAN_PROXY, false),
            lanProxyHotspotOnly = json.optBoolean(LAN_PROXY_HOTSPOT_ONLY, true),
            shareEnabled = shareEnabled,
            share = credentials,
        )
    }

    private fun domainsFrom(json: JSONObject): List<String> {
        if (!json.has(DIRECT_DOMAINS)) return emptyList()
        val array = json.optJSONArray(DIRECT_DOMAINS) ?: invalid(DIRECT_DOMAINS)
        val values = List(array.length()) { array.opt(it) as? String ?: invalid(DIRECT_DOMAINS) }
        return try {
            DirectDomains.normalize(values)
        } catch (_: IllegalArgumentException) {
            invalid(DIRECT_DOMAINS)
        }
    }

    private fun exitCountryFrom(json: JSONObject): String {
        if (!json.has(EXIT_COUNTRY)) return ""
        val value = json.opt(EXIT_COUNTRY) as? String ?: invalid(EXIT_COUNTRY)
        return try {
            normalizeExitCountry(value)
        } catch (_: IllegalArgumentException) {
            invalid(EXIT_COUNTRY)
        }
    }

    private fun shareFrom(json: JSONObject): Pair<Int, String>? =
        if (json.has(SHARE_PORT) && json.has(SHARE_KEY)) json.getInt(SHARE_PORT) to json.getString(SHARE_KEY)
        else null

    private fun generateShare(json: JSONObject): Pair<Int, String> {
        val random = java.security.SecureRandom()
        val port = 20_000 + random.nextInt(30_000)
        val key = android.util.Base64.encodeToString(ByteArray(16).also(random::nextBytes), android.util.Base64.NO_WRAP)
        json.put(SHARE_PORT, port).put(SHARE_KEY, key)
        return port to key
    }

    /** Display fallback; writes and core policy reads use [readStrict]. */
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

    /** Unknown keys stay forward-compatible; every key understood here must have a valid value. */
    private fun validate(json: JSONObject) {
        domainsFrom(json)
        exitCountryFrom(json)
        if (json.has(EXIT_INTERVAL)) {
            val minutes = json.opt(EXIT_INTERVAL)
            if (!isInteger(minutes) || (minutes as Number).toLong() !in 1L..1440L) invalid(EXIT_INTERVAL)
        }
        if (json.has(EXIT_PROBE_COUNT) && json.opt(EXIT_PROBE_COUNT) !in listOf<Any>(3, 5, 10)) {
            invalid(EXIT_PROBE_COUNT)
        }
        for (key in BOOLEAN_KEYS) {
            if (json.has(key) && json.opt(key) !is Boolean) invalid(key)
        }
        if (json.has(LAST_AUTO_RESTART)) {
            val value = json.opt(LAST_AUTO_RESTART)
            if (!isInteger(value) || (value as Number).toLong() < 0) invalid(LAST_AUTO_RESTART)
        }
        if (json.has(SHARE_PORT)) {
            val value = json.opt(SHARE_PORT)
            if (!isInteger(value) || (value as Number).toLong() !in 1..65_535) invalid(SHARE_PORT)
        }
        if (json.has(SHARE_KEY) && (json.opt(SHARE_KEY) as? String).isNullOrBlank()) invalid(SHARE_KEY)
    }

    private fun invalid(key: String): Nothing = throw IOException("invalid $key in ${file.name}")

    private fun setOption(name: String, value: Any) {
        edit { it.put(name, value) }
    }

    private fun <T> edit(change: (JSONObject) -> T): T = synchronized(processLock) {
        val dir = checkNotNull(file.parentFile)
        dir.mkdirs()
        // Keep the lock on a separate file because the JSON file is replaced on every write.
        RandomAccessFile(File(dir, "options.lock"), "rw").use { lockFile ->
            lockFile.channel.lock().use {
                // Never turn an existing damaged file into an empty settings object.
                val json = readStrict()
                val result = change(json)
                val tmp = File(dir, "${file.name}.tmp")
                try {
                    tmp.writeText(json.toString(2))
                    check(tmp.renameTo(file)) { "cannot replace ${file.name}" }
                } finally {
                    tmp.delete()
                }
                result
            }
        }
    }

    private companion object {
        // FileChannel cannot acquire overlapping locks within one process.
        val processLock = Any()
        const val ANTI_DPI = "anti_dpi"
        const val WHITELIST = "whitelist_mode"
        const val SHARE = "share"
        const val CUSTOM_ONLY = "custom_bridges_only"
        const val STRICT_UDP = "strict_udp"
        const val STRICT_PRIVACY = "strict_privacy"
        const val DIRECT_BOOTSTRAP = "allow_direct_resource_bootstrap"
        const val DIRECT_DOMAINS = "direct_domains"
        const val EXIT_INTERVAL = "exit_probe_interval_minutes"
        const val EXIT_PROBE_COUNT = "exit_probe_count"
        const val FIXED_EXIT = "fixed_exit"
        const val EXIT_COUNTRY = "exit_country"
        const val ALLOW_LAN = "allow_lan"
        const val CAPTIVE_PORTAL = "captive_portal"
        const val ADAPTIVE_BRIDGES = "adaptive_bridges"
        const val LAN_PROXY = "lan_proxy"
        const val LAST_AUTO_RESTART = "last_auto_restart"
        const val LAN_PROXY_HOTSPOT_ONLY = "lan_proxy_hotspot_only"
        const val BATTERY_ASKED = "battery_asked"
        const val SHARE_PORT = "share_port"
        const val SHARE_KEY = "share_key"
        val BOOLEAN_KEYS = listOf(
            ANTI_DPI, WHITELIST, SHARE, CUSTOM_ONLY, STRICT_UDP, STRICT_PRIVACY, DIRECT_BOOTSTRAP, ALLOW_LAN,
            FIXED_EXIT, CAPTIVE_PORTAL, ADAPTIVE_BRIDGES, LAN_PROXY, LAN_PROXY_HOTSPOT_ONLY, BATTERY_ASKED,
        )

        fun isInteger(value: Any?): Boolean = value is Byte || value is Short || value is Int || value is Long
    }
}


internal fun normalizeExitCountry(value: String): String {
    val country = value.trim().lowercase(Locale.ROOT)
    require(country.isEmpty() || country in SharedPolicy.EXIT_COUNTRY_CODES) { "Некорректная страна выхода Tor" }
    return country
}
