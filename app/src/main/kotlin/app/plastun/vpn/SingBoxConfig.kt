package app.plastun.vpn

import app.plastun.core.SharedPolicy
import org.json.JSONArray
import org.json.JSONObject

/**
 * Generates the sing-box configuration.
 *
 * Routing, in order:
 *  1. DNS queries from apps are answered by sing-box itself (hijack-dns).
 *  2. Local networks go direct, including for apps explicitly assigned to Tor.
 *  3. Apps explicitly assigned to Tor use it for external destinations, Russian ones too.
 *  4. Russian domains (TLD and geosite lists) and Russian IPs (geoip) go direct.
 *  5. QUIC to everything else is rejected, so apps fall back to TCP via Tor.
 *  6. Other UDP goes direct: Tor cannot carry UDP.
 *  7. Everything else goes to Tor.
 *
 * DNS: Russian names are resolved by a Russian resolver, directly. Every other
 * name gets a fake IP (A/AAAA) or an empty answer (other types); sing-box maps it back to the name and hands the name to
 * Tor, which resolves it at the exit. No foreign name leaves the device in
 * plain DNS.
 */
object SingBoxConfig {

    /** Russian TLDs, including the ASCII forms of the internationalized domains. */
    val RU_DOMAIN_SUFFIXES = SharedPolicy.RU_SUFFIXES

    const val RU_DNS = SharedPolicy.RU_DNS

    const val SHARE_METHOD = "2022-blake3-aes-128-gcm"

    /** Fake addresses handed out for foreign names (IPv4, IPv6). */
    val FAKEIP_RANGES = SharedPolicy.FAKEIP_RANGES

    /** Entry for a computer sharing the phone's connection. */
    data class Share(val port: Int, val key: String)

    /** Port of the plain HTTP/SOCKS proxy for devices on the phone's hotspot. */
    const val LAN_PROXY_PORT = 3128

    /**
     * Networks the LAN proxy accepts: Android's hotspot, USB and Bluetooth
     * tethering, and home Wi-Fi all use 192.168.x.x. Mobile carriers hand out
     * 10.x/100.64.x addresses, so the carrier's other clients are refused.
     */
    val LAN_PROXY_SOURCES = listOf("192.168.0.0/16")

    /** Local SOCKS entry with random credentials (no other app can use it). */
    data class PtProxy(val port: Int, val username: String, val password: String) {
        val url: String get() = "socks5://$username:$password@127.0.0.1:$port"
    }

    data class Params(
        val torSocksSocket: String,
        val geoipRu: String,
        val geositeRu: String,
        val geositeRuInside: String,
        /** Apps that bypass the tunnel entirely; must contain this app. */
        val excludedPackages: List<String>,
        /** Apps whose external traffic goes through tor, Russian sites included; local networks stay direct. */
        val torPackages: List<String> = emptyList(),
        /** Anti-DPI SOCKS entry for lyrebird's bridge connections, or null. */
        val ptProxy: PtProxy? = null,
        /** White-list mode: VLESS outbounds that carry lyrebird's bridge connections. */
        val whitelist: List<JSONObject> = emptyList(),
        /** Shadowsocks-2022 entry for a computer on the hotspot/USB tethering, or null. */
        val share: Share? = null,
        /** Plain HTTP/SOCKS proxy on [LAN_PROXY_PORT] for the hotspot, no setup on the client. */
        val lanProxy: Boolean = false,
        /** Client subnets the LAN proxy accepts; empty = nobody (e.g. hotspot off). */
        val lanProxySources: List<String> = LAN_PROXY_SOURCES,
        val logFile: String,
        val logLevel: String,
        val cacheFile: String,
        /** The physical network has working global IPv6 (see DefaultNetworkMonitor.hasIpv6). */
        val ipv6: Boolean = false,
    )

    fun build(p: Params): String = obj(
        "log" to obj(
            "level" to p.logLevel,
            "output" to p.logFile,
            "timestamp" to true,
        ),
        "dns" to obj(
            "servers" to arr(
                obj("type" to "udp", "tag" to "dns-ru", "server" to RU_DNS),
                obj(
                    "type" to "fakeip", "tag" to "dns-fake",
                    "inet4_range" to FAKEIP_RANGES[0],
                    "inet6_range" to FAKEIP_RANGES[1],
                ),
            ),
            "rules" to arr(
                // Russian names get IPv6 answers only when the physical network has
                // IPv6. Otherwise the browser connects over IPv6 into the tunnel, the
                // direct dial fails after the tunnel already accepted the connection,
                // and the browser sees ERR_CONNECTION_CLOSED instead of using IPv4.
                *(
                    if (p.ipv6) emptyArray()
                    else arrayOf(
                        obj(
                            "domain_suffix" to arr(*RU_DOMAIN_SUFFIXES.toTypedArray()),
                            "query_type" to arr("AAAA"),
                            "action" to "predefined", "rcode" to "NOERROR",
                        ),
                        obj(
                            "rule_set" to arr("geosite-ru", "geosite-ru-inside"),
                            "query_type" to arr("AAAA"),
                            "action" to "predefined", "rcode" to "NOERROR",
                        ),
                    )
                ),
                obj("domain_suffix" to arr(*RU_DOMAIN_SUFFIXES.toTypedArray()), "server" to "dns-ru"),
                obj("rule_set" to arr("geosite-ru", "geosite-ru-inside"), "server" to "dns-ru"),
                obj("query_type" to arr("A", "AAAA"), "server" to "dns-fake"),
                // Other record types (HTTPS, MX, TXT…) for foreign names: empty answer,
                // so those names never reach the Russian resolver.
                obj(
                    "query_type" to arr("A", "AAAA"), "invert" to true,
                    "action" to "predefined", "rcode" to "NOERROR",
                ),
            ),
            // Never reached: every query matches a rule above.
            "final" to "dns-ru",
        ),
        "inbounds" to arr(
            *(
                p.share?.let {
                    arrayOf(
                        obj(
                            "type" to "shadowsocks", "tag" to "share-in",
                            "listen" to "::", "listen_port" to it.port,
                            "method" to SHARE_METHOD, "password" to it.key,
                        ),
                    )
                } ?: emptyArray()
            ),
            *(
                if (!p.lanProxy) emptyArray()
                else arrayOf(
                    obj("type" to "mixed", "tag" to "proxy-in", "listen" to "0.0.0.0", "listen_port" to LAN_PROXY_PORT),
                )
            ),
            *(
                p.ptProxy?.let {
                    arrayOf(
                        obj(
                            "type" to "mixed", "tag" to "pt-in",
                            "listen" to "127.0.0.1", "listen_port" to it.port,
                            "users" to arr(obj("username" to it.username, "password" to it.password)),
                        ),
                    )
                } ?: emptyArray()
            ),
            obj(
                "type" to "tun", "tag" to "tun-in",
                "address" to arr("172.19.0.1/30", "fdfe:dcba:9876::1/126"),
                "mtu" to 9000,
                "auto_route" to true,
                "strict_route" to true,
                // gvisor, not "system"/"mixed": those hand TCP to the kernel through a
                // local socket in this process, and this app is excluded from its own
                // VPN, so the socket's replies leave via Wi-Fi/LTE and no TCP
                // connection ever completes (seen on the emulator test).
                "stack" to "gvisor",
                "exclude_package" to arr(*p.excludedPackages.toTypedArray()),
            ),
        ),
        "outbounds" to arr(
            obj("type" to "tor-unix", "tag" to "tor", "path" to p.torSocksSocket),
            obj("type" to "direct", "tag" to "direct"),
            *p.whitelist.toTypedArray(),
            *(
                if (p.whitelist.isEmpty()) emptyArray()
                else arrayOf(
                    obj(
                        "type" to "urltest", "tag" to "wl",
                        "outbounds" to arr(*p.whitelist.map { it.getString("tag") }.toTypedArray()),
                        "url" to "https://www.gstatic.com/generate_204",
                        "interval" to "5m",
                        "tolerance" to 100,
                    ),
                )
            ),
        ),
        "route" to obj(
            "rule_set" to arr(
                localRuleSet("geoip-ru", p.geoipRu),
                localRuleSet("geosite-ru", p.geositeRu),
                localRuleSet("geosite-ru-inside", p.geositeRuInside),
            ),
            "rules" to arr(
                // The computer entry accepts only local networks (hotspot, USB).
                *(
                    if (p.share == null) emptyArray()
                    else arrayOf(obj("inbound" to arr("share-in"), "source_ip_is_private" to false, "action" to "reject"))
                ),
                // The LAN proxy has no password: only clients from the allowed subnets.
                *(
                    when {
                        !p.lanProxy -> emptyArray()
                        p.lanProxySources.isEmpty() -> arrayOf(obj("inbound" to arr("proxy-in"), "action" to "reject"))
                        else -> arrayOf(
                            obj(
                                "type" to "logical", "mode" to "and",
                                "rules" to arr(
                                    obj("inbound" to arr("proxy-in")),
                                    obj("source_ip_cidr" to arr(*p.lanProxySources.toTypedArray()), "invert" to true),
                                ),
                                "action" to "reject",
                            ),
                        )
                    }
                ),
                *(
                    // Anti-DPI: bridge connections from lyrebird go straight out, with
                    // the TLS ClientHello split into fragments.
                    when {
                        p.ptProxy == null -> emptyArray()
                        // White lists: bridges are reached through the VLESS servers.
                        p.whitelist.isNotEmpty() -> arrayOf(obj("inbound" to arr("pt-in"), "outbound" to "wl"))
                        else -> arrayOf(
                            obj("inbound" to arr("pt-in"), "action" to "sniff"),
                            obj("inbound" to arr("pt-in"), "action" to "route", "outbound" to "direct", "tls_fragment" to true),
                        )
                    }
                ),
                obj("action" to "sniff"),
                obj("protocol" to "dns", "action" to "hijack-dns"),
                obj("ip_is_private" to true, "outbound" to "direct"),
                // Per-app choice "always through tor" comes before the Russian rules.
                *(
                    if (p.torPackages.isEmpty()) emptyArray()
                    else arrayOf(obj("package_name" to arr(*p.torPackages.toTypedArray()), "outbound" to "tor"))
                ),
                obj("domain_suffix" to arr(*RU_DOMAIN_SUFFIXES.toTypedArray()), "outbound" to "direct"),
                obj("rule_set" to arr("geosite-ru", "geosite-ru-inside", "geoip-ru"), "outbound" to "direct"),
                obj("network" to "udp", "port" to 443, "action" to "reject"),
                obj("network" to "udp", "outbound" to "direct"),
            ),
            "final" to "tor",
            "auto_detect_interface" to true,
            "default_domain_resolver" to "dns-ru",
        ),
        "experimental" to obj(
            "cache_file" to obj(
                "enabled" to true,
                "path" to p.cacheFile,
                "store_fakeip" to true,
            ),
        ),
    ).toString(2)

    private fun localRuleSet(tag: String, path: String) = obj(
        "type" to "local", "tag" to tag, "format" to "binary", "path" to path,
    )

    private fun obj(vararg pairs: Pair<String, Any>): JSONObject =
        JSONObject().apply { pairs.forEach { (k, v) -> put(k, v) } }

    private fun arr(vararg items: Any): JSONArray = JSONArray().apply { items.forEach { put(it) } }
}
