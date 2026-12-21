package app.plastun.vpn

import app.plastun.core.SharedPolicy
import org.json.JSONArray
import org.json.JSONObject

/**
 * Generates the sing-box configuration.
 *
 * Routing, in order:
 *  1. Apps assigned to BLOCK are rejected before DNS hijacking.
 *  2. DNS queries from apps are answered by sing-box itself (hijack-dns).
 *  3. Local networks go direct or are rejected, according to allowLan.
 *  4. Apps explicitly assigned to Tor use it for external TCP, Russian ones too; their UDP is rejected.
 *  5. Custom direct domains, Russian domains (TLD and geosite lists) and Russian IPs (geoip) go direct.
 *  6. QUIC to everything else is rejected, so apps fall back to TCP via Tor.
 *  7. Other UDP goes direct or is rejected, according to strictUdp.
 *  8. Everything else goes to Tor.
 *
 * Russian names normally use the direct resolver. Custom domains keep their
 * names through FakeIP so even protocols without a hostname can be routed.
 * The direct route resolves them locally, while Tor resolves tunneled names.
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
        /** Apps whose external TCP goes through tor, Russian sites included; UDP is rejected. */
        val torPackages: List<String> = emptyList(),
        /** Apps whose traffic and DNS are rejected. */
        val blockedPackages: List<String> = emptyList(),
        /** Reject non-Russian UDP instead of sending it outside Tor. */
        val strictUdp: Boolean = SharedPolicy.STRICT_UDP,
        val strictPrivacy: Boolean = false,
        val directDomains: List<String> = emptyList(),
        /** Whether private/local addresses may bypass Tor. */
        val allowLan: Boolean = SharedPolicy.ALLOW_LAN,
        /** Anti-DPI SOCKS entry for lyrebird's bridge connections, or null. */
        val ptProxy: PtProxy? = null,
        /** White-list mode: VLESS outbounds that carry lyrebird's bridge connections. */
        val whitelist: List<JSONObject> = emptyList(),
        val whitelistFeed: String? = null,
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

    private fun customDomainDnsRules(p: Params): Array<JSONObject> {
        if (p.directDomains.isEmpty()) return emptyArray()
        val domains = JSONArray(p.directDomains)
        return buildList {
            if (!p.ipv6) add(obj(
                "domain_suffix" to domains, "query_type" to arr("AAAA"),
                "action" to "predefined", "rcode" to "NOERROR",
            ))
            add(obj("domain_suffix" to domains, "query_type" to arr("A", "AAAA"), "server" to "dns-fake"))
            add(obj("domain_suffix" to domains, "action" to "predefined", "rcode" to "NOERROR"))
        }.toTypedArray()
    }

    private fun customDomainRouteRules(p: Params): Array<JSONObject> {
        if (p.directDomains.isEmpty()) return emptyArray()
        val domains = JSONArray(p.directDomains)
        return buildList {
            add(obj(
                "domain_suffix" to domains, "action" to "resolve",
                "server" to "dns-ru", "strategy" to if (p.ipv6) "prefer_ipv4" else "ipv4_only",
            ))
            // Hostnames can resolve to private IPs after the initial LAN check.
            if (!p.allowLan) add(obj(
                "type" to "logical", "mode" to "and",
                "rules" to arr(obj("domain_suffix" to domains), obj("ip_is_private" to true)),
                "action" to "reject",
            ))
            add(obj("domain_suffix" to domains, "outbound" to "direct"))
        }.toTypedArray()
    }

    fun build(p: Params): String = obj(
        "log" to obj(
            "level" to p.logLevel,
            "output" to p.logFile,
            "timestamp" to true,
        ),
        "dns" to obj(
            "servers" to arr(
                obj("type" to "udp", "tag" to "dns-ru", "server" to RU_DNS),
                *(if (p.strictPrivacy) arrayOf(
                    obj("type" to "https", "tag" to "dns-tor", "server" to "1.1.1.1", "detour" to "tor"),
                ) else emptyArray()),
                obj(
                    "type" to "fakeip", "tag" to "dns-fake",
                    "inet4_range" to FAKEIP_RANGES[0],
                    "inet6_range" to FAKEIP_RANGES[1],
                ),
            ),
            "rules" to if (p.strictPrivacy) arr(
                *customDomainDnsRules(p),
                obj("query_type" to arr("A", "AAAA"), "server" to "dns-fake"),
                obj("server" to "dns-tor"),
            ) else arr(
                *customDomainDnsRules(p),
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
            "final" to if (p.strictPrivacy) "dns-tor" else "dns-ru",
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
            obj("type" to "tor-unix", "tag" to "tor", "path" to p.torSocksSocket,
                "route_file" to p.torSocksSocket + ".route"),
            obj("type" to "direct", "tag" to "direct"),
            *p.whitelist.toTypedArray(),
            *(
                if (p.whitelist.isEmpty()) emptyArray()
                else arrayOf(
                    obj(
                        "type" to "urltest", "tag" to if (p.whitelistFeed != null) "wl-bootstrap" else "wl",
                        "outbounds" to arr(*p.whitelist.map { it.getString("tag") }.toTypedArray()),
                        "url" to "https://www.gstatic.com/generate_204",
                        "interval" to "5m",
                        "tolerance" to 100,
                    ),
                )
            ),
            *(p.whitelistFeed?.let { file ->
                arrayOf(obj("type" to "plastun-bridge-pool", "tag" to "wl",
                    "path" to file, "fallback" to "wl-bootstrap"))
            } ?: emptyArray()),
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
                // BLOCK precedes DNS hijacking: a blocked app must not even resolve names.
                *(
                    if (p.blockedPackages.isEmpty()) emptyArray()
                    else arrayOf(obj("package_name" to arr(*p.blockedPackages.toTypedArray()), "action" to "reject"))
                ),
                obj("action" to "sniff"),
                obj("protocol" to "dns", "action" to "hijack-dns"),
                *(if (p.strictPrivacy) arrayOf(
                    obj("network" to "udp", "action" to "reject"),
                    *customDomainRouteRules(p.copy(allowLan = false)),
                    obj("ip_cidr" to arr(*FAKEIP_RANGES.toTypedArray()), "outbound" to "tor"),
                    obj("ip_is_private" to true, "action" to "reject"),
                ) else normalRoutes(p)),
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

    private fun normalRoutes(p: Params): Array<JSONObject> = arrayOf(
        // The fake IPv6 range is inside fc00::/7: it is not a LAN destination.
        *(
            if (p.allowLan) emptyArray()
            else arrayOf(obj("ip_cidr" to arr(*FAKEIP_RANGES.toTypedArray()), "outbound" to "tor"))
        ),
        if (p.allowLan) obj("ip_is_private" to true, "outbound" to "direct")
        else obj("ip_is_private" to true, "action" to "reject"),
        // Per-app choice "always through tor" comes before the Russian rules.
        // Tor cannot carry UDP, so do not leak it directly for these apps.
        *(
            if (p.torPackages.isEmpty()) emptyArray()
            else arrayOf(
                obj("package_name" to arr(*p.torPackages.toTypedArray()), "network" to "udp", "action" to "reject"),
                obj("package_name" to arr(*p.torPackages.toTypedArray()), "outbound" to "tor"),
            )
        ),
        *customDomainRouteRules(p),
        obj("domain_suffix" to arr(*RU_DOMAIN_SUFFIXES.toTypedArray()), "outbound" to "direct"),
        obj("rule_set" to arr("geosite-ru", "geosite-ru-inside", "geoip-ru"), "outbound" to "direct"),
        obj("network" to "udp", "port" to 443, "action" to "reject"),
        if (p.strictUdp) obj("network" to "udp", "action" to "reject")
        else obj("network" to "udp", "outbound" to "direct"),
    )

    private fun localRuleSet(tag: String, path: String) = obj(
        "type" to "local", "tag" to tag, "format" to "binary", "path" to path,
    )

    private fun obj(vararg pairs: Pair<String, Any>): JSONObject =
        JSONObject().apply { pairs.forEach { (k, v) -> put(k, v) } }

    private fun arr(vararg items: Any): JSONArray = JSONArray().apply { items.forEach { put(it) } }
}
