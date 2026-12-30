package app.plastun.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.net.NetworkRequest
import android.os.Build
import android.os.HandlerThread
import android.system.Os
import app.plastun.core.libbox.InterfaceUpdateListener
import app.plastun.core.libbox.Libbox
import app.plastun.core.libbox.NetworkInterfaceIterator
import java.net.InetAddress
import java.net.NetworkInterface
import app.plastun.core.libbox.NetworkInterface as BoxInterface

/**
 * Follows the device's physical default network for sing-box, so its direct
 * connections and tor's bridge connections are bound to the right interface
 * when Wi-Fi and mobile data switch. This app is excluded from its own VPN,
 * so the default network seen here is never the tunnel.
 */
class DefaultNetworkMonitor(
    context: Context,
    private val log: (String) -> Unit,
    private val onNetworkChanged: (Network?) -> Unit,
) {
    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val thread = HandlerThread("network-monitor").apply { start() }
    private val handler = Handler(thread.looper)

    @Volatile
    var currentNetwork: Network? = null
        private set

    @Volatile
    private var listener: InterfaceUpdateListener? = null

    /** Set once the first network state has been published. */
    val firstPublish = kotlinx.coroutines.CompletableDeferred<Unit>()

    /** The current physical network has a global IPv6 address and an IPv6 default route. */
    @Volatile
    var hasIpv6: Boolean = false
        private set

    @Volatile
    var networkType: String? = null
        private set

    /** Android currently requires the user to log in to this network. */
    @Volatile
    var captivePortal: Boolean = false
        private set

    private var registered = false

    /**
     * What was last published. onCapabilitiesChanged fires on every signal
     * strength change; an unchanged network is not published again.
     */
    private var published: String? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // Never follow a VPN (our own tun0 included): direct sockets bound to
            // it would loop back into the tunnel, and Android would be told the
            // VPN runs on top of itself.
            if (cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) return
            currentNetwork = network
            publish()
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (network == currentNetwork) publish()
        }

        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            if (network == currentNetwork) publish()
        }

        override fun onLost(network: Network) {
            if (network == currentNetwork) {
                currentNetwork = null
                publish()
            }
        }
    }

    fun start() {
        if (registered) return
        // The best physical network with internet, never a VPN.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        if (Build.VERSION.SDK_INT >= 31) {
            cm.registerBestMatchingNetworkCallback(request, callback, handler)
        } else {
            cm.requestNetwork(request, callback, handler)
        }
        registered = true
    }

    fun stop() {
        listener = null
        if (registered) runCatching { cm.unregisterNetworkCallback(callback) }
        registered = false
        thread.quitSafely()
    }

    fun setListener(l: InterfaceUpdateListener?) {
        listener = l
        if (l != null) handler.post { publish(force = true) }
    }

    private fun publish(force: Boolean = false) {
        val network = currentNetwork
        val lp = network?.let { cm.getLinkProperties(it) }
        val caps = network?.let { cm.getNetworkCapabilities(it) }
        val ipv6 = lp?.let(::globalIpv6) ?: false
        val metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        val captive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val type = when {
            caps == null -> null
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val key = "$network|${lp?.interfaceName}|$ipv6|$metered|$captive|$type"
        if (!force && key == published) return
        published = key
        hasIpv6 = ipv6
        networkType = type
        captivePortal = captive
        firstPublish.complete(Unit)
        onNetworkChanged(network)
        val l = listener ?: return
        if (network == null) {
            log("default network: none")
            l.updateDefaultInterface("", -1, false, false)
            return
        }
        val name = lp?.interfaceName
        if (name == null) {
            log("default network $network: no interface name")
            published = null // try again on the next callback
            return
        }
        // The interface can appear in the kernel slightly after the callback.
        var index = 0
        for (attempt in 0 until 10) {
            index = indexOf(name)
            if (index > 0) break
            Thread.sleep(100)
        }
        if (index <= 0) {
            log("default network $name: interface index not found")
            published = null // try again on the next callback
            return
        }
        log("default network: $name (index $index${if (metered) ", metered" else ""}, ipv6 $hasIpv6) transport=$type")
        l.updateDefaultInterface(name, index, metered, false)
    }

    /** All non-VPN interfaces, in the form libbox expects. */
    @Suppress("DEPRECATION")
    fun interfaces(): NetworkInterfaceIterator {
        val result = ArrayList<BoxInterface>()
        for (network in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(network) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            val lp = cm.getLinkProperties(network) ?: continue
            val name = lp.interfaceName ?: continue
            val index = indexOf(name)
            if (index <= 0) continue
            // java.net.NetworkInterface can be unavailable to apps on newer Android;
            // everything needed comes from LinkProperties and if_nametoindex.
            val ni = runCatching { NetworkInterface.getByName(name) }.getOrNull()
            result += BoxInterface().apply {
                setIndex(index)
                val lpMtu = if (android.os.Build.VERSION.SDK_INT >= 29) lp.mtu else 0
                setMTU(lpMtu.takeIf { it > 0 } ?: runCatching { ni?.mtu }.getOrNull() ?: 1500)
                setName(name)
                setAddresses(StringListIterator(lp.linkAddresses.map { "${it.address.plain()}/${it.prefixLength}" }))
                setFlags(if (ni != null) flags(ni) else IFF_UP or IFF_RUNNING or IFF_BROADCAST or IFF_MULTICAST)
                setType(
                    when {
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                        else -> Libbox.InterfaceTypeOther
                    },
                )
                setDNSServer(StringListIterator(lp.dnsServers.map { it.plain() }))
                setGateway(
                    StringListIterator(
                        lp.routes.filter { it.isDefaultRoute && it.gateway != null }.map { it.gateway!!.plain() },
                    ),
                )
                setMetered(!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
            }
        }
        return InterfaceListIterator(result)
    }

    private fun globalIpv6(lp: LinkProperties): Boolean {
        val address = lp.linkAddresses.any { la ->
            val a = la.address
            a is java.net.Inet6Address && !a.isLinkLocalAddress && !a.isLoopbackAddress &&
                // fc00::/7 (unique local) does not reach the internet
                (a.address[0].toInt() and 0xfe) != 0xfc
        }
        val route = lp.routes.any { it.isDefaultRoute && it.destination.address is java.net.Inet6Address }
        return address && route
    }

    private fun indexOf(name: String): Int = runCatching { Os.if_nametoindex(name) }.getOrDefault(0)

    private fun flags(ni: NetworkInterface): Int {
        var f = 0
        runCatching {
            if (ni.isUp) f = f or IFF_UP or IFF_RUNNING
            if (ni.isLoopback) f = f or IFF_LOOPBACK
            if (ni.isPointToPoint) f = f or IFF_POINTOPOINT
            if (ni.supportsMulticast()) f = f or IFF_MULTICAST
            if (!ni.isPointToPoint && !ni.isLoopback) f = f or IFF_BROADCAST
        }
        return f
    }

    private companion object {
        // Linux interface flags (net/if.h).
        const val IFF_UP = 0x1
        const val IFF_BROADCAST = 0x2
        const val IFF_LOOPBACK = 0x8
        const val IFF_POINTOPOINT = 0x10
        const val IFF_RUNNING = 0x40
        const val IFF_MULTICAST = 0x1000

        /** Address without an IPv6 scope suffix ("fe80::1%wlan0"), which Go cannot parse as a prefix. */
        fun InetAddress.plain(): String = hostAddress!!.substringBefore('%')
    }
}
