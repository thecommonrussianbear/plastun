package app.plastun.vpn

import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import app.plastun.core.libbox.BridgeOptions
import app.plastun.core.libbox.BridgeSession
import app.plastun.core.libbox.ConnectionOwner
import app.plastun.core.libbox.InterfaceUpdateListener
import app.plastun.core.libbox.LocalDNSTransport
import app.plastun.core.libbox.NeighborUpdateListener
import app.plastun.core.libbox.NetworkInterfaceIterator
import app.plastun.core.libbox.Notification
import app.plastun.core.libbox.PlatformInterface
import app.plastun.core.libbox.PlatformUser
import app.plastun.core.libbox.ShellSession
import app.plastun.core.libbox.StringIterator
import app.plastun.core.libbox.TunOptions
import app.plastun.core.libbox.WIFIState
import java.net.InetSocketAddress

/** What sing-box needs from Android: the TUN device, socket protection and network state. */
class CorePlatform(
    private val service: VpnService,
    private val monitor: DefaultNetworkMonitor,
    private val log: (String) -> Unit,
) : PlatformInterface {

    private var tun: ParcelFileDescriptor? = null

    fun closeTun() {
        val previous = tun ?: return
        tun = null
        runCatching { previous.close() }.onFailure { log("tun: close failed: $it") }
    }

    override fun openTun(options: TunOptions): Int {
        check(VpnService.prepare(service) == null) { "нет разрешения на VPN" }
        val builder = service.Builder()
            .setSession("Plastun")
            .setMtu(options.getMTU())
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)

        val inet4 = options.getInet4Address().toList()
        val inet6 = options.getInet6Address().toList()
        inet4.forEach { builder.addAddress(it.address(), it.prefix()) }
        inet6.forEach { builder.addAddress(it.address(), it.prefix()) }

        if (options.getAutoRoute()) {
            options.getDNSServerAddress().toList().forEach { builder.addDnsServer(it) }
            // Route ranges already have excluded addresses cut out.
            val routes4 = options.getInet4RouteRange().toList()
            val routes6 = options.getInet6RouteRange().toList()
            if (routes4.isNotEmpty()) routes4.forEach { builder.addRoute(it.address(), it.prefix()) }
            else if (inet4.isNotEmpty()) builder.addRoute("0.0.0.0", 0)
            if (routes6.isNotEmpty()) routes6.forEach { builder.addRoute(it.address(), it.prefix()) }
            else if (inet6.isNotEmpty()) builder.addRoute("::", 0)

            val include = options.getIncludePackage().toList()
            if (include.isNotEmpty()) {
                include.forEach { pkg ->
                    runCatching { builder.addAllowedApplication(pkg) }
                        .onSuccess { log("tun: $pkg enters the VPN") }
                        .onFailure { log("tun: cannot include $pkg: $it") }
                }
            } else {
                // Plastun itself (tor, lyrebird, sing-box's direct sockets) must stay
                // outside the tunnel, whatever the config says.
                val exclude = (options.getExcludePackage().toList() + service.packageName).distinct()
                exclude.forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                        .onSuccess { log("tun: $pkg bypasses the VPN") }
                        .onFailure { log("tun: cannot exclude $pkg: $it") }
                }
            }
        }
        monitor.currentNetwork?.let { builder.setUnderlyingNetworks(arrayOf(it)) }

        val pfd = builder.establish() ?: error("VPN не запустился: разрешение отозвано или занято другим VPN")
        // libbox duplicates the returned fd. Close our previous fd only after establish succeeds.
        closeTun()
        tun = pfd
        log("tun: up, ${inet4.size + inet6.size} addresses, underlying ${monitor.currentNetwork ?: "default"}")
        return pfd.fd
    }

    override fun usePlatformAutoDetectInterfaceControl() = true

    /** Keeps sing-box's own sockets (direct traffic, DNS) out of the tunnel. */
    override fun autoDetectInterfaceControl(fd: Int) {
        check(service.protect(fd)) { "protect($fd) failed" }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) = monitor.setListener(listener)
    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) = monitor.setListener(null)
    override fun getInterfaces(): NetworkInterfaceIterator = monitor.interfaces()

    override fun findConnectionOwner(
        ipProtocol: Int, sourceAddress: String, sourcePort: Int,
        destinationAddress: String, destinationPort: Int,
    ): ConnectionOwner {
        if (Build.VERSION.SDK_INT < 29) throw UnsupportedOperationException("Android 10+")
        val cm = service.getSystemService(ConnectivityManager::class.java)
        val protocol = if (ipProtocol == OsConstants.IPPROTO_UDP) OsConstants.IPPROTO_UDP else OsConstants.IPPROTO_TCP
        val uid = cm.getConnectionOwnerUid(
            protocol,
            InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        )
        check(uid >= 0) { "owner not found" }
        val packages = service.packageManager.getPackagesForUid(uid)?.toList().orEmpty()
        return ConnectionOwner().apply {
            setUserId(uid)
            setUserName(packages.firstOrNull().orEmpty())
            setAndroidPackageNames(StringListIterator(packages))
        }
    }

    override fun localDNSTransport(): LocalDNSTransport? = null
    override fun underNetworkExtension() = false
    override fun includeAllNetworks() = false
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() {}
    override fun registerMyInterface(name: String) {}
    override fun sendNotification(notification: Notification) {}
    override fun cancelNotification(identifier: String, typeID: Int) {}
    override fun startNeighborMonitor(listener: NeighborUpdateListener) {}
    override fun closeNeighborMonitor(listener: NeighborUpdateListener) {}
    override fun usePlatformShell() = false
    override fun checkPlatformShell() = throw UnsupportedOperationException()
    override fun openShellSession(
        user: PlatformUser, command: String, environ: StringIterator, term: String, rows: Int, cols: Int,
    ): ShellSession = throw UnsupportedOperationException()
    override fun lookupUser(username: String): PlatformUser = throw UnsupportedOperationException()
    override fun lookupSFTPServer(): String = throw UnsupportedOperationException()
    override fun readSystemSSHHostKey(): String = throw UnsupportedOperationException()
    override fun tailscaleHostname() = ""
    override fun usePlatformBridge() = false
    override fun createBridge(options: BridgeOptions): BridgeSession = throw UnsupportedOperationException()
}
