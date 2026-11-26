package app.plastun.core

import java.net.Inet4Address
import java.net.NetworkInterface

/** The phone's hotspot, USB and Bluetooth tethering interfaces. */
object Tethering {
    private val NAMES = Regex("^(ap|swlan|softap|rndis|ncm|usb|bt-pan|wlan[1-9])")

    data class Address(val interfaceName: String, val ip: String, val prefix: Int) {
        /** The subnet, e.g. "192.168.43.0/24". */
        val subnet: String get() = subnetOf(ip, prefix)
    }

    fun addresses(): List<Address> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && NAMES.containsMatchIn(it.name) }
            .flatMap { ni ->
                ni.interfaceAddresses.mapNotNull { ia ->
                    val a = ia.address as? Inet4Address ?: return@mapNotNull null
                    Address(ni.name, a.hostAddress ?: return@mapNotNull null, ia.networkPrefixLength.toInt())
                }
            }
    }.getOrDefault(emptyList())

    fun subnetOf(ip: String, prefix: Int): String {
        val b = ip.split('.').map { it.toInt() }
        val value = (b[0] shl 24) or (b[1] shl 16) or (b[2] shl 8) or b[3]
        val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
        val n = value and mask
        return "${n ushr 24 and 255}.${n ushr 16 and 255}.${n ushr 8 and 255}.${n and 255}/$prefix"
    }
}
