package app.plastun.vpn

import app.plastun.core.libbox.NetworkInterface as BoxInterface
import app.plastun.core.libbox.NetworkInterfaceIterator
import app.plastun.core.libbox.RoutePrefix
import app.plastun.core.libbox.RoutePrefixIterator
import app.plastun.core.libbox.StringIterator

internal class StringListIterator(private val items: List<String>) : StringIterator {
    private var i = 0
    override fun hasNext() = i < items.size
    override fun len() = items.size
    override fun next(): String = items[i++]
}

internal class InterfaceListIterator(private val items: List<BoxInterface>) : NetworkInterfaceIterator {
    private var i = 0
    override fun hasNext() = i < items.size
    override fun next(): BoxInterface = items[i++]
}

internal fun StringIterator?.toList(): List<String> {
    if (this == null) return emptyList()
    val out = ArrayList<String>()
    while (hasNext()) out += next()
    return out
}

internal fun RoutePrefixIterator?.toList(): List<RoutePrefix> {
    if (this == null) return emptyList()
    val out = ArrayList<RoutePrefix>()
    while (hasNext()) out += next()
    return out
}
