package com.magicalane.android.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.put
import java.net.Inet4Address
import java.net.NetworkInterface

data class InterfaceSnapshot(
    val name: String,
    val index: Int = 0,
    val mtu: Int = 1500,
    val up: Boolean = true,
    val loopback: Boolean = false,
    val isDefault: Boolean = false,
    val addrs: List<String> = emptyList(),
)

object NetworkUtils {
    private val ignoredPrefixes = listOf("tun", "dummy", "r_rmnet")

    /** Select the best underlying non-VPN internet network. */
    internal fun pickUnderlyingNetwork(
        cm: ConnectivityManager,
        preferredNetwork: Network? = null,
        candidates: Collection<Network>? = null,
    ): Network? {
        val networks = (candidates ?: runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList()))
            .distinct()
            .filter { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@filter false
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            }
        if (networks.isEmpty()) return null
        if (preferredNetwork != null && preferredNetwork in networks) return preferredNetwork
        val active = cm.activeNetwork
        if (active != null && active in networks) return active
        networks.firstOrNull { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        }?.let { return it }
        networks.firstOrNull { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }?.let { return it }
        return networks.first()
    }

    /** Return active system DNS servers from Android ConnectivityManager, preferring non-VPN networks. */
    fun activeDnsServers(context: Context, preferredNetwork: Network? = null): List<String> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return emptyList()
        val out = mutableListOf<String>()
        val target = pickUnderlyingNetwork(cm, preferredNetwork) ?: cm.activeNetwork
        val lp = target?.let { cm.getLinkProperties(it) }
        lp?.dnsServers?.forEach { addr ->
            val host = addr.hostAddress ?: return@forEach
            if (!host.startsWith("198.18.255.")) {
                out.add(host)
            }
        }
        if (out.isEmpty()) {
            out.addAll(listOf("223.5.5.5", "1.1.1.1", "8.8.8.8"))
        }
        return out.distinct()
    }

    /** Invoke each interface provider in its own `runCatching` so one SELinux error cannot abort enumeration. */
    internal fun collectInterfacesSafely(raw: Sequence<() -> InterfaceSnapshot?>): List<InterfaceSnapshot> {
        val out = mutableListOf<InterfaceSnapshot>()
        for (provider in raw) {
            val snap = runCatching { provider() }.getOrNull() ?: continue
            out.add(snap)
        }
        return out
    }

    /** Filter, merge, guarantee loopback, and serialize interface snapshots using kotlinx.serialization. */
    internal fun serializeInterfacesJson(ifaces: List<InterfaceSnapshot>): String {
        val merged = linkedMapOf<String, InterfaceSnapshot>()
        for (raw in ifaces) {
            val name = raw.name.trim()
            if (name.isEmpty()) continue
            if (ignoredPrefixes.any { name.startsWith(it) }) continue
            val cleanAddrs = raw.addrs
                .map { it.trim() }
                .filter { it.isNotEmpty() }
            val existing = merged[name]
            if (existing == null) {
                merged[name] = raw.copy(
                    name = name,
                    mtu = raw.mtu.takeIf { it > 0 } ?: 1500,
                    addrs = cleanAddrs.distinct(),
                )
            } else {
                merged[name] = existing.copy(
                    index = if (existing.index > 0) existing.index else raw.index,
                    mtu = when {
                        existing.mtu > 0 && existing.mtu != 1500 -> existing.mtu
                        raw.mtu > 0 -> raw.mtu
                        else -> existing.mtu
                    },
                    up = existing.up || raw.up,
                    loopback = existing.loopback || raw.loopback,
                    isDefault = existing.isDefault || raw.isDefault,
                    addrs = (existing.addrs + cleanAddrs).distinct(),
                )
            }
        }
        if ("lo" !in merged) {
            merged["lo"] = InterfaceSnapshot(
                name = "lo",
                index = 1,
                mtu = 65536,
                up = true,
                loopback = true,
                isDefault = false,
                addrs = listOf("127.0.0.1/8", "::1/128"),
            )
        }
        return buildJsonArray {
            merged.values.forEach { iface ->
                addJsonObject {
                    put("name", iface.name)
                    put("index", iface.index)
                    put("mtu", iface.mtu)
                    put("up", iface.up)
                    put("loopback", iface.loopback)
                    if (iface.isDefault) {
                        put("default", true)
                    }
                    put("addrs", JsonArray(iface.addrs.map { JsonPrimitive(it) }))
                }
            }
        }.toString()
    }

    private fun readJavaInterface(iface: NetworkInterface, isDefault: Boolean = false): InterfaceSnapshot? {
        val name = runCatching { iface.name }.getOrNull()?.takeIf { it.isNotBlank() } ?: return null
        if (ignoredPrefixes.any { name.startsWith(it) }) return null
        val index = runCatching { iface.index }.getOrDefault(0)
        val mtu = runCatching { iface.mtu }.getOrDefault(1500).takeIf { it > 0 } ?: 1500
        val addrs = runCatching {
            iface.interfaceAddresses.mapNotNull { ia ->
                val ip = ia.address?.hostAddress?.substringBefore('%') ?: return@mapNotNull null
                val prefix = ia.networkPrefixLength.toInt().let {
                    if (it > 0) it else if (ia.address is Inet4Address) 32 else 128
                }
                "$ip/$prefix"
            }
        }.getOrDefault(emptyList())
        val isLoop = runCatching { iface.isLoopback }.getOrDefault(name == "lo")
        val isUp = runCatching { iface.isUp }.getOrDefault(addrs.isNotEmpty())
        return InterfaceSnapshot(
            name = name,
            index = index,
            mtu = mtu,
            up = isUp,
            loopback = isLoop,
            isDefault = isDefault,
            addrs = addrs,
        )
    }

    /** Enumerate non-VPN interfaces for Go `tailscale.com/net/netmon` (bypasses Android netlink SELinux). */
    fun interfacesJson(context: Context? = null, preferredNetwork: Network? = null): String {
        val collected = mutableListOf<InterfaceSnapshot>()

        if (context != null) {
            runCatching {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                    ?: return@runCatching
                val allNets = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
                val nonVpnNets = allNets.filter { net ->
                    val caps = cm.getNetworkCapabilities(net) ?: return@filter false
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                }
                val defaultNet = pickUnderlyingNetwork(cm, preferredNetwork, nonVpnNets)
                val extraRouteIfaces = linkedSetOf<String>()

                for (net in nonVpnNets) {
                    val lp = cm.getLinkProperties(net) ?: continue
                    val ifName = lp.interfaceName?.takeIf { it.isNotBlank() }
                    val isDefault = net == defaultNet
                    if (ifName != null && ignoredPrefixes.none { ifName.startsWith(it) }) {
                        val mtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            lp.mtu.takeIf { it > 0 } ?: 1500
                        } else {
                            1500
                        }
                        val addrs = lp.linkAddresses.mapNotNull { la ->
                            val ip = la.address?.hostAddress?.substringBefore('%') ?: return@mapNotNull null
                            val prefix = la.prefixLength.takeIf { it > 0 }
                                ?: if (la.address is Inet4Address) 32 else 128
                            "$ip/$prefix"
                        }
                        val idx = runCatching { NetworkInterface.getByName(ifName)?.index ?: 0 }.getOrDefault(0)
                        collected.add(
                            InterfaceSnapshot(
                                name = ifName,
                                index = idx,
                                mtu = mtu,
                                up = true,
                                loopback = false,
                                isDefault = isDefault,
                                addrs = addrs,
                            ),
                        )
                    }
                    // Discover stacked/464XLAT interfaces (e.g. v4-rmnet*) via public routes API.
                    lp.routes.mapNotNull { it.`interface` }.forEach { routeIface ->
                        if (routeIface.isNotBlank() &&
                            routeIface != ifName &&
                            ignoredPrefixes.none { routeIface.startsWith(it) }
                        ) {
                            extraRouteIfaces.add(routeIface)
                        }
                    }
                }

                for (routeIface in extraRouteIfaces) {
                    runCatching {
                        val ni = NetworkInterface.getByName(routeIface) ?: return@runCatching
                        readJavaInterface(ni)?.let { collected.add(it) }
                    }
                }
            }
        }

        val javaIfaces = runCatching {
            val en = NetworkInterface.getNetworkInterfaces() ?: return@runCatching emptyList<NetworkInterface>()
            val list = mutableListOf<NetworkInterface>()
            while (en.hasMoreElements()) {
                runCatching { en.nextElement() }.getOrNull()?.let { list.add(it) }
            }
            list
        }.getOrDefault(emptyList())

        collected.addAll(
            collectInterfacesSafely(
                javaIfaces.asSequence().map { iface -> { readJavaInterface(iface) } },
            ),
        )

        return serializeInterfacesJson(collected)
    }

    fun hasValidatedInternet(context: Context): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return "%.1f KB".format(kb)
        val mb = kb / 1024.0
        if (mb < 1024) return "%.1f MB".format(mb)
        return "%.2f GB".format(mb / 1024.0)
    }

    fun formatRate(bytesPerSec: Long): String = "${formatBytes(bytesPerSec.coerceAtLeast(0))}/s"
}
