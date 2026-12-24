package com.magicalane.android.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface

object NetworkUtils {
    /** Return active system DNS servers from Android ConnectivityManager. */
    fun activeDnsServers(context: Context): List<String> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return emptyList()
        val out = mutableListOf<String>()
        val active = cm.activeNetwork
        val lp = active?.let { cm.getLinkProperties(it) }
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

    /** Enumerate non-VPN interfaces for Go `tailscale.com/net/netmon` (bypasses Android netlink SELinux). */
    fun interfacesJson(): String {
        val arr = JSONArray()
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                val name = iface.name ?: continue
                if (name.startsWith("tun")) continue
                val obj = JSONObject()
                obj.put("name", name)
                obj.put("index", iface.index)
                obj.put("mtu", iface.mtu.takeIf { it > 0 } ?: 1500)
                obj.put("up", iface.isUp)
                obj.put("loopback", iface.isLoopback)
                val addrs = JSONArray()
                iface.interfaceAddresses.forEach { ia ->
                    val ip = ia.address?.hostAddress?.substringBefore('%') ?: return@forEach
                    val prefix = ia.networkPrefixLength.toInt().let {
                        if (it > 0) it else if (ia.address is Inet4Address) 32 else 128
                    }
                    addrs.put("$ip/$prefix")
                }
                obj.put("addrs", addrs)
                arr.put(obj)
            }
        }
        return arr.toString()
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
