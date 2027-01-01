package com.magicalane.android.core

import kotlinx.serialization.Serializable

@Serializable
data class ValidateServer(
    val name: String = "",
    val host: String = "",
    val port: Int = 4433,
    val protocol: String = "quic",
    val caPath: String? = null,
    val hasCaPem: Boolean = false,
    val caMissing: Boolean = false,
)

@Serializable
data class ValidateGroup(
    val name: String = "",
    val gtype: String = "",
    val members: List<String> = emptyList(),
)

@Serializable
data class ValidateTailscale(
    val enabled: Boolean? = null,
    val controlUrl: String? = null,
    val authKey: String? = null,
    val hostname: String? = null,
    val magicDns: Boolean? = null,
    val acceptSubnets: Boolean? = null,
    val proxyFallback: Boolean? = null,
)

@Serializable
data class ValidateResponse(
    val ok: Boolean = false,
    val error: String? = null,
    val servers: List<ValidateServer> = emptyList(),
    val groups: List<ValidateGroup> = emptyList(),
    val rulesCount: Int = 0,
    val dnsMode: String = "fakeip",
    val mode: String = "off",
    val socks5Port: Int = 1080,
    val warnings: List<String> = emptyList(),
    val tailscale: ValidateTailscale? = null,
)

@Serializable
data class UnpackResponse(
    val ok: Boolean = false,
    val error: String? = null,
    val name: String = "",
    val toml: String = "",
    val certsWritten: List<String> = emptyList(),
    val filesWritten: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
)

@Serializable
data class StartResponse(
    val ok: Boolean = false,
    val error: String? = null,
    val socksPort: Int = 0,
    val socksUser: String = "",
    val socksPass: String = "",
    val serverIps: List<String> = emptyList(),
)

@Serializable
data class ServerSnapshot(
    val name: String = "",
    val protocol: String = "quic",
    val alive: Boolean = true,
    val latency_ms: Long? = null,
    val consecutive_failures: Int = 0,
)

@Serializable
data class GroupSnapshot(
    val name: String = "",
    val gtype: String = "",
    val members: List<String> = emptyList(),
    val chosen: String? = null,
)

@Serializable
data class PoolSnapshot(
    val default: String = "default",
    val servers: List<ServerSnapshot> = emptyList(),
    val groups: List<GroupSnapshot> = emptyList(),
)

@Serializable
data class CoreStats(
    val running: Boolean = false,
    val mode: String = "stopped",
    val txBytes: Long = 0,
    val rxBytes: Long = 0,
    val activeRelays: Int = 0,
    val uptimeSecs: Long = 0,
    val socksPort: Int = 0,
    val lastError: String? = null,
    val pool: PoolSnapshot? = null,
)

@Serializable
data class SelfTestResponse(
    val ok: Boolean = false,
    val statusCode: Int? = null,
    val latencyMs: Long = 0,
    val bodySnippet: String? = null,
    val error: String? = null,
)

@Serializable
data class Profile(
    val id: String,
    val name: String,
    val toml: String,
    val sourceUrl: String? = null,
    val authHeader: String? = null,
    val etag: String? = null,
    val syncViaProxy: Boolean = false,
    val lastSyncedAt: Long? = null,
    val lastSyncError: String? = null,
    val updatedAt: Long = System.currentTimeMillis(),
    val dataDir: String,
)

@Serializable
data class CaCertificate(
    val id: String,
    val name: String,
    val filePath: String,
    val addedAt: Long = System.currentTimeMillis(),
)

@Serializable
data class TailscalePeer(
    val id: String = "",
    val hostName: String = "",
    val dnsName: String = "",
    val ips: List<String> = emptyList(),
    val online: Boolean = false,
    val os: String = "",
    val subnets: List<String> = emptyList(),
    val rxBytes: Long = 0,
    val txBytes: Long = 0,
)

@Serializable
data class TailscaleStatus(
    val backendState: String = "Stopped",
    val running: Boolean = false,
    val authUrl: String = "",
    val selfHostName: String = "",
    val selfDnsName: String = "",
    val selfIps: List<String> = emptyList(),
    val magicDnsSuffix: String = "",
    val tailnetName: String = "",
    val acceptedSubnets: List<String> = emptyList(),
    val health: List<String> = emptyList(),
    val peers: List<TailscalePeer> = emptyList(),
    val socksPort: Int = 0,
    val udpPort: Int = 0,
    val dnsPort: Int = 0,
    val bridgeToken: String = "",
    val error: String? = null,
)

@Serializable
data class TailscaleStartResponse(
    val ok: Boolean = false,
    val socksPort: Int = 0,
    val udpPort: Int = 0,
    val dnsPort: Int = 0,
    val bridgeToken: String = "",
    val error: String? = null,
)

@Serializable
data class TailscalePingResponse(
    val ok: Boolean = false,
    val latencyMs: Long = 0,
    val peerRelay: String = "",
    val error: String? = null,
)

enum class ConnectionMode(val id: String, val label: String) {
    VPN("vpn", "VPN"),
    LOCAL_PROXY("proxy", "Local Proxy"),
}

enum class RoutingOverride(val code: Int, val label: String) {
    RULES(0, "Rules"),
    GLOBAL(1, "Global"),
    DIRECT(2, "Direct"),
}

enum class AppProxyMode(val id: String, val label: String) {
    BLOCKLIST("blocklist", "Bypass Selected"),
    ALLOWLIST("allowlist", "Only Selected"),
}

enum class ThemeMode(val id: String, val label: String) {
    SYSTEM("system", "System"),
    LIGHT("light", "Light"),
    DARK("dark", "Dark"),
}
