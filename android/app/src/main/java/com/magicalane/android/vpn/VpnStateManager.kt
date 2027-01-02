package com.magicalane.android.vpn

import android.content.Context
import android.content.Intent
import com.magicalane.android.core.ConnectionMode
import com.magicalane.android.core.CoreStats
import com.magicalane.android.core.NativeCore
import com.magicalane.android.core.RoutingOverride
import com.magicalane.android.core.TailscaleStatus
import com.magicalane.android.tailscale.TailscaleBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString

enum class TunnelPhase {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    STOPPING,
    ERROR,
}

data class TailscaleLaunchConfig(
    val hostname: String,
    val controlUrl: String,
    val acceptSubnets: Boolean,
)

internal fun isTailscaleLoginError(status: TailscaleStatus): Boolean =
    !status.running && status.health.any {
        it.contains("login error", ignoreCase = true) ||
            it.contains("logged out", ignoreCase = true)
    }

internal fun shouldKeepExistingTailscale(
    status: TailscaleStatus,
    activeConfig: TailscaleLaunchConfig?,
    desiredConfig: TailscaleLaunchConfig,
): Boolean =
    status.socksPort != 0 &&
        !isTailscaleLoginError(status) &&
        activeConfig == desiredConfig &&
        (status.running || status.backendState == "Starting" || status.backendState == "NoState")

data class RuntimeState(
    val phase: TunnelPhase = TunnelPhase.DISCONNECTED,
    val mode: ConnectionMode = ConnectionMode.VPN,
    val activeProfileId: String? = null,
    val activeProfileName: String = "",
    val error: String? = null,
    val stats: CoreStats = CoreStats(),
    val txSpeedBytes: Long = 0,
    val rxSpeedBytes: Long = 0,
    val tailscale: TailscaleStatus = TailscaleStatus(),
    val tailscaleStarting: Boolean = false,
)

object VpnStateManager {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(RuntimeState())
    val state: StateFlow<RuntimeState> = _state.asStateFlow()

    private val tsMutex = Mutex()
    private var pollJob: Job? = null
    private var lastTx = 0L
    private var lastRx = 0L
    private var lastSampleMs = 0L
    private var lastTsPushKey = ""

    @Volatile
    private var activeTsConfig: TailscaleLaunchConfig? = null

    @Volatile
    var routeViaProxyFallback: Boolean = false

    fun setConnecting(mode: ConnectionMode, profileId: String, profileName: String) {
        lastTx = 0L
        lastRx = 0L
        lastSampleMs = System.currentTimeMillis()
        lastTsPushKey = ""
        _state.update {
            it.copy(
                phase = TunnelPhase.CONNECTING,
                mode = mode,
                activeProfileId = profileId,
                activeProfileName = profileName,
                error = null,
            )
        }
    }

    fun setConnected(mode: ConnectionMode, profileId: String, profileName: String, socksPort: Int) {
        lastTx = 0L
        lastRx = 0L
        lastSampleMs = System.currentTimeMillis()
        _state.update {
            it.copy(
                phase = TunnelPhase.CONNECTED,
                mode = mode,
                activeProfileId = profileId,
                activeProfileName = profileName,
                error = null,
                stats = it.stats.copy(running = true, socksPort = socksPort, mode = mode.id),
            )
        }
        startPolling()
    }

    fun setError(message: String) {
        _state.update {
            it.copy(
                phase = TunnelPhase.ERROR,
                error = message,
                txSpeedBytes = 0,
                rxSpeedBytes = 0,
            )
        }
        stopPollingIfIdle()
    }

    fun setStopping() {
        _state.update { it.copy(phase = TunnelPhase.STOPPING) }
    }

    fun setDisconnected() {
        lastTx = 0L
        lastRx = 0L
        lastTsPushKey = ""
        _state.update {
            it.copy(
                phase = TunnelPhase.DISCONNECTED,
                txSpeedBytes = 0,
                rxSpeedBytes = 0,
                stats = CoreStats(),
            )
        }
        stopPollingIfIdle()
    }

    fun setRoutingOverride(mode: RoutingOverride) {
        NativeCore.setRoutingOverride(mode)
    }

    fun refreshTailscaleStatus(routeViaProxyFallback: Boolean, context: Context? = null) {
        scope.launch {
            if (context != null) {
                TailscaleBridge.updateInterfaces(NetworkUtils.interfacesJson(context))
            }
            val status = TailscaleBridge.getStatus()
            _state.update { it.copy(tailscale = status, tailscaleStarting = status.backendState == "Starting") }
            pushTailscaleToCore(status, routeViaProxyFallback)
        }
    }

    fun startTailscale(
        context: Context,
        hostname: String,
        authKey: String,
        controlUrl: String,
        acceptSubnets: Boolean,
        routeViaProxyFallback: Boolean,
    ) {
        scope.launch {
            tsMutex.withLock {
                startTailscaleLocked(context, hostname, authKey, controlUrl, acceptSubnets, routeViaProxyFallback)
            }
        }
    }

    fun ensureTailscaleStarted(
        context: Context,
        hostname: String,
        authKey: String,
        controlUrl: String,
        acceptSubnets: Boolean,
        routeViaProxyFallback: Boolean,
    ) {
        scope.launch {
            tsMutex.withLock {
                val desired = TailscaleLaunchConfig(
                    hostname = hostname.trim(),
                    controlUrl = controlUrl.trim(),
                    acceptSubnets = acceptSubnets,
                )
                val cur = if (TailscaleBridge.isLoaded) TailscaleBridge.getStatus() else TailscaleStatus()
                if (shouldKeepExistingTailscale(cur, activeTsConfig, desired)) {
                    TailscaleBridge.updateInterfaces(NetworkUtils.interfacesJson(context))
                    _state.update { it.copy(tailscale = cur, tailscaleStarting = cur.backendState == "Starting") }
                    pushTailscaleToCore(cur, routeViaProxyFallback)
                    startPolling()
                    return@withLock
                }
                startTailscaleLocked(context, hostname, authKey, controlUrl, acceptSubnets, routeViaProxyFallback)
            }
        }
    }

    private suspend fun startTailscaleLocked(
        context: Context,
        hostname: String,
        authKey: String,
        controlUrl: String,
        acceptSubnets: Boolean,
        routeViaProxyFallback: Boolean,
    ) {
        val desired = TailscaleLaunchConfig(
            hostname = hostname.trim(),
            controlUrl = controlUrl.trim(),
            acceptSubnets = acceptSubnets,
        )
        _state.update { it.copy(tailscaleStarting = true) }
        TailscaleBridge.updateInterfaces(NetworkUtils.interfacesJson(context))
        val stateDir = java.io.File(context.filesDir, "tailscale").apply { mkdirs() }.absolutePath
        val cacheDir = java.io.File(context.cacheDir, "tailscale").apply { mkdirs() }.absolutePath
        val resp = TailscaleBridge.start(stateDir, cacheDir, desired.hostname, authKey, desired.controlUrl, acceptSubnets)
        if (!resp.ok) {
            activeTsConfig = null
            _state.update {
                it.copy(
                    tailscaleStarting = false,
                    tailscale = TailscaleStatus(backendState = "Error", error = resp.error),
                )
            }
            return
        }
        activeTsConfig = desired
        val status = TailscaleBridge.getStatus()
        _state.update { it.copy(tailscale = status, tailscaleStarting = false) }
        pushTailscaleToCore(status, routeViaProxyFallback)
        startPolling()
    }

    fun stopTailscale(routeViaProxyFallback: Boolean) {
        scope.launch {
            tsMutex.withLock {
                activeTsConfig = null
                TailscaleBridge.stop()
                val stopped = TailscaleStatus(backendState = "Stopped")
                _state.update { it.copy(tailscale = stopped, tailscaleStarting = false) }
                lastTsPushKey = ""
                NativeCore.updateTailscale(0, 0, 0, "[]", "", "[]", routeViaProxyFallback)
                stopPollingIfIdle()
            }
        }
    }

    fun logoutTailscale(routeViaProxyFallback: Boolean) {
        scope.launch {
            tsMutex.withLock {
                activeTsConfig = null
                TailscaleBridge.logout()
                val stopped = TailscaleStatus(backendState = "Stopped")
                _state.update { it.copy(tailscale = stopped, tailscaleStarting = false) }
                lastTsPushKey = ""
                NativeCore.updateTailscale(0, 0, 0, "[]", "", "[]", routeViaProxyFallback)
                stopPollingIfIdle()
            }
        }
    }

    fun pushTailscaleToCore(status: TailscaleStatus, fallback: Boolean = routeViaProxyFallback) {
        routeViaProxyFallback = fallback
        val hosts = buildList {
            if (status.selfHostName.isNotBlank()) add(status.selfHostName.lowercase())
            if (status.selfDnsName.isNotBlank()) add(status.selfDnsName.lowercase())
            status.peers.forEach { p ->
                if (p.hostName.isNotBlank()) add(p.hostName.lowercase())
                if (p.dnsName.isNotBlank()) add(p.dnsName.lowercase())
            }
        }.distinct()
        val subnetsJson = NativeCore.json.encodeToString(status.acceptedSubnets)
        val hostsJson = NativeCore.json.encodeToString(hosts)
        val key = "${status.socksPort}:${status.udpPort}:${status.dnsPort}:${status.bridgeToken}:${status.magicDnsSuffix}:$subnetsJson:$hostsJson:$fallback"
        if (key != lastTsPushKey) {
            lastTsPushKey = key
            NativeCore.updateTailscale(
                socksPort = status.socksPort,
                udpPort = status.udpPort,
                dnsPort = status.dnsPort,
                subnetsJson = subnetsJson,
                magicDnsSuffix = status.magicDnsSuffix,
                peerHostsJson = hostsJson,
                routeViaProxyFallback = fallback,
                bridgeToken = status.bridgeToken,
            )
        }
    }

    fun ensurePolling(fallbackProvider: () -> Boolean = { routeViaProxyFallback }) {
        if (pollJob?.isActive == true) return
        pollJob = scope.launch {
            while (isActive) {
                val now = System.currentTimeMillis()
                val cur = _state.value
                val stats = NativeCore.getStats()
                val dt = ((now - lastSampleMs).coerceAtLeast(250)).toDouble() / 1000.0
                val txRate = if (lastSampleMs > 0 && stats.txBytes >= lastTx) {
                    ((stats.txBytes - lastTx) / dt).toLong()
                } else 0L
                val rxRate = if (lastSampleMs > 0 && stats.rxBytes >= lastRx) {
                    ((stats.rxBytes - lastRx) / dt).toLong()
                } else 0L
                lastTx = stats.txBytes
                lastRx = stats.rxBytes
                lastSampleMs = now

                val tsStatus = if (TailscaleBridge.isLoaded) TailscaleBridge.getStatus() else cur.tailscale
                val fallback = fallbackProvider()
                if (stats.running || tsStatus.socksPort != 0) {
                    pushTailscaleToCore(tsStatus, fallback)
                }

                _state.update { s ->
                    val newPhase = when {
                        s.phase == TunnelPhase.CONNECTED && !stats.running && stats.lastError != null -> TunnelPhase.ERROR
                        s.phase == TunnelPhase.CONNECTED && !stats.running -> TunnelPhase.DISCONNECTED
                        else -> s.phase
                    }
                    s.copy(
                        phase = newPhase,
                        stats = stats,
                        txSpeedBytes = if (stats.running) txRate else 0L,
                        rxSpeedBytes = if (stats.running) rxRate else 0L,
                        tailscale = tsStatus,
                        tailscaleStarting = tsStatus.backendState == "Starting",
                        error = if (newPhase == TunnelPhase.ERROR) stats.lastError ?: s.error else s.error,
                    )
                }
                delay(1000)
            }
        }
    }

    private fun startPolling() {
        ensurePolling { routeViaProxyFallback }
    }

    private fun stopPollingIfIdle() {
        val s = _state.value
        if (s.phase != TunnelPhase.CONNECTED && s.tailscale.backendState in setOf("Stopped", "Unavailable", "Error")) {
            pollJob?.cancel()
            pollJob = null
        }
    }

    fun requestStop(context: Context) {
        when (_state.value.mode) {
            ConnectionMode.VPN -> context.startService(
                Intent(context, MagicalaneVpnService::class.java).apply { action = MagicalaneVpnService.ACTION_STOP },
            )
            ConnectionMode.LOCAL_PROXY -> context.startService(
                Intent(context, MagicalaneProxyService::class.java).apply { action = MagicalaneProxyService.ACTION_STOP },
            )
        }
    }
}
