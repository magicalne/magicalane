package com.magicalane.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import android.content.ComponentName
import android.util.Log
import androidx.core.app.NotificationCompat
import com.magicalane.android.MagicalaneApp
import com.magicalane.android.MainActivity
import com.magicalane.android.R
import com.magicalane.android.core.AppProxyMode
import com.magicalane.android.core.ConnectionMode
import com.magicalane.android.core.NativeCore
import com.magicalane.android.tailscale.TailscaleBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class MagicalaneVpnService : VpnService() {
    companion object {
        const val TAG = "MagicalaneVpnService"
        const val CHANNEL_ID = "magicalane_vpn"
        const val NOTIF_ID = 1001
        const val ACTION_START = "com.magicalane.android.action.START_VPN"
        const val ACTION_STOP = "com.magicalane.android.action.STOP_VPN"
        const val EXTRA_PROFILE_ID = "profile_id"
        private const val VPN_ADDR_V4 = "198.18.255.254"
        private const val VPN_DNS_V4 = "198.18.255.253"
        private const val VPN_ADDR_V6 = "fc00:ffff:ffff:fffe::1"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunPfd: ParcelFileDescriptor? = null
    private var notifJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val netLock = Any()
    private val availableNetworks = linkedSetOf<Network>()
    private var lastNetwork: Network? = null
    private var lastDns: List<String> = emptyList()
    @Volatile
    private var stopping = false

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> {
                stopping = false
                val profileId = intent?.getStringExtra(EXTRA_PROFILE_ID)
                startForegroundCompat(buildNotification("Connecting…", "Starting encrypted tunnel"))
                scope.launch { startVpn(profileId) }
                return START_STICKY
            }
        }
    }

    private suspend fun startVpn(requestedProfileId: String?) {
        val app = application as MagicalaneApp
        val settings = app.settingsRepository.current()
        val profile = app.profileRepository.getById(requestedProfileId ?: settings.activeProfileId)
            ?: app.profileRepository.ensureDefaultProfile()
        if (profile == null) {
            VpnStateManager.setError("No profile configured. Import or create one first.")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        // Ensure Local Proxy service is stopped before starting VPN.
        stopService(Intent(this, MagicalaneProxyService::class.java))
        VpnStateManager.setConnecting(ConnectionMode.VPN, profile.id, profile.name)
        app.settingsRepository.setActiveProfile(profile.id)

        // Capture real system DNS + network interfaces BEFORE establishing the TUN.
        val dnsServers = NetworkUtils.activeDnsServers(this)
        val ifacesJson = NetworkUtils.interfacesJson(this)
        TailscaleBridge.updateInterfaces(ifacesJson)

        val builder = Builder()
            .setSession("Magicalane • ${profile.name}")
            .setMtu(settings.mtu.coerceIn(1280, 9000))
            .addAddress(VPN_ADDR_V4, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(VPN_DNS_V4)

        if (settings.enableIpv6) {
            builder.addAddress(VPN_ADDR_V6, 128)
            builder.addRoute("::", 0)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Loop prevention invariant: ALWAYS exclude our own package,
        // and never mix addAllowedApplication with addDisallowedApplication.
        val filteredApps = settings.selectedAppPackages.filter { it != packageName }
        when (settings.appProxyMode) {
            AppProxyMode.ALLOWLIST -> {
                if (filteredApps.isEmpty()) {
                    runCatching { builder.addDisallowedApplication(packageName) }
                } else {
                    filteredApps.forEach { pkg ->
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            }
            AppProxyMode.BLOCKLIST -> {
                runCatching { builder.addDisallowedApplication(packageName) }
                filteredApps.forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
        }

        val pfd = runCatching { builder.establish() }.getOrElse {
            VpnStateManager.setError("VpnService.establish failed: ${it.message}")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        if (pfd == null) {
            VpnStateManager.setError("VPN permission was denied or revoked.")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        tunPfd = pfd
        val detachedFd = pfd.detachFd()
        tunPfd = null // Rust owns and closes detachedFd now.

        val resp = NativeCore.startVpn(
            tunFd = detachedFd,
            tomlText = profile.toml,
            dataDir = profile.dataDir,
            routingOverride = settings.routingOverride,
            dropDot853 = settings.dropDot853,
            mtu = settings.mtu,
            dnsServers = dnsServers,
        )
        if (!resp.ok) {
            VpnStateManager.setError(resp.error ?: "Failed to start Magicalane tunnel")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        TailscaleBridge.setUpstreamProxy(resp.socksPort, resp.socksUser, resp.socksPass)
        VpnStateManager.routeViaProxyFallback = settings.tailscaleProxyFallback
        VpnStateManager.setConnected(ConnectionMode.VPN, profile.id, profile.name, resp.socksPort)
        VpnStateManager.ensurePolling { VpnStateManager.routeViaProxyFallback }

        // Wire Tailscale (either built-in tsnet or server-side proxy fallback).
        if (settings.tailscaleEnabled) {
            VpnStateManager.ensureTailscaleStarted(
                context = this,
                hostname = settings.tailscaleHostname,
                authKey = settings.tailscaleAuthKey,
                controlUrl = settings.tailscaleControlUrl,
                acceptSubnets = settings.tailscaleAcceptSubnets,
                routeViaProxyFallback = settings.tailscaleProxyFallback,
            )
        } else {
            NativeCore.updateTailscale(0, 0, 0, "[]", "", "[]", settings.tailscaleProxyFallback)
        }

        registerNetworkCallback()
        startNotificationTicker()
        requestTileRefresh()
        Log.i(TAG, "VPN started for profile=${profile.name} socksPort=${resp.socksPort}")
    }

    private fun stopVpn() {
        if (stopping) return
        stopping = true
        VpnStateManager.setStopping()
        notifJob?.cancel()
        notifJob = null
        unregisterNetworkCallback()
        TailscaleBridge.setUpstreamProxy(0, "", "")
        scope.launch {
            runCatching { tunPfd?.close() }
            tunPfd = null
            NativeCore.stop()
            VpnStateManager.setDisconnected()
            requestTileRefresh()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system")
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        notifJob?.cancel()
        unregisterNetworkCallback()
        runCatching { tunPfd?.close() }
        tunPfd = null
        if (!stopping && VpnStateManager.state.value.mode == ConnectionMode.VPN &&
            VpnStateManager.state.value.phase in setOf(TunnelPhase.CONNECTED, TunnelPhase.CONNECTING)
        ) {
            TailscaleBridge.setUpstreamProxy(0, "", "")
            NativeCore.stop()
            VpnStateManager.setDisconnected()
        }
        scope.cancel()
        super.onDestroy()
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        unregisterNetworkCallback()
        synchronized(netLock) {
            availableNetworks.clear()
            lastNetwork = NetworkUtils.pickUnderlyingNetwork(cm)
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val (active, changed) = synchronized(netLock) {
                    availableNetworks.add(network)
                    val prev = lastNetwork
                    val picked = NetworkUtils.pickUnderlyingNetwork(cm, candidates = availableNetworks) ?: network
                    val didChange = prev != null && prev != picked
                    lastNetwork = picked
                    picked to didChange
                }
                if (changed) {
                    val dns = NetworkUtils.activeDnsServers(this@MagicalaneVpnService, active)
                    lastDns = dns
                    NativeCore.updateNetwork(dns, resetConnections = true)
                }
                TailscaleBridge.updateInterfaces(NetworkUtils.interfacesJson(this@MagicalaneVpnService, active))
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                val active = synchronized(netLock) {
                    availableNetworks.add(network)
                    lastNetwork ?: network
                }
                if (network == active) {
                    val dns = lp.dnsServers
                        .mapNotNull { it.hostAddress }
                        .filterNot { it.startsWith("198.18.255.") }
                    if (dns.isNotEmpty() && dns != lastDns) {
                        lastDns = dns
                        NativeCore.updateNetwork(dns, resetConnections = false)
                    }
                }
                TailscaleBridge.updateInterfaces(NetworkUtils.interfacesJson(this@MagicalaneVpnService, active))
            }

            override fun onLost(network: Network) {
                val (next, wasActive) = synchronized(netLock) {
                    availableNetworks.remove(network)
                    val wasLast = lastNetwork == network
                    val remaining = NetworkUtils.pickUnderlyingNetwork(cm, candidates = availableNetworks)
                    if (wasLast) {
                        lastNetwork = remaining
                    }
                    remaining to wasLast
                }
                if (wasActive && next != null) {
                    val dns = NetworkUtils.activeDnsServers(this@MagicalaneVpnService, next)
                    lastDns = dns
                    NativeCore.updateNetwork(dns, resetConnections = true)
                }
                TailscaleBridge.updateInterfaces(NetworkUtils.interfacesJson(this@MagicalaneVpnService, next))
            }
        }
        networkCallback = cb
        runCatching { cm.registerNetworkCallback(req, cb) }
    }

    private fun unregisterNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        networkCallback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        networkCallback = null
    }

    private fun startNotificationTicker() {
        notifJob?.cancel()
        notifJob = scope.launch {
            val nm = getSystemService(NotificationManager::class.java)
            while (isActive) {
                val st = VpnStateManager.state.value
                if (st.phase == TunnelPhase.CONNECTED) {
                    val tsSuffix = if (st.tailscale.running) " • Tailnet OK" else ""
                    val title = "Connected • ${st.activeProfileName}$tsSuffix"
                    val body = "↑ ${NetworkUtils.formatRate(st.txSpeedBytes)}  ↓ ${NetworkUtils.formatRate(st.rxSpeedBytes)}"
                    nm.notify(NOTIF_ID, buildNotification(title, body))
                }
                delay(1500)
            }
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun buildNotification(title: String, body: String): Notification {
        val openPi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopPi = PendingIntent.getService(
            this,
            1,
            Intent(this, MagicalaneVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_magicalane)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPi)
            .addAction(0, "Disconnect", stopPi)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val ch = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_notification_channel),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_notification_channel_desc)
            setShowBadge(false)
        }
        nm.createNotificationChannel(ch)
    }

    private fun requestTileRefresh() {
        runCatching {
            TileService.requestListeningState(
                this,
                ComponentName(this, MagicalaneTileService::class.java),
            )
        }
    }
}
