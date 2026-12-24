package com.magicalane.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.magicalane.android.MagicalaneApp
import com.magicalane.android.MainActivity
import com.magicalane.android.R
import com.magicalane.android.core.ConnectionMode
import com.magicalane.android.core.NativeCore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Non-VPN foreground service running Magicalane's mixed SOCKS5 + HTTP proxy
 * inbound so users can run the official Tailscale app simultaneously.
 */
class MagicalaneProxyService : Service() {
    companion object {
        const val ACTION_START = "com.magicalane.android.action.START_PROXY"
        const val ACTION_STOP = "com.magicalane.android.action.STOP_PROXY"
        const val EXTRA_PROFILE_ID = "profile_id"
        private const val NOTIF_ID = 1002
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetwork: Network? = null
    private var lastDns: List<String> = emptyList()
    @Volatile
    private var stopping = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(
                MagicalaneVpnService.CHANNEL_ID,
                getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            if (stopping) return START_NOT_STICKY
            stopping = true
            VpnStateManager.setStopping()
            unregisterNetworkCallback()
            scope.launch {
                NativeCore.stop()
                VpnStateManager.setDisconnected()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return START_NOT_STICKY
        }

        stopping = false
        startForegroundCompat(buildNotification("Local Proxy", "Starting SOCKS5/HTTP listener…"))
        val profileId = intent?.getStringExtra(EXTRA_PROFILE_ID)
        scope.launch {
            val app = application as MagicalaneApp
            val settings = app.settingsRepository.current()
            val profile = app.profileRepository.getById(profileId ?: settings.activeProfileId)
                ?: app.profileRepository.ensureDefaultProfile()
            if (profile == null) {
                VpnStateManager.setError("No profile configured.")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@launch
            }
            // Ensure VPN service is stopped before starting Local Proxy mode.
            stopService(Intent(this@MagicalaneProxyService, MagicalaneVpnService::class.java))
            VpnStateManager.setConnecting(ConnectionMode.LOCAL_PROXY, profile.id, profile.name)
            val dns = NetworkUtils.activeDnsServers(this@MagicalaneProxyService)
            lastDns = dns
            val resp = NativeCore.startLocalProxy(
                tomlText = profile.toml,
                dataDir = profile.dataDir,
                socksPortOverride = settings.localSocksPort,
                allowLanOverride = settings.allowLan,
                routingOverride = settings.routingOverride,
                dnsServers = dns,
            )
            if (!resp.ok) {
                VpnStateManager.setError(resp.error ?: "Failed to start local proxy")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@launch
            }
            VpnStateManager.setConnected(ConnectionMode.LOCAL_PROXY, profile.id, profile.name, resp.socksPort)
            VpnStateManager.ensurePolling { VpnStateManager.routeViaProxyFallback }
            registerNetworkCallback()
            val nm = getSystemService(NotificationManager::class.java)
            val bind = if (settings.allowLan) "0.0.0.0" else "127.0.0.1"
            nm.notify(NOTIF_ID, buildNotification("Local Proxy • ${profile.name}", "SOCKS5/HTTP on $bind:${resp.socksPort}"))
        }
        return START_STICKY
    }

    override fun onDestroy() {
        unregisterNetworkCallback()
        if (!stopping && VpnStateManager.state.value.mode == ConnectionMode.LOCAL_PROXY &&
            VpnStateManager.state.value.phase in setOf(TunnelPhase.CONNECTED, TunnelPhase.CONNECTING)
        ) {
            NativeCore.stop()
            VpnStateManager.setDisconnected()
        }
        scope.cancel()
        super.onDestroy()
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        unregisterNetworkCallback()
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (lastNetwork != null && lastNetwork != network) {
                    val dns = NetworkUtils.activeDnsServers(this@MagicalaneProxyService)
                    lastDns = dns
                    NativeCore.updateNetwork(dns, resetConnections = true)
                }
                lastNetwork = network
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                if (network != lastNetwork) return
                val dns = lp.dnsServers
                    .mapNotNull { it.hostAddress }
                    .filterNot { it.startsWith("198.18.255.") }
                if (dns.isNotEmpty() && dns != lastDns) {
                    lastDns = dns
                    NativeCore.updateNetwork(dns, resetConnections = false)
                }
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

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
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
            2,
            Intent(this, MagicalaneProxyService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, MagicalaneVpnService.CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_magicalane)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPi)
            .addAction(0, "Stop", stopPi)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }
}
