package com.magicalane.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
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
            VpnStateManager.setStopping()
            scope.launch {
                NativeCore.stop()
                VpnStateManager.setDisconnected()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return START_NOT_STICKY
        }

        startForegroundCompat(buildNotification("Local Proxy", "Starting SOCKS5/HTTP listener…"))
        val profileId = intent?.getStringExtra(EXTRA_PROFILE_ID)
        scope.launch {
            val app = application as MagicalaneApp
            val settings = app.settingsRepository.current()
            val profile = app.profileRepository.getById(profileId ?: settings.activeProfileId)
                ?: app.profileRepository.ensureDefaultProfile()
            if (profile == null) {
                VpnStateManager.setError("No profile configured.")
                stopSelf()
                return@launch
            }
            VpnStateManager.setConnecting(ConnectionMode.LOCAL_PROXY, profile.id, profile.name)
            val dns = NetworkUtils.activeDnsServers(this@MagicalaneProxyService)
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
            VpnStateManager.ensurePolling { settings.tailscaleProxyFallback }
            val nm = getSystemService(NotificationManager::class.java)
            val bind = if (settings.allowLan) "0.0.0.0" else "127.0.0.1"
            nm.notify(NOTIF_ID, buildNotification("Local Proxy • ${profile.name}", "SOCKS5/HTTP on $bind:${resp.socksPort}"))
        }
        return START_STICKY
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
