package com.magicalane.android.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.magicalane.android.MainActivity

class MagicalaneTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val state = VpnStateManager.state.value
        if (state.phase == TunnelPhase.CONNECTED || state.phase == TunnelPhase.CONNECTING) {
            VpnStateManager.requestStop(this)
        } else {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                val i = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = PendingIntent.getActivity(
                        this,
                        0,
                        i,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(i)
                }
            } else {
                ContextCompat.startForegroundService(
                    this,
                    Intent(this, MagicalaneVpnService::class.java).apply {
                        action = MagicalaneVpnService.ACTION_START
                    },
                )
            }
        }
        syncTile()
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val phase = VpnStateManager.state.value.phase
        tile.state = when (phase) {
            TunnelPhase.CONNECTED, TunnelPhase.CONNECTING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.subtitle = when (phase) {
            TunnelPhase.CONNECTED -> VpnStateManager.state.value.activeProfileName.ifBlank { "Connected" }
            TunnelPhase.CONNECTING -> "Connecting…"
            TunnelPhase.ERROR -> "Error"
            else -> "Off"
        }
        tile.updateTile()
    }
}
