package com.magicalane.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.magicalane.android.MagicalaneApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            runCatching {
                val app = context.applicationContext as MagicalaneApp
                val settings = app.settingsRepository.current()
                if (settings.startOnBoot && settings.activeProfileId != null) {
                    if (VpnService.prepare(context) == null) {
                        ContextCompat.startForegroundService(
                            context,
                            Intent(context, MagicalaneVpnService::class.java).apply {
                                action = MagicalaneVpnService.ACTION_START
                                putExtra(MagicalaneVpnService.EXTRA_PROFILE_ID, settings.activeProfileId)
                            },
                        )
                    }
                }
            }
            pending.finish()
        }
    }
}
