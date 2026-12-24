package com.magicalane.android

import android.app.Application
import com.magicalane.android.core.NativeCore
import com.magicalane.android.data.ConfigSyncWorker
import com.magicalane.android.data.ProfileRepository
import com.magicalane.android.data.SettingsRepository
import com.magicalane.android.tailscale.TailscaleBridge
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class MagicalaneApp : Application() {
    lateinit var settingsRepository: SettingsRepository
        private set
    lateinit var profileRepository: ProfileRepository
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        // Populate Go tsnet environment once at startup before Rust/Tokio or app coroutines start.
        val tsStateDir = File(filesDir, "tailscale").apply { mkdirs() }.absolutePath
        val tsCacheDir = File(cacheDir, "tailscale").apply { mkdirs() }.absolutePath
        TailscaleBridge.initEnv(tsStateDir, tsCacheDir)
        NativeCore.initSafe(filesDir.absolutePath)
        settingsRepository = SettingsRepository(this)
        profileRepository = ProfileRepository(this)
        appScope.launch {
            val s = settingsRepository.current()
            ConfigSyncWorker.schedule(this@MagicalaneApp, s.autoSyncIntervalHours)
        }
    }
}
