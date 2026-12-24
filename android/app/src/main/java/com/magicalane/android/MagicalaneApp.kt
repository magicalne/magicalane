package com.magicalane.android

import android.app.Application
import com.magicalane.android.core.NativeCore
import com.magicalane.android.data.ConfigSyncWorker
import com.magicalane.android.data.ProfileRepository
import com.magicalane.android.data.SettingsRepository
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
        NativeCore.initSafe(filesDir.absolutePath)
        settingsRepository = SettingsRepository(this)
        profileRepository = ProfileRepository(this)
        appScope.launch {
            val s = settingsRepository.current()
            ConfigSyncWorker.schedule(this@MagicalaneApp, s.autoSyncIntervalHours)
        }
    }
}
