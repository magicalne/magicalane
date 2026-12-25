package com.magicalane.android.data

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.magicalane.android.MagicalaneApp
import com.magicalane.android.vpn.VpnStateManager
import java.util.concurrent.TimeUnit

class ConfigSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as MagicalaneApp
        val port = VpnStateManager.state.value.stats.socksPort.takeIf { it > 0 }
        val activeId = app.settingsRepository.current().activeProfileId
        app.profileRepository.syncAll(
            localProxyPort = port,
            settings = app.settingsRepository,
            activeProfileId = activeId,
        )
        return Result.success()
    }

    companion object {
        private const val WORK_NAME = "magicalane_config_sync"

        fun schedule(context: Context, intervalHours: Int) {
            val wm = WorkManager.getInstance(context)
            if (intervalHours <= 0) {
                wm.cancelUniqueWork(WORK_NAME)
                return
            }
            val req = PeriodicWorkRequestBuilder<ConfigSyncWorker>(
                intervalHours.toLong().coerceAtLeast(1),
                TimeUnit.HOURS,
            )
                .setConstraints(
                    Constraints.Builder()
                        .setRequiredNetworkType(NetworkType.CONNECTED)
                        .build(),
                )
                .build()
            wm.enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.UPDATE, req)
        }
    }
}
