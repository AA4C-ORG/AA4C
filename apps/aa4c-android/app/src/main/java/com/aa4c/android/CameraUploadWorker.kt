package com.aa4c.android

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * 相册自动备份后台 Worker（book/src/surfaces/mobile.md）：
 * 仅触发 Rust 引擎的 `folders.sync` 命令，不自行实现任何同步或去重逻辑。
 */
class CameraUploadWorker(
    appContext: Context,
    workerParams: WorkerParameters,
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val engine = runCatching { Aa4cEngineService.ensureEngineStarted(applicationContext) }
            .getOrNull() ?: return Result.retry()

        val spacesRaw = runCatching { engine.runCommand("spaces.list", "{}", false) }.getOrNull()
            ?: return Result.retry()
        val spaces = runCatching { JSONObject(spacesRaw).optJSONArray("spaces") }.getOrNull()
            ?: return Result.success()

        var failedCount = 0
        for (i in 0 until spaces.length()) {
            val sp = spaces.optJSONObject(i) ?: continue
            val spaceId = sp.optString("space_id", "")
            if (spaceId.isNotEmpty() && !sp.optBoolean("left", false)) {
                val res = runCatching {
                    engine.runCommand(
                        "folders.sync",
                        JSONObject(mapOf("space_id" to spaceId)).toString(),
                        false,
                    )
                }
                if (res.isFailure) {
                    failedCount += 1
                }
            }
        }
        return if (failedCount > 0) Result.retry() else Result.success()
    }

    companion object {
        private const val WORK_NAME = "aa4c_camera_upload_sync"

        fun schedule(context: Context) {
            val req = PeriodicWorkRequestBuilder<CameraUploadWorker>(15, TimeUnit.MINUTES).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                req,
            )
        }
    }
}
