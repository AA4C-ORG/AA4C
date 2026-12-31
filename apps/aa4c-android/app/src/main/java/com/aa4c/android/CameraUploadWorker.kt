package com.aa4c.android

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * 相册自动备份后台 Worker（book/src/surfaces/mobile.md / P1-03）：
 * 仅触发 Rust 引擎的 `folders.sync` 命令，并根据引擎返回的分层 `delivery_status` 决策：
 * - 解析失败或目标离线/部分未确认（`waiting_peer` / `partial`）→ 返回 `Result.retry()` 退避重试，绝不误报完成；
 * - 权限拒绝（`rejected`）→ 停止无意义重试并写回可诊断原因；
 * - 仅当全部活跃空间均为 `idle` 或 `confirmed`（远端实际校验落盘确认）时才返回 `Result.success()`。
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
        // P1-03：解析不到空间数组绝不静默成功，必须退避重试等待下一次健康检查。
        val spaces = runCatching { JSONObject(spacesRaw).optJSONArray("spaces") }.getOrNull()
            ?: return Result.retry()

        var retryNeededCount = 0
        var rejectedCount = 0
        var confirmedSpaces = 0
        var lastError = ""
        for (i in 0 until spaces.length()) {
            val sp = spaces.optJSONObject(i) ?: continue
            val spaceId = sp.optString("space_id", "")
            if (spaceId.isEmpty() || sp.optBoolean("left", false)) {
                continue
            }
            val raw = runCatching {
                engine.runCommand(
                    "folders.sync",
                    JSONObject(mapOf("space_id" to spaceId)).toString(),
                    false,
                )
            }.getOrNull()
            if (raw == null) {
                retryNeededCount += 1
                lastError = "folders.sync invocation failed for $spaceId"
                continue
            }
            val obj = runCatching { JSONObject(raw) }.getOrNull()
            if (obj == null) {
                retryNeededCount += 1
                lastError = "malformed folders.sync response for $spaceId"
                continue
            }
            val status = obj.optString("delivery_status", "waiting_peer")
            val errMsg = obj.optString("last_error", "")
            if (errMsg.isNotEmpty()) {
                lastError = errMsg
            }
            when (status) {
                "idle", "confirmed" -> confirmedSpaces += 1
                "waiting_peer", "partial" -> retryNeededCount += 1
                "rejected" -> rejectedCount += 1
                else -> retryNeededCount += 1
            }
        }
        if (retryNeededCount > 0) {
            return Result.retry()
        }
        if (rejectedCount > 0) {
            return Result.failure(
                workDataOf(
                    "delivery_status" to "rejected",
                    "rejected_spaces" to rejectedCount,
                    "last_error" to lastError,
                ),
            )
        }
        return Result.success(
            workDataOf(
                "delivery_status" to if (confirmedSpaces > 0) "confirmed" else "idle",
                "confirmed_spaces" to confirmedSpaces,
            ),
        )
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
