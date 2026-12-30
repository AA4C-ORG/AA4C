package com.aa4c.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import org.json.JSONObject
import uniffi.aa4c_mobile.MobileEngine
import uniffi.aa4c_mobile.MobileEvent
import uniffi.aa4c_mobile.MobileEventListener
import java.io.File

/**
 * AA4C Android 前台服务（book/src/surfaces/mobile.md）：
 * - 持有唯一 Rust [MobileEngine] 实例；
 * - 在前台服务生命周期内正确获取与释放 [WifiManager.MulticastLock] 以接收局域网发现信标；
 * - 监听引擎事件流，在收到 `inbox.request` 时推送带「接收/拒绝」按钮的系统通知。
 */
class Aa4cEngineService : Service() {

    private var multicastLock: WifiManager.MulticastLock? = null

    override fun onCreate() {
        super.onCreate()
        activeService = this
        ensureNotificationChannels()
        startForeground(FOREGROUND_NOTIF_ID, buildPersistentNotification())
        acquireMulticastLock()
        ensureEngineStarted(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_ACCEPT_INBOX -> {
                val transferId = intent.getStringExtra(EXTRA_TRANSFER_ID)
                val relation = intent.getStringExtra(EXTRA_RELATION) ?: "stranger"
                if (!transferId.isNullOrBlank()) {
                    val cmd = if (relation == "stranger" || relation == "web_drop") {
                        "inbox.accept_stranger"
                    } else {
                        "inbox.accept"
                    }
                    runCatching {
                        engine?.runCommand(
                            cmd,
                            JSONObject(mapOf("transfer" to transferId)).toString(),
                            true,
                        )
                    }
                }
            }

            ACTION_REJECT_INBOX -> {
                val transferId = intent.getStringExtra(EXTRA_TRANSFER_ID)
                if (!transferId.isNullOrBlank()) {
                    runCatching {
                        engine?.runCommand(
                            "inbox.reject",
                            JSONObject(mapOf("transfer" to transferId)).toString(),
                            true,
                        )
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        activeService = null
        releaseMulticastLock()
        engine?.shutdown()
        engine = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun acquireMulticastLock() {
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        val lock = wifi.createMulticastLock("aa4c-nearby-beacon").apply {
            setReferenceCounted(false)
            acquire()
        }
        multicastLock = lock
    }

    private fun releaseMulticastLock() {
        runCatching {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        }
        multicastLock = null
    }

    private fun ensureNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_SERVICE,
                    "AA4C 常驻运行",
                    NotificationManager.IMPORTANCE_LOW,
                )
            )
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_INBOX,
                    "收到的文件请求",
                    NotificationManager.IMPORTANCE_HIGH,
                )
            )
        }
    }

    private fun buildPersistentNotification(): Notification {
        return NotificationCompat.Builder(this, CHANNEL_SERVICE)
            .setContentTitle("AA4C 正在运行")
            .setContentText("已准备好在局域网或经自建中转站收发文件")
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setOngoing(true)
            .build()
    }

    private fun showInboxRequestNotification(dataJson: String) {
        val obj = runCatching { JSONObject(dataJson) }.getOrNull() ?: return
        val transferId = obj.optString("transfer", "")
        val from = obj.optString("from_device", "附近设备")
        val relation = obj.optString("relation", "stranger")
        if (transferId.isEmpty()) return

        val acceptIntent = Intent(this, Aa4cEngineService::class.java).apply {
            action = ACTION_ACCEPT_INBOX
            putExtra(EXTRA_TRANSFER_ID, transferId)
            putExtra(EXTRA_RELATION, relation)
        }
        val rejectIntent = Intent(this, Aa4cEngineService::class.java).apply {
            action = ACTION_REJECT_INBOX
            putExtra(EXTRA_TRANSFER_ID, transferId)
        }
        val acceptPi = PendingIntent.getService(
            this,
            transferId.hashCode(),
            acceptIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val rejectPi = PendingIntent.getService(
            this,
            transferId.hashCode() + 1,
            rejectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notif = NotificationCompat.Builder(this, CHANNEL_INBOX)
            .setContentTitle("收到来自 $from 的发送请求")
            .setContentText("点击确认接收或拒绝")
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .addAction(0, "接收", acceptPi)
            .addAction(0, "拒绝", rejectPi)
            .setAutoCancel(true)
            .build()
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(transferId.hashCode(), notif)
    }

    companion object {
        private const val CHANNEL_SERVICE = "aa4c_service"
        private const val CHANNEL_INBOX = "aa4c_inbox"
        private const val FOREGROUND_NOTIF_ID = 1001
        private const val ACTION_ACCEPT_INBOX = "com.aa4c.android.ACTION_ACCEPT_INBOX"
        private const val ACTION_REJECT_INBOX = "com.aa4c.android.ACTION_REJECT_INBOX"
        private const val EXTRA_TRANSFER_ID = "transfer_id"
        private const val EXTRA_RELATION = "relation"

        @Volatile
        private var activeService: Aa4cEngineService? = null

        @Volatile
        var engine: MobileEngine? = null
            private set

        @Volatile
        var proximityBridge: AndroidProximityBridge? = null
            private set

        private val _events = MutableSharedFlow<MobileEvent>(extraBufferCapacity = 64)
        val events: SharedFlow<MobileEvent> = _events

        @Synchronized
        fun ensureEngineStarted(context: Context): MobileEngine {
            engine?.let { return it }
            val appCtx = context.applicationContext
            val dataDir = File(appCtx.filesDir, "aa4c-data").apply { mkdirs() }
            val saveDir = File(appCtx.getExternalFilesDir(null) ?: appCtx.filesDir, "AA4C").apply {
                mkdirs()
            }
            val bridge = AndroidProximityBridge(appCtx)
            proximityBridge = bridge
            val deviceName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android 手机" }
            val created = MobileEngine.start(
                dataDir = dataDir.absolutePath,
                deviceName = deviceName,
                saveDir = saveDir.absolutePath,
                bridge = bridge,
            )
            created.reportProximityCapabilities(bridge.probeCapabilities())
            created.subscribeEvents(object : MobileEventListener {
                override fun onEvent(event: MobileEvent) {
                    _events.tryEmit(event)
                    if (event.kind == "inbox.request") {
                        activeService?.showInboxRequestNotification(event.dataJson)
                    }
                }
            })
            engine = created
            return created
        }

        fun refreshProximityCapabilities() {
            val eng = engine ?: return
            val bridge = proximityBridge ?: return
            eng.reportProximityCapabilities(bridge.probeCapabilities())
        }
    }
}
