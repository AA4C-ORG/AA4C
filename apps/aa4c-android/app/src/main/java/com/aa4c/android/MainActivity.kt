package com.aa4c.android

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject
import uniffi.aa4c_mobile.MobileEngine
import java.io.File

/**
 * AA4C Android 原生薄壳主界面（Kotlin + Jetpack Compose，ADR 0001）。
 *
 * 严格约束：
 * - 全部业务操作 100% 调用 Rust 引擎命令注册表（[MobileEngine.runCommand]）；
 * - 支持系统分享菜单（ACTION_SEND / ACTION_SEND_MULTIPLE）、Photo Picker 选图、
 *   App Links 与主动点击「粘贴链接」（兼容微信内置浏览器，绝不静默读剪贴板）。
 */
class MainActivity : ComponentActivity() {

    private val stagedPaths = mutableStateListOf<String>()
    private var incomingLink by mutableStateOf("")
    private var statusMessage by mutableStateOf("")

    private val photoPicker = registerForActivityResult(
        ActivityResultContracts.PickMultipleVisualMedia()
    ) { uris ->
        uris.forEach { uri -> copyUriToStaging(uri)?.let { stagedPaths.add(it) } }
        if (uris.isNotEmpty()) {
            statusMessage = "已通过系统相册选取 ${uris.size} 张媒体文件"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val svcIntent = Intent(this, Aa4cEngineService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svcIntent)
        } else {
            startService(svcIntent)
        }
        val engine = Aa4cEngineService.ensureEngineStarted(this)
        CameraUploadWorker.schedule(this)
        handleIncomingIntent(intent)

        setContent {
            MaterialTheme {
                Aa4cMobileApp(
                    engine = engine,
                    stagedPaths = stagedPaths,
                    incomingLink = incomingLink,
                    statusMessage = statusMessage,
                    onPickPhotos = {
                        photoPicker.launch(
                            PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)
                        )
                    },
                    onPasteClipboard = {
                        // 仅在用户主动点「粘贴」时读取剪贴板（mobile.md 约束）。
                        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
                        if (clip.isNotBlank()) {
                            incomingLink = clip.trim()
                            statusMessage = "已粘贴链接，请确认后打开"
                        }
                    },
                    onClearStaged = { stagedPaths.clear() },
                    onStatus = { statusMessage = it },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        intent ?: return
        when (intent.action) {
            Intent.ACTION_SEND -> {
                @Suppress("DEPRECATION")
                val uri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
                if (uri != null) {
                    copyUriToStaging(uri)?.let { stagedPaths.add(it) }
                    statusMessage = "已从系统分享菜单接收 1 个待发送文件"
                }
            }

            Intent.ACTION_SEND_MULTIPLE -> {
                @Suppress("DEPRECATION")
                val uris = intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
                val count = uris?.count { uri ->
                    copyUriToStaging(uri)?.also { stagedPaths.add(it) } != null
                } ?: 0
                if (count > 0) {
                    statusMessage = "已从系统分享菜单接收 $count 个待发送文件"
                }
            }

            Intent.ACTION_VIEW -> {
                val url = intent.dataString
                if (!url.isNullOrBlank()) {
                    incomingLink = url
                    statusMessage = "收到 AA4C 链接，请在「设置/链接」中人工确认"
                }
            }
        }
    }

    private fun copyUriToStaging(uri: Uri): String? {
        val dir = File(cacheDir, "shared-staging").apply { mkdirs() }
        val displayName = queryDisplayName(uri) ?: "item_${System.currentTimeMillis()}"
        val safeName = displayName.replace(Regex("[^a-zA-Z0-9._\\-\\u4e00-\\u9fa5]"), "_")
        val dest = File(dir, safeName)
        return runCatching {
            contentResolver.openInputStream(uri)?.use { input ->
                dest.outputStream().use { output -> input.copyTo(output) }
            }
            dest.absolutePath
        }.getOrNull()
    }

    private fun queryDisplayName(uri: Uri): String? {
        return contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
    }
}

@Composable
private fun Aa4cMobileApp(
    engine: MobileEngine,
    stagedPaths: List<String>,
    incomingLink: String,
    statusMessage: String,
    onPickPhotos: () -> Unit,
    onPasteClipboard: () -> Unit,
    onClearStaged: () -> Unit,
    onStatus: (String) -> Unit,
) {
    var tab by remember { mutableIntStateOf(0) }
    var routesJson by remember { mutableStateOf("{\"routes\":[]}") }
    var inboxJson by remember { mutableStateOf("{\"pending\":[],\"received\":[]}") }
    var spacesJson by remember { mutableStateOf("{\"spaces\":[]}") }
    var statusJson by remember { mutableStateOf("{}") }
    var linkDraft by remember(incomingLink) { mutableStateOf(incomingLink) }
    var newSpaceName by remember { mutableStateOf("") }

    fun refreshAll() {
        Aa4cEngineService.refreshProximityCapabilities()
        runCatching { routesJson = engine.runCommand("proximity.routes", "{}", true) }
        runCatching { inboxJson = engine.runCommand("inbox.list", "{}", true) }
        runCatching { spacesJson = engine.runCommand("spaces.list", "{}", true) }
        runCatching { statusJson = engine.runCommand("status.show", "{}", true) }
    }

    LaunchedEffect(Unit) {
        refreshAll()
        Aa4cEngineService.events.collect { refreshAll() }
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                listOf("首页", "收到的", "空间", "设置").forEachIndexed { index, title ->
                    NavigationBarItem(
                        selected = tab == index,
                        onClick = {
                            tab = index
                            refreshAll()
                        },
                        icon = { Text(title.take(1)) },
                        label = { Text(title) },
                    )
                }
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (statusMessage.isNotBlank()) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(statusMessage, modifier = Modifier.padding(12.dp))
                }
            }

            when (tab) {
                0 -> {
                    Text("当面发送与近场交付", style = MaterialTheme.typography.titleLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onPickPhotos) { Text("从相册选图") }
                        if (stagedPaths.isNotEmpty()) {
                            OutlinedButton(onClick = onClearStaged) { Text("清空 (${stagedPaths.size})") }
                        }
                    }
                    val routes = runCatching {
                        JSONObject(routesJson).optJSONArray("routes") ?: JSONArray()
                    }.getOrElse { JSONArray() }
                    for (i in 0 until routes.length()) {
                        val r = routes.optJSONObject(i) ?: continue
                        val id = r.optString("id")
                        val label = r.optString("label_zh")
                        val available = r.optBoolean("available")
                        val security = r.optString("security")
                        val reason = r.optString("unavailable_reason", "")
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(label, style = MaterialTheme.typography.titleMedium)
                                Text(
                                    if (available) security else "当前不可用：$reason",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (available && stagedPaths.isNotEmpty()) {
                                    Spacer(Modifier.height(6.dp))
                                    Button(onClick = {
                                        val res = runCatching {
                                            if (id == "system_handoff") {
                                                engine.runCommand(
                                                    "proximity.handoff",
                                                    JSONObject(mapOf("paths" to JSONArray(stagedPaths))).toString(),
                                                    true,
                                                )
                                            } else {
                                                engine.runCommand(
                                                    "proximity.send",
                                                    JSONObject(
                                                        mapOf(
                                                            "route_id" to id,
                                                            "paths" to JSONArray(stagedPaths),
                                                        )
                                                    ).toString(),
                                                    true,
                                                )
                                            }
                                        }
                                        onStatus(
                                            res.fold(
                                                onSuccess = { "已执行路径 $label：$it" },
                                                onFailure = { "执行失败：${it.message}" },
                                            )
                                        )
                                    }) {
                                        Text("使用此方式发送")
                                    }
                                }
                            }
                        }
                    }
                }

                1 -> {
                    Text("收到的", style = MaterialTheme.typography.titleLarge)
                    Text(inboxJson, style = MaterialTheme.typography.bodySmall)
                }

                2 -> {
                    Text("共享空间与全家相册", style = MaterialTheme.typography.titleLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = newSpaceName,
                            onValueChange = { newSpaceName = it },
                            label = { Text("新建空间名") },
                            modifier = Modifier.weight(1f),
                        )
                        Button(onClick = {
                            if (newSpaceName.isNotBlank()) {
                                val res = runCatching {
                                    engine.runCommand(
                                        "spaces.create",
                                        JSONObject(mapOf("name" to newSpaceName.trim())).toString(),
                                        true,
                                    )
                                }
                                newSpaceName = ""
                                refreshAll()
                                onStatus(res.fold({ "空间已创建" }, { "创建失败：${it.message}" }))
                            }
                        }) { Text("创建") }
                    }
                    Text(spacesJson, style = MaterialTheme.typography.bodySmall)
                }

                3 -> {
                    Text("设置与粘贴链接", style = MaterialTheme.typography.titleLarge)
                    OutlinedTextField(
                        value = linkDraft,
                        onValueChange = { linkDraft = it },
                        label = { Text("粘贴邀请链接 / 一次性发送链接") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onPasteClipboard) { Text("粘贴链接") }
                        Button(onClick = {
                            val link = linkDraft.trim()
                            val cmd = if (link.contains("/s/#")) "share.accept" else "contacts.invite.accept"
                            val res = runCatching {
                                engine.runCommand(
                                    cmd,
                                    JSONObject(mapOf("link" to link)).toString(),
                                    true,
                                )
                            }
                            onStatus(res.fold({ "已提交链接：$it" }, { "打开失败：${it.message}" }))
                        }) { Text("确认打开") }
                    }
                    Text("本机状态：$statusJson", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}
