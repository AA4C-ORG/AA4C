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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import uniffi.aa4c_mobile.MobileEngine
import java.io.File

/**
 * AA4C Android 原生薄壳主界面（Kotlin + Jetpack Compose，ADR 0001）。
 *
 * 严格约束：
 * - 全部业务操作 100% 在后台协程调用 Rust 引擎命令注册表（[MobileEngine.runCommand]），绝不阻塞 UI 主线程；
 * - 事件驱动刷新纯只读，不反向重复上报能力防止事件自触发死循环；
 * - 支持系统分享菜单、Photo Picker、页内待收件确认（通知关闭时也可操作）、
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

    override fun onResume() {
        super.onResume()
        // 仅在前台恢复时主动探测一次近场能力（引擎侧去重，能力不变不发事件）。
        Aa4cEngineService.refreshProximityCapabilities()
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

private data class PeerOption(
    val target: String,
    val label: String,
)

private data class PendingInboxRow(
    val transferId: String,
    val fromDevice: String,
    val relation: String,
    val summary: String,
)

private data class PendingContactInviteRow(
    val approvalId: String,
    val peerName: String,
    val peerFingerprint: String,
    val safetyDigits: String,
    val safetySymbols: String,
)

private data class PendingDeviceJoinRow(
    val requestId: String,
    val inviterName: String,
    val inviterPersonFp: String,
    val safetyDigits: String,
    val safetySymbols: String,
)

private data class LinkPreviewState(
    val link: String,
    val kind: String,
    val title: String,
    val detail: String,
    val expired: Boolean,
)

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
    val scope = rememberCoroutineScope()
    var tab by remember { mutableIntStateOf(0) }
    var routesJson by remember { mutableStateOf("{\"routes\":[]}") }
    var nearbyJson by remember { mutableStateOf("{\"peers\":[]}") }
    var devicesJson by remember { mutableStateOf("{\"devices\":[]}") }
    var inboxJson by remember { mutableStateOf("{\"pending\":[],\"received\":[]}") }
    var pendingContactInvitesJson by remember { mutableStateOf("{\"requests\":[]}") }
    var pendingDeviceJoinsJson by remember { mutableStateOf("{\"requests\":[]}") }
    var generatedJoinCode by remember { mutableStateOf("") }
    var spacesJson by remember { mutableStateOf("{\"spaces\":[]}") }
    var statusJson by remember { mutableStateOf("{}") }
    var selectedTarget by remember { mutableStateOf("") }
    var linkDraft by remember { mutableStateOf(incomingLink) }
    var linkPreview by remember { mutableStateOf<LinkPreviewState?>(null) }
    var linkPreviewSeq by remember { mutableIntStateOf(0) }
    var linkBusy by remember { mutableStateOf(false) }
    var newSpaceName by remember { mutableStateOf("") }

    // 3.6 P1：外部 Intent / 剪贴板传入新链接时立即作废旧预览并推进请求序号，
    // 防止旧预览结果或已过期的确认按钮误操作另一条链接。
    LaunchedEffect(incomingLink) {
        if (incomingLink != linkDraft) {
            linkDraft = incomingLink
        }
        linkPreview = null
        linkPreviewSeq += 1
    }

    // 纯只读刷新：绝不反调 refreshProximityCapabilities()，彻底杜绝自触发刷新死循环。
    suspend fun refreshAllReadOnly() {
        withContext(Dispatchers.IO) {
            val r = runCatching { engine.runCommand("proximity.routes", "{}", true) }.getOrNull()
            val n = runCatching { engine.runCommand("nearby.list", "{}", true) }.getOrNull()
            val d = runCatching { engine.runCommand("devices.list", "{}", true) }.getOrNull()
            val i = runCatching { engine.runCommand("inbox.list", "{}", true) }.getOrNull()
            val ci = runCatching { engine.runCommand("contacts.invite.pending", "{}", true) }.getOrNull()
            val dj = runCatching { engine.runCommand("devices.join.pending", "{}", true) }.getOrNull()
            val s = runCatching { engine.runCommand("spaces.list", "{}", true) }.getOrNull()
            val st = runCatching { engine.runCommand("status.show", "{}", true) }.getOrNull()
            withContext(Dispatchers.Main) {
                if (r != null) routesJson = r
                if (n != null) nearbyJson = n
                if (d != null) devicesJson = d
                if (i != null) inboxJson = i
                if (ci != null) pendingContactInvitesJson = ci
                if (dj != null) pendingDeviceJoinsJson = dj
                if (s != null) spacesJson = s
                if (st != null) statusJson = st
            }
        }
    }

    LaunchedEffect(Unit) {
        refreshAllReadOnly()
        Aa4cEngineService.events.collect { refreshAllReadOnly() }
    }

    val peerOptions = remember(nearbyJson, devicesJson) {
        val out = mutableListOf<PeerOption>()
        val seen = mutableSetOf<String>()
        val nearby = runCatching {
            JSONObject(nearbyJson).optJSONArray("peers") ?: JSONArray()
        }.getOrElse { JSONArray() }
        for (i in 0 until nearby.length()) {
            val p = nearby.optJSONObject(i) ?: continue
            val fp = p.optString("device_fingerprint", "")
            val name = p.optString("display_name", fp)
            val rel = p.optString("relation", "stranger")
            if (fp.isNotEmpty() && seen.add(fp)) {
                out.add(PeerOption(fp, "$name [$rel] ($fp)"))
            }
        }
        val devices = runCatching {
            JSONObject(devicesJson).optJSONArray("devices") ?: JSONArray()
        }.getOrElse { JSONArray() }
        for (i in 0 until devices.length()) {
            val d = devices.optJSONObject(i) ?: continue
            if (d.optBoolean("is_self", false) || d.optBoolean("revoked", false)) continue
            val fp = d.optString("device_fingerprint", "")
            val name = d.optString("name", fp)
            if (fp.isNotEmpty() && seen.add(fp)) {
                out.add(PeerOption("my:$fp", "$name [我的设备] ($fp)"))
            }
        }
        out
    }

    val pendingRows = remember(inboxJson) {
        val out = mutableListOf<PendingInboxRow>()
        val arr = runCatching {
            JSONObject(inboxJson).optJSONArray("pending") ?: JSONArray()
        }.getOrElse { JSONArray() }
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val tid = item.optString("transfer_id", "")
            if (tid.isEmpty()) continue
            val from = item.optString("from_device", "未知设备")
            val rel = item.optString("relation", "stranger")
            val files = item.optJSONArray("files")
            val text = item.optString("text", "")
            val desc = if (text.isNotEmpty()) {
                "文字：$text"
            } else {
                "文件数：${files?.length() ?: 0}"
            }
            out.add(PendingInboxRow(tid, from, rel, desc))
        }
        out
    }

    val pendingContactInvites = remember(pendingContactInvitesJson) {
        val out = mutableListOf<PendingContactInviteRow>()
        val arr = runCatching {
            JSONObject(pendingContactInvitesJson).optJSONArray("requests") ?: JSONArray()
        }.getOrElse { JSONArray() }
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val aid = item.optString("approval_id", "")
            if (aid.isEmpty()) continue
            out.add(
                PendingContactInviteRow(
                    approvalId = aid,
                    peerName = item.optString("peer_name", "对方设备"),
                    peerFingerprint = item.optString("peer_person_fingerprint", ""),
                    safetyDigits = item.optString("safety_digits", ""),
                    safetySymbols = item.optString("safety_symbols", ""),
                )
            )
        }
        out
    }

    val pendingDeviceJoins = remember(pendingDeviceJoinsJson) {
        val out = mutableListOf<PendingDeviceJoinRow>()
        val arr = runCatching {
            JSONObject(pendingDeviceJoinsJson).optJSONArray("requests") ?: JSONArray()
        }.getOrElse { JSONArray() }
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val rid = item.optString("approval_id", "")
            if (rid.isEmpty()) continue
            out.add(
                PendingDeviceJoinRow(
                    requestId = rid,
                    inviterName = item.optString("inviter_name", "主设备"),
                    inviterPersonFp = item.optString("inviter_person_fingerprint", ""),
                    safetyDigits = item.optString("safety_digits", ""),
                    safetySymbols = item.optString("safety_symbols", ""),
                )
            )
        }
        out
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                listOf("首页", "收到的", "空间", "设置").forEachIndexed { index, title ->
                    NavigationBarItem(
                        selected = tab == index,
                        onClick = {
                            tab = index
                            scope.launch { refreshAllReadOnly() }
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

                    Text("接收目标（选「用 AA4C 接收」时必选）", style = MaterialTheme.typography.titleSmall)
                    OutlinedTextField(
                        value = selectedTarget,
                        onValueChange = { selectedTarget = it },
                        label = { Text("设备指纹或点击下方发现的设备") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    peerOptions.forEach { opt ->
                        OutlinedButton(
                            onClick = { selectedTarget = opt.target },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(if (selectedTarget == opt.target) "✓ ${opt.label}" else opt.label)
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
                        val needsTarget = (id == "aa4c_direct")
                        val canSend = available && stagedPaths.isNotEmpty() && (!needsTarget || selectedTarget.isNotBlank())
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(label, style = MaterialTheme.typography.titleMedium)
                                Text(
                                    if (available) security else "当前不可用：$reason",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (available && stagedPaths.isNotEmpty()) {
                                    Spacer(Modifier.height(6.dp))
                                    Button(
                                        enabled = canSend,
                                        onClick = {
                                            val targetSnap = selectedTarget.trim()
                                            val pathsSnap = stagedPaths.toList()
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        if (id == "system_handoff") {
                                                            engine.runCommand(
                                                                "proximity.handoff",
                                                                JSONObject(mapOf("paths" to JSONArray(pathsSnap))).toString(),
                                                                true,
                                                            )
                                                        } else {
                                                            val payload = mutableMapOf<String, Any>(
                                                                "route_id" to id,
                                                                "paths" to JSONArray(pathsSnap),
                                                            )
                                                            if (needsTarget) {
                                                                payload["to"] = targetSnap
                                                            }
                                                            engine.runCommand(
                                                                "proximity.send",
                                                                JSONObject(payload).toString(),
                                                                true,
                                                            )
                                                        }
                                                    }
                                                }
                                                onStatus(
                                                    res.fold(
                                                        onSuccess = { "已执行路径 $label：$it" },
                                                        onFailure = { "执行失败：${it.message}" },
                                                    )
                                                )
                                                refreshAllReadOnly()
                                            }
                                        },
                                    ) {
                                        Text(if (needsTarget && selectedTarget.isBlank()) "请先选择接收目标" else "使用此方式发送")
                                    }
                                }
                            }
                        }
                    }
                }

                1 -> {
                    Text("收到的", style = MaterialTheme.typography.titleLarge)
                    if (pendingDeviceJoins.isNotEmpty()) {
                        Text("待确认的设备入组请求", style = MaterialTheme.typography.titleMedium)
                        pendingDeviceJoins.forEach { req ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        "主设备「${req.inviterName}」（${req.inviterPersonFp}）邀请本机加入我的设备",
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    Text(
                                        "核对码：${req.safetyDigits}  ${req.safetySymbols}",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(onClick = {
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        engine.runCommand(
                                                            "devices.join.confirm",
                                                            JSONObject(
                                                                mapOf(
                                                                    "approval_id" to req.requestId,
                                                                    "approve" to true,
                                                                )
                                                            ).toString(),
                                                            true,
                                                        )
                                                    }
                                                }
                                                onStatus(res.fold({ "已同意加入我的设备" }, { "确认失败：${it.message}" }))
                                                refreshAllReadOnly()
                                            }
                                        }) { Text("同意加入") }
                                        OutlinedButton(onClick = {
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        engine.runCommand(
                                                            "devices.join.confirm",
                                                            JSONObject(
                                                                mapOf(
                                                                    "approval_id" to req.requestId,
                                                                    "approve" to false,
                                                                )
                                                            ).toString(),
                                                            true,
                                                        )
                                                    }
                                                }
                                                onStatus(res.fold({ "已拒绝设备入组请求" }, { "拒绝失败：${it.message}" }))
                                                refreshAllReadOnly()
                                            }
                                        }) { Text("拒绝") }
                                    }
                                }
                            }
                        }
                    }
                    if (pendingContactInvites.isNotEmpty()) {
                        Text("待确认的联系人邀请", style = MaterialTheme.typography.titleMedium)
                        pendingContactInvites.forEach { req ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        "${req.peerName}（${req.peerFingerprint}）申请加你为联系人",
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    Text(
                                        "核对码：${req.safetyDigits}  ${req.safetySymbols}",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(onClick = {
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        engine.runCommand(
                                                            "contacts.invite.approve",
                                                            JSONObject(
                                                                mapOf(
                                                                    "approval_id" to req.approvalId,
                                                                    "approve" to true,
                                                                )
                                                            ).toString(),
                                                            true,
                                                        )
                                                    }
                                                }
                                                onStatus(res.fold({ "已同意添加「${req.peerName}」" }, { "同意失败：${it.message}" }))
                                                refreshAllReadOnly()
                                            }
                                        }) { Text("同意添加") }
                                        OutlinedButton(onClick = {
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        engine.runCommand(
                                                            "contacts.invite.approve",
                                                            JSONObject(
                                                                mapOf(
                                                                    "approval_id" to req.approvalId,
                                                                    "approve" to false,
                                                                )
                                                            ).toString(),
                                                            true,
                                                        )
                                                    }
                                                }
                                                onStatus(res.fold({ "已拒绝「${req.peerName}」的邀请" }, { "拒绝失败：${it.message}" }))
                                                refreshAllReadOnly()
                                            }
                                        }) { Text("拒绝") }
                                    }
                                }
                            }
                        }
                    }
                    if (pendingRows.isEmpty()) {
                        Text("当前没有待确认的发送请求。", style = MaterialTheme.typography.bodyMedium)
                    } else {
                        pendingRows.forEach { row ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text("来自 ${row.fromDevice}（${row.relation}）", style = MaterialTheme.typography.titleSmall)
                                    Text(row.summary, style = MaterialTheme.typography.bodySmall)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(onClick = {
                                            val cmd = if (row.relation == "stranger" || row.relation == "web_drop") {
                                                "inbox.accept_stranger"
                                            } else {
                                                "inbox.accept"
                                            }
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        engine.runCommand(
                                                            cmd,
                                                            JSONObject(mapOf("transfer" to row.transferId)).toString(),
                                                            true,
                                                        )
                                                    }
                                                }
                                                onStatus(res.fold({ "已确认接收 ${row.transferId}" }, { "接收失败：${it.message}" }))
                                                refreshAllReadOnly()
                                            }
                                        }) { Text("接收") }
                                        OutlinedButton(onClick = {
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        engine.runCommand(
                                                            "inbox.reject",
                                                            JSONObject(mapOf("transfer" to row.transferId)).toString(),
                                                            true,
                                                        )
                                                    }
                                                }
                                                onStatus(res.fold({ "已拒绝 ${row.transferId}" }, { "拒绝失败：${it.message}" }))
                                                refreshAllReadOnly()
                                            }
                                        }) { Text("拒绝") }
                                    }
                                }
                            }
                        }
                    }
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
                            val name = newSpaceName.trim()
                            if (name.isNotEmpty()) {
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        runCatching {
                                            engine.runCommand(
                                                "spaces.create",
                                                JSONObject(mapOf("name" to name)).toString(),
                                                true,
                                            )
                                        }
                                    }
                                    newSpaceName = ""
                                    refreshAllReadOnly()
                                    onStatus(res.fold({ "空间已创建" }, { "创建失败：${it.message}" }))
                                }
                            }
                        }) { Text("创建") }
                    }
                    Text(spacesJson, style = MaterialTheme.typography.bodySmall)
                }

                3 -> {
                    Text("设置、设备入组与粘贴链接", style = MaterialTheme.typography.titleLarge)
                    OutlinedButton(
                        enabled = !linkBusy,
                        onClick = {
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { engine.runCommand("devices.join.code", "{}", true) }
                                }
                                res.fold(
                                    onSuccess = { raw ->
                                        val obj = runCatching { JSONObject(raw) }.getOrNull()
                                        generatedJoinCode = obj?.optString("join_code", "").orEmpty()
                                        val shortCode = obj?.optString("short_code", "").orEmpty()
                                        onStatus("已生成 5 分钟设备加入码（短码 $shortCode），请在主设备粘贴预览")
                                    },
                                    onFailure = { onStatus("生成加入码失败：${it.message}") },
                                )
                            }
                        },
                    ) { Text("我是新设备：生成 5 分钟加入码") }
                    if (generatedJoinCode.isNotBlank()) {
                        Text(generatedJoinCode, style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedTextField(
                        value = linkDraft,
                        onValueChange = {
                            linkDraft = it
                            linkPreview = null
                            linkPreviewSeq += 1
                        },
                        label = { Text("粘贴邀请、取件链接或 aa4c://join#... 加入码") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = !linkBusy,
                            onClick = {
                                linkPreview = null
                                linkPreviewSeq += 1
                                onPasteClipboard()
                            },
                        ) { Text("粘贴链接") }
                        Button(
                            enabled = !linkBusy,
                            onClick = {
                                val link = linkDraft.trim()
                                linkPreview = null
                                linkPreviewSeq += 1
                                val reqSeq = linkPreviewSeq
                                val kind = when {
                                    link.startsWith("https://aa4c.com/s/#") -> "share"
                                    link.startsWith("https://aa4c.com/i/#") -> "invite"
                                    link.startsWith("aa4c://join#") -> "device_join"
                                    else -> ""
                                }
                                if (kind.isEmpty()) {
                                    onStatus("格式无效：须以 https://aa4c.com/i/#、/s/# 或 aa4c://join# 开头")
                                } else {
                                    val (previewCmd, paramKey) = when (kind) {
                                        "share" -> "share.preview" to "link"
                                        "invite" -> "contacts.invite.preview" to "link"
                                        else -> "devices.join.preview" to "code"
                                    }
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) {
                                            runCatching {
                                                engine.runCommand(
                                                    previewCmd,
                                                    JSONObject(mapOf(paramKey to link)).toString(),
                                                    true,
                                                )
                                            }
                                        }
                                        // 丢弃过期异步预览返回，避免新链接到达后被旧结果覆盖。
                                        if (reqSeq != linkPreviewSeq || linkDraft.trim() != link) {
                                            return@launch
                                        }
                                        res.fold(
                                            onSuccess = { raw ->
                                                val obj = runCatching { JSONObject(raw) }.getOrNull()
                                                if (obj == null) {
                                                    onStatus("预览返回格式异常")
                                                } else if (kind == "share") {
                                                    val sender = obj.optString("sender_name", "发送方")
                                                    val fp = obj.optString("sender_device_fingerprint", "")
                                                    val count = obj.optInt("entries_count", 0)
                                                    val bytes = obj.optLong("total_bytes", 0L)
                                                    val expired = obj.optBoolean("expired", false)
                                                    linkPreview = LinkPreviewState(
                                                        link = link,
                                                        kind = kind,
                                                        title = "一次性取件：来自 $sender（$fp）",
                                                        detail = "预计 $count 个文件 · $bytes 字节（${if (expired) "已过期" else "未过期"}），不消耗链接，确认后开始加密取回。",
                                                        expired = expired,
                                                    )
                                                    onStatus("离线预览完成，请核对后再确认取件")
                                                } else if (kind == "invite") {
                                                    val inviter = obj.optString("inviter_name", "邀请人")
                                                    val fp = obj.optString("inviter_fingerprint", "")
                                                    val digits = obj.optJSONObject("safety_code")?.optString("digits", "").orEmpty()
                                                    val expired = obj.optBoolean("expired", false)
                                                    linkPreview = LinkPreviewState(
                                                        link = link,
                                                        kind = kind,
                                                        title = "联系人邀请：来自 $inviter（$fp）",
                                                        detail = "核对码：$digits（${if (expired) "已过期" else "有效"}），点击申请后需对方点击同意。",
                                                        expired = expired,
                                                    )
                                                    onStatus("离线预览完成，请核对核对码后再申请添加")
                                                } else {
                                                    val name = obj.optString("new_device_name", "新设备")
                                                    val fp = obj.optString("new_device_fingerprint", "")
                                                    val digits = obj.optJSONObject("safety_code")?.optString("digits", "").orEmpty()
                                                    val expired = obj.optBoolean("expired", false)
                                                    linkPreview = LinkPreviewState(
                                                        link = link,
                                                        kind = kind,
                                                        title = "加入我的设备：$name（$fp）",
                                                        detail = "核对码：$digits（${if (expired) "已过期" else "有效"}），点击确认后需在新设备点击同意。",
                                                        expired = expired,
                                                    )
                                                    onStatus("离线预览完成，请核对核对码后再批准加入")
                                                }
                                            },
                                            onFailure = { onStatus("预览失败：${it.message}") },
                                        )
                                    }
                                }
                            },
                        ) { Text("离线预览") }
                    }
                    val currentPreview = linkPreview?.takeIf { it.link == linkDraft.trim() }
                    if (currentPreview != null) {
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(currentPreview.title, style = MaterialTheme.typography.titleSmall)
                                Text(currentPreview.detail, style = MaterialTheme.typography.bodySmall)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(
                                        enabled = !linkBusy && !currentPreview.expired && currentPreview.link == linkDraft.trim(),
                                        onClick = {
                                            if (currentPreview.link != linkDraft.trim()) {
                                                linkPreview = null
                                                return@Button
                                            }
                                            linkBusy = true
                                            val (cmd, paramKey) = when (currentPreview.kind) {
                                                "share" -> "share.accept" to "link"
                                                "invite" -> "contacts.invite.accept" to "link"
                                                else -> "devices.join.approve" to "code"
                                            }
                                            onStatus(
                                                when (currentPreview.kind) {
                                                    "share" -> "正在加密取回…"
                                                    "invite" -> "已发出申请，等待对方同意…"
                                                    else -> "已向新设备发出加入请求，等待新设备同意…"
                                                }
                                            )
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        engine.runCommand(
                                                            cmd,
                                                            JSONObject(mapOf(paramKey to currentPreview.link)).toString(),
                                                            true,
                                                        )
                                                    }
                                                }
                                                linkBusy = false
                                                res.fold(
                                                    onSuccess = {
                                                        linkPreview = null
                                                        linkDraft = ""
                                                        onStatus(
                                                            when (currentPreview.kind) {
                                                                "share" -> "取件完成"
                                                                "invite" -> "双方已确认，联系人添加成功"
                                                                else -> "双方已确认，新设备已加入我的设备"
                                                            }
                                                        )
                                                    },
                                                    onFailure = { onStatus("操作失败：${it.message}") },
                                                )
                                                refreshAllReadOnly()
                                            }
                                        },
                                    ) {
                                        Text(
                                            when {
                                                linkBusy -> "处理中…"
                                                currentPreview.kind == "share" -> "确认加密取回"
                                                currentPreview.kind == "invite" -> "申请添加（需对方同意）"
                                                else -> "确认加入我的设备"
                                            }
                                        )
                                    }
                                    OutlinedButton(
                                        enabled = !linkBusy,
                                        onClick = {
                                            linkPreview = null
                                            onStatus("已取消，未消耗链接或加入码")
                                        },
                                    ) { Text("取消") }
                                }
                            }
                        }
                    }
                    Text("本机状态：$statusJson", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}
