package com.aa4c.android

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.HandlerThread
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import uniffi.aa4c_mobile.MobileHandoffOutcome
import uniffi.aa4c_mobile.MobileLocalLinkKind
import uniffi.aa4c_mobile.MobilePlatformBridge
import uniffi.aa4c_mobile.MobilePreparedLocalLink
import uniffi.aa4c_mobile.MobileProximityCapabilities
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Android 窄平台近场适配器（ADR 0001 / book/src/network/proximity.md）。
 *
 * 只做两件事：
 * 1. 运行时真实探测局域网、Wi-Fi Direct 与系统分享面板能力，上报给 Rust 引擎；
 * 2. 按 Rust 引擎决策执行 Wi-Fi Direct 建组或调起系统分享（含 Quick Share / 蓝牙），
 *    绝不在 Kotlin 里编写路径选择或降级策略。
 */
class AndroidProximityBridge(
    private val context: Context,
) : MobilePlatformBridge {

    private var p2pManager: WifiP2pManager? = null
    private var p2pChannel: WifiP2pManager.Channel? = null
    private val p2pThread = HandlerThread("aa4c-wifi-p2p").apply { start() }
    private val activeLatch = AtomicReference<CountDownLatch?>()

    fun probeCapabilities(): MobileProximityCapabilities {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val netCaps = cm?.getNetworkCapabilities(cm.activeNetwork)
        val lanAvailable = netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true ||
            netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true

        val hasWifiDirectFeature =
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT)
        val hasNearbyPerm = hasWifiDirectPermission()
        val wifiDirectAvailable = hasWifiDirectFeature && hasNearbyPerm
        val wifiDirectReason = when {
            !hasWifiDirectFeature -> "当前设备硬件不支持 Wi-Fi Direct"
            !hasNearbyPerm -> "尚未授予附近 Wi-Fi 设备权限"
            else -> null
        }

        val shareIntent = Intent(Intent.ACTION_SEND).apply { type = "*/*" }
        val handoffAvailable =
            shareIntent.resolveActivity(context.packageManager) != null

        return MobileProximityCapabilities(
            lanAvailable = lanAvailable,
            wifiDirectAvailable = wifiDirectAvailable,
            wifiDirectReason = wifiDirectReason,
            localHotspotAvailable = false,
            localHotspotReason = "当前优先采用 Wi-Fi Direct 建组（无需切换移动数据）",
            systemHandoffAvailable = handoffAvailable,
            systemHandoffLabel = "用系统直接发送（Quick Share / 蓝牙）",
            systemHandoffReason = if (handoffAvailable) null else "当前系统没有可用的分享面板",
        )
    }

    private fun hasWifiDirectPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.NEARBY_WIFI_DEVICES,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION,
            ) == PackageManager.PERMISSION_GRANTED
        }
    }

    @SuppressLint("MissingPermission")
    override fun prepareLocalIpLink(kind: MobileLocalLinkKind): MobilePreparedLocalLink {
        if (kind != MobileLocalLinkKind.WIFI_DIRECT) {
            return MobilePreparedLocalLink(
                ok = false,
                bindAddr = null,
                networkName = null,
                passphrase = null,
                instructionsZh = "",
                errorReason = "当前适配器仅启用 Wi-Fi Direct 建链",
            )
        }
        if (!hasWifiDirectPermission()) {
            return MobilePreparedLocalLink(
                ok = false,
                bindAddr = null,
                networkName = null,
                passphrase = null,
                instructionsZh = "",
                errorReason = "NEARBY_WIFI_DEVICES permission denied（请先在系统设置允许附近设备权限）",
            )
        }

        val manager = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
            ?: return MobilePreparedLocalLink(
                ok = false,
                bindAddr = null,
                networkName = null,
                passphrase = null,
                instructionsZh = "",
                errorReason = "系统未提供 WifiP2pManager",
            )
        val channel = manager.initialize(context, p2pThread.looper, null)
        p2pManager = manager
        p2pChannel = channel

        val latch = CountDownLatch(1)
        activeLatch.set(latch)
        val resultRef = AtomicReference<MobilePreparedLocalLink>()

        manager.createGroup(channel, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                manager.requestGroupInfo(channel) { group ->
                    manager.requestConnectionInfo(channel) { info: WifiP2pInfo? ->
                        val ip = info?.groupOwnerAddress?.hostAddress ?: "192.168.49.1"
                        val ssid = group?.networkName
                        val pass = group?.passphrase
                        resultRef.set(
                            MobilePreparedLocalLink(
                                ok = true,
                                bindAddr = "$ip:0",
                                networkName = ssid,
                                passphrase = pass,
                                instructionsZh = "请让对方连接临时 Wi-Fi「${ssid ?: "Wi-Fi Direct"}」（密码：${pass ?: "见系统提示"}），然后扫码打开收发页。",
                                errorReason = null,
                            )
                        )
                        latch.countDown()
                    }
                }
            }

            override fun onFailure(reason: Int) {
                resultRef.set(
                    MobilePreparedLocalLink(
                        ok = false,
                        bindAddr = null,
                        networkName = null,
                        passphrase = null,
                        instructionsZh = "",
                        errorReason = "Wi-Fi Direct 创建本地网络失败（错误码 $reason）",
                    )
                )
                latch.countDown()
            }
        })

        val completed = latch.await(8, TimeUnit.SECONDS)
        activeLatch.compareAndSet(latch, null)
        if (!completed) {
            return MobilePreparedLocalLink(
                ok = false,
                bindAddr = null,
                networkName = null,
                passphrase = null,
                instructionsZh = "",
                errorReason = "Wi-Fi Direct 建链超时（8s）",
            )
        }
        return resultRef.get() ?: MobilePreparedLocalLink(
            ok = false,
            bindAddr = null,
            networkName = null,
            passphrase = null,
            instructionsZh = "",
            errorReason = "Wi-Fi Direct 建链未返回结果",
        )
    }

    override fun handoffFiles(paths: List<String>): MobileHandoffOutcome {
        if (paths.isEmpty()) {
            return MobileHandoffOutcome.Failed("未提供可交给系统的文件")
        }
        return try {
            val authority = "${context.packageName}.fileprovider"
            val uris = ArrayList(
                paths.map { raw ->
                    FileProvider.getUriForFile(context, authority, File(raw))
                }
            )
            val intent = if (uris.size == 1) {
                Intent(Intent.ACTION_SEND).apply {
                    type = "*/*"
                    putExtra(Intent.EXTRA_STREAM, uris[0])
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
            } else {
                Intent(Intent.ACTION_SEND_MULTIPLE).apply {
                    type = "*/*"
                    putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
            }
            val chooser = Intent.createChooser(intent, "通过系统发送（Quick Share / 蓝牙）").apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(chooser)
            // 按 proximity.md 硬规则：只能报告「已交给系统」，绝不伪造「对方已收到」。
            MobileHandoffOutcome.Submitted("已调起 Android 系统分享面板（共 ${uris.size} 个文件）")
        } catch (se: SecurityException) {
            MobileHandoffOutcome.PermissionDenied(se.message ?: "系统拒绝授权读取待分享文件")
        } catch (t: Throwable) {
            MobileHandoffOutcome.Failed(t.message ?: "调起系统分享面板失败")
        }
    }

    @SuppressLint("MissingPermission")
    override fun cancelProximity() {
        activeLatch.getAndSet(null)?.countDown()
        val manager = p2pManager
        val channel = p2pChannel
        if (manager != null && channel != null && hasWifiDirectPermission()) {
            manager.removeGroup(channel, null)
        }
    }
}
