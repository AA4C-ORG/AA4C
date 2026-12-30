#if canImport(SwiftUI) && canImport(UIKit)
import Foundation
import SwiftUI
import UIKit

/// 主界面响应式视图状态：完全由 Rust 引擎命令查询与事件流驱动，不保存平行业务规则。
///
/// 关键守则：
/// - 启动失败时记录 `initError` 并提供界面重试，绝不用 `fatalError` 崩溃退出；
/// - `refreshAll()` 为纯只读查询，绝不反调 `refreshCapabilities()` 杜绝事件自触发循环。
@MainActor
final class Aa4cAppModel: ObservableObject {
    @Published private(set) var controller: Aa4cEngineController?
    @Published var initError: String?

    @Published var stagedPaths: [String] = []
    @Published var incomingLink: String = ""
    @Published var statusBanner: String = "AA4C 已在前台就绪：保持此页面在前台即可接收发往本机的文件。"
    @Published var routesJson: String = "{\"routes\":[]}"
    @Published var nearbyJson: String = "{\"peers\":[]}"
    @Published var inboxJson: String = "{\"pending\":[],\"received\":[]}"
    @Published var pendingContactInvitesJson: String = "{\"requests\":[]}"
    @Published var pendingDeviceJoinsJson: String = "{\"requests\":[]}"
    @Published var generatedJoinCode: String = ""
    @Published var spacesJson: String = "{\"spaces\":[]}"
    @Published var devicesJson: String = "{\"devices\":[]}"
    @Published var tunnelsJson: String = "{\"tunnels\":[]}"
    @Published var queueJson: String = "{\"items\":[]}"
    @Published var statusJson: String = "{}"
    @Published var isInBackground: Bool = false

    private var bgTaskId: UIBackgroundTaskIdentifier = .invalid
    private var bgTaskRegistered = false
    private let appGroupId = "group.com.aa4c.ios"

    init() {
        startEngine()
    }

    func startEngine() {
        let fm = FileManager.default
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        let dataDir = docs.appendingPathComponent("aa4c-data", isDirectory: true)
        let saveDir = docs.appendingPathComponent("AA4C", isDirectory: true)
        let deviceName = UIDevice.current.name.isEmpty ? "iPhone" : UIDevice.current.name
        let bridge = IosProximityBridge(
            initialLanAvailable: true,
            systemHandoffAvailable: true,
            handoffPresenter: { urls in
                IosActivityHandoff.present(urls: urls)
            }
        )
        do {
            let created = try Aa4cEngineController(
                dataDir: dataDir,
                saveDir: saveDir,
                deviceName: deviceName,
                proximityBridge: bridge
            )
            self.controller = created
            self.initError = nil

            created.setEventObserver { [weak self] event in
                Task { @MainActor in
                    self?.handleEngineEvent(event)
                }
            }

            if !bgTaskRegistered {
                bgTaskRegistered = true
                IosCameraUploadScheduler.register { [weak created] in
                    created?.syncActiveSpaces() ?? false
                }
            }
            IosCameraUploadScheduler.scheduleNext()
            importShareExtensionStagedFiles()
            refreshAllReadOnly()
        } catch {
            self.controller = nil
            self.initError = "引擎启动失败：\(error.localizedDescription)"
            self.statusBanner = "引擎启动失败，请检查存储空间后点击重试。"
        }
    }

    /// 纯只读刷新快照：不触发能力上报，避免引发 `proximity.routes_changed` 自触发刷新死循环。
    func refreshAllReadOnly() {
        guard let controller else { return }
        if let v = try? controller.runCommand("proximity.routes") { routesJson = v }
        if let v = try? controller.runCommand("nearby.list") { nearbyJson = v }
        if let v = try? controller.runCommand("inbox.list") { inboxJson = v }
        if let v = try? controller.runCommand("contacts.invite.pending") { pendingContactInvitesJson = v }
        if let v = try? controller.runCommand("devices.join.pending") { pendingDeviceJoinsJson = v }
        if let v = try? controller.runCommand("spaces.list") { spacesJson = v }
        if let v = try? controller.runCommand("devices.list") { devicesJson = v }
        if let v = try? controller.runCommand("tunnel.list") { tunnelsJson = v }
        if let v = try? controller.runCommand("send.queue.list") { queueJson = v }
        if let v = try? controller.runCommand("status.show") { statusJson = v }
    }

    func handleScenePhaseChange(_ phase: ScenePhase) {
        guard let controller else { return }
        switch phase {
        case .active:
            endBackgroundTaskIfNeeded()
            isInBackground = false
            let retried = controller.handleEnterForeground()
            importShareExtensionStagedFiles()
            if retried > 0 {
                statusBanner = "AA4C 已回到前台，正在自动重投 \(retried) 项待发送队列。"
            } else {
                statusBanner = "AA4C 已在前台运行：打开 AA4C 即可接收新文件或发起远程转发。"
            }
            refreshAllReadOnly()
        case .background:
            isInBackground = true
            bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "aa4c-graceful-finish") { [weak self] in
                Task { @MainActor in
                    self?.endBackgroundTaskIfNeeded()
                }
            }
            let closed = controller.handleEnterBackground()
            IosCameraUploadScheduler.scheduleNext()
            statusBanner = closed > 0
                ? "已切到后台：已停止 \(closed) 条临时远程转发；打开 AA4C 即可接收新文件。"
                : "已切到后台：打开 AA4C 即可接收新文件。"
        case .inactive:
            break
        @unknown default:
            break
        }
    }

    func handleIncomingURL(_ url: URL) {
        if url.scheme == "aa4c", url.host == "share-staged" {
            importShareExtensionStagedFiles()
            return
        }
        incomingLink = url.absoluteString
        statusBanner = "收到 AA4C 链接，请在「设备与设置」页人工确认后打开。"
    }

    func importShareExtensionStagedFiles() {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupId
        ) else { return }
        let dir = container.appendingPathComponent("shared-staging", isDirectory: true)
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: nil
        ), !entries.isEmpty else { return }

        var imported = 0
        for file in entries {
            if !stagedPaths.contains(file.path) {
                stagedPaths.append(file.path)
                imported += 1
            }
        }
        if imported > 0 {
            statusBanner = "已从系统分享扩展导入 \(imported) 个待发送文件。"
        }
    }

    private func handleEngineEvent(_ event: MobileEvent) {
        if event.kind == "lifecycle.background" {
            isInBackground = true
        } else if event.kind == "lifecycle.foreground" {
            isInBackground = false
        } else if event.kind == "contact.request" {
            statusBanner = "收到新的联系人邀请申请，请到「收到的」页核对核对码并决定同意或拒绝。"
        } else if event.kind == "device.join_request" {
            statusBanner = "收到主设备的入组确认请求，请到「收到的」页核对 6 位核对码并确认。"
        } else if event.kind == "device.joined" {
            generatedJoinCode = ""
            statusBanner = "本设备已加入我的设备，证书与联系人同步完成。"
        } else if event.kind == "send.queue_needs_reconfirm" {
            statusBanner = "待发文件在确认后发生变化，已暂停发送，请重新确认。"
        }
        refreshAllReadOnly()
    }

    private func endBackgroundTaskIfNeeded() {
        if bgTaskId != .invalid {
            UIApplication.shared.endBackgroundTask(bgTaskId)
            bgTaskId = .invalid
        }
    }
}

@main
struct AA4CApp: App {
    @StateObject private var model = Aa4cAppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .onOpenURL { url in
                    model.handleIncomingURL(url)
                }
                .onChange(of: scenePhase) { newPhase in
                    model.handleScenePhaseChange(newPhase)
                }
        }
    }
}
#endif
