import Foundation

/// S15 Swift → UniFFI → Rust 真实编译与端到端冒烟验证程序。
///
/// 验证内容：
/// 1. `Aa4cEngineController` + `IosProximityBridge` + UniFFI 生成的 `aa4c_mobile.swift` 在 Swift 6 下完整编译链接；
/// 2. `MobileEngine.startIos` 启动真实 Rust 引擎，校验 `remote_target_enabled == false`；
/// 3. 校验 iOS 尝试 `services.publish` 被引擎拒绝为 `unsupported`；
/// 4. 校验 `proximity.handoff` 回调 Swift 平台桥并返回 `submitted` + `delivered_verified == false`；
/// 5. 校验 `handleEnterBackground()` / `handleEnterForeground()` 正确触发 `lifecycle.background` / `lifecycle.foreground` 事件并优雅关停。
@main
struct SwiftFfiSmokeMain {
    static func main() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("aa4c-swift-smoke-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)

        let sampleFile = tmp.appendingPathComponent("trip-photo.jpg")
        try Data("swift-ffi-smoke-photo".utf8).write(to: sampleFile)

        final class Collector: @unchecked Sendable {
            let lock = NSLock()
            var handedOffCount = 0
            var events: [String] = []
        }
        let collector = Collector()

        let bridge = IosProximityBridge(
            initialLanAvailable: true,
            systemHandoffAvailable: true,
            handoffPresenter: { urls in
                collector.lock.lock()
                collector.handedOffCount += urls.count
                collector.lock.unlock()
                return .submitted(detail: "Mock UIActivityViewController presented (\(urls.count) files)")
            }
        )

        let controller = try Aa4cEngineController(
            dataDir: tmp.appendingPathComponent("data", isDirectory: true),
            saveDir: tmp.appendingPathComponent("inbox", isDirectory: true),
            deviceName: "iPhone-Smoke",
            proximityBridge: bridge
        )
        defer { controller.shutdown() }

        controller.setEventObserver { ev in
            collector.lock.lock()
            collector.events.append(ev.kind)
            collector.lock.unlock()
        }

        // 1. 命令注册表完整可读且包含 S15 新增的 send.queue 命令。
        let cmdsJson = try controller.commandsJson()
        precondition(cmdsJson.contains("\"send.queue\""), "missing send.queue command")
        precondition(cmdsJson.contains("\"proximity.handoff\""), "missing proximity.handoff command")

        // 2. status.show 必须诚实报告 remote_target_enabled = false。
        let statusJson = try controller.runCommand("status.show")
        let statusObj = try JSONSerialization.jsonObject(with: Data(statusJson.utf8)) as? [String: Any]
        precondition((statusObj?["remote_target_enabled"] as? Bool) == false, "iOS must disable remote_target_enabled")

        // 3. services.publish 必须被拒绝为 unsupported（验证 MobileError.CommandFailed 使用 detail 字段）。
        var rejectedUnsupported = false
        do {
            _ = try controller.runCommand(
                "services.publish",
                params: ["name": "ssh", "target_addr": "127.0.0.1:22"]
            )
        } catch let MobileError.CommandFailed(code, _, _, _) {
            rejectedUnsupported = (code == "unsupported")
        }
        precondition(rejectedUnsupported, "iOS must reject services.publish with unsupported")

        // 3b. 非标准前缀链接必须被严格拦截（不再靠子串模糊匹配）。
        var rejectedBadLink = false
        do {
            _ = try controller.openConfirmedLink("https://evil.example/s/#fake")
        } catch let MobileError.CommandFailed(code, _, _, _) {
            rejectedBadLink = (code == "invalid_params")
        }
        precondition(rejectedBadLink, "must reject non-aa4c.com link prefixes")

        // 3c. syncActiveSpaces 在零空间时应返回 true 且详细状态为 idle；
        // 创建仅本机且含未确认本地文件的空间后，syncActiveSpacesDetailed 必须报 waiting_peer（绝不误报确认）！
        let idleReport = controller.syncActiveSpacesDetailed()
        precondition(idleReport.status == "idle" && idleReport.isFullyConfirmedOrIdle, "expected idle when no spaces exist")
        precondition(controller.syncActiveSpaces(), "syncActiveSpaces should succeed when no spaces exist")

        let spRaw = try controller.runCommand("spaces.create", params: ["name": "iOS相册测试"])
        let spObj = try JSONSerialization.jsonObject(with: Data(spRaw.utf8)) as? [String: Any]
        let spaceId = spObj?["space_id"] as? String ?? ""
        precondition(!spaceId.isEmpty, "space_id expected")
        let fldDir = tmp.appendingPathComponent("ios-folder", isDirectory: true)
        try FileManager.default.createDirectory(at: fldDir, withIntermediateDirectories: true)
        try Data("ios-photo-bytes".utf8).write(to: fldDir.appendingPathComponent("photo1.jpg"))
        _ = try controller.runCommand(
            "folders.create",
            params: [
                "space_id": spaceId,
                "name": "相册",
                "sync_mode": "full",
                "local_path": fldDir.path,
            ]
        )
        let waitingReport = controller.syncActiveSpacesDetailed()
        precondition(waitingReport.status == "waiting_peer", "unconfirmed local photo with 0 peers must report waiting_peer, got \(waitingReport.status)")
        precondition(waitingReport.unconfirmedFiles == 1, "expected 1 unconfirmed file")
        precondition(!controller.syncActiveSpaces(), "syncActiveSpaces must return false while photo awaits target confirmation")

        // 3d. 连续 3 次重复上报相同能力，不应触发任何额外 proximity.routes_changed 事件。
        collector.lock.lock()
        let beforeRoutes = collector.events.filter { $0 == "proximity.routes_changed" }.count
        collector.lock.unlock()
        controller.refreshCapabilities()
        controller.refreshCapabilities()
        controller.refreshCapabilities()
        Thread.sleep(forTimeInterval: 0.15)
        collector.lock.lock()
        let afterRoutes = collector.events.filter { $0 == "proximity.routes_changed" }.count
        collector.lock.unlock()
        precondition(afterRoutes == beforeRoutes, "identical capability refresh must not emit duplicate events")

        // 4. proximity.handoff 经 Swift 桥回调且绝不伪造送达。
        let handoffJson = try controller.runCommand(
            "proximity.handoff",
            params: ["paths": [sampleFile.path]]
        )
        let handoffObj = try JSONSerialization.jsonObject(with: Data(handoffJson.utf8)) as? [String: Any]
        precondition((handoffObj?["status"] as? String) == "submitted", "expected submitted status")
        precondition((handoffObj?["delivered_verified"] as? Bool) == false, "must not fake delivery verification")
        collector.lock.lock()
        let handed = collector.handedOffCount
        collector.lock.unlock()
        precondition(handed == 1, "expected handoff presenter called once")

        // 5. 前后台生命周期事件完整送达 Swift 监听者。
        _ = controller.handleEnterBackground()
        _ = controller.handleEnterForeground()

        let deadline = Date().addingTimeInterval(2.0)
        var sawBoth = false
        while Date() < deadline {
            collector.lock.lock()
            sawBoth = collector.events.contains("lifecycle.background")
                && collector.events.contains("lifecycle.foreground")
            collector.lock.unlock()
            if sawBoth { break }
            Thread.sleep(forTimeInterval: 0.02)
        }
        precondition(sawBoth, "expected lifecycle.background and lifecycle.foreground events in Swift")

        print("Swift FFI smoke passed: iOS engine started, remote target disabled, AirDrop handoff & lifecycle verified.")
    }
}
