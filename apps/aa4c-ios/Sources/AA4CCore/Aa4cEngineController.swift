import Foundation

/// 将 UniFFI 后台事件线程安全转发给上层 SwiftUI / 测试观察者。
private final class EventListenerAdapter: MobileEventListener, @unchecked Sendable {
    private let handler: @Sendable (MobileEvent) -> Void

    init(handler: @escaping @Sendable (MobileEvent) -> Void) {
        self.handler = handler
    }

    func onEvent(event: MobileEvent) {
        handler(event)
    }
}

/// AA4C iOS 原生薄壳引擎控制器（ADR 0001 / S15）。
///
/// 全部业务逻辑与授权决策 100% 委托给 Rust 引擎命令注册表（`MobileEngine.runCommand`）；
/// 本类只负责：
/// 1. 以 `MobileEngine.startIos` 启动引擎（强制 `remote_target_enabled = false`，只作前台远程发起端）；
/// 2. 将 `IosProximityBridge` 探测到的实时网络能力上报给引擎（由引擎去重避免自触发循环）；
/// 3. 对接 iOS 前后台生命周期与 `BGProcessingTask` 空间同步。
public final class Aa4cEngineController: @unchecked Sendable {
    public let engine: MobileEngine
    public let proximityBridge: IosProximityBridge

    private let lock = NSLock()
    private var eventObserver: (@Sendable (MobileEvent) -> Void)?

    public init(
        dataDir: URL,
        saveDir: URL,
        deviceName: String,
        proximityBridge: IosProximityBridge
    ) throws {
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: saveDir, withIntermediateDirectories: true)

        self.proximityBridge = proximityBridge
        self.engine = try MobileEngine.startIos(
            dataDir: dataDir.path,
            deviceName: deviceName,
            saveDir: saveDir.path,
            bridge: proximityBridge
        )

        self.engine.reportProximityCapabilities(caps: proximityBridge.probeCapabilities())
        proximityBridge.setCapabilitiesObserver { [weak self] caps in
            self?.engine.reportProximityCapabilities(caps: caps)
        }

        self.engine.subscribeEvents(
            listener: EventListenerAdapter { [weak self] event in
                guard let self else { return }
                self.lock.lock()
                let obs = self.eventObserver
                self.lock.unlock()
                obs?(event)
            }
        )
    }

    public func setEventObserver(_ observer: @escaping @Sendable (MobileEvent) -> Void) {
        lock.lock()
        eventObserver = observer
        lock.unlock()
    }

    public func commandsJson() throws -> String {
        try engine.commandsJson()
    }

    public func runCommand(
        _ commandId: String,
        params: [String: Any] = [:],
        humanPresent: Bool = true
    ) throws -> String {
        let jsonData = try JSONSerialization.data(withJSONObject: params, options: [])
        let jsonStr = String(data: jsonData, encoding: .utf8) ?? "{}"
        return try engine.runCommand(
            commandId: commandId,
            paramsJson: jsonStr,
            humanPresent: humanPresent
        )
    }

    public func refreshCapabilities() {
        engine.reportProximityCapabilities(caps: proximityBridge.probeCapabilities())
    }

    /// iOS 退入后台：关闭前台临时本地端口转发并由引擎广播 `lifecycle.background` 事件。
    @discardableResult
    public func handleEnterBackground() -> UInt32 {
        engine.enterBackground()
    }

    /// iOS 回到前台：刷新近场能力、由引擎广播 `lifecycle.foreground` 并重投积压队列。
    @discardableResult
    public func handleEnterForeground() -> UInt32 {
        refreshCapabilities()
        return engine.enterForeground()
    }

    /// 离线预览邀请链接、一次性发送链接或设备加入码元数据（绝不联网、绝不消耗，P0-04 / P1-01）。
    public func previewLink(_ rawLink: String) throws -> String {
        let trimmed = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("https://aa4c.com/s/#"), trimmed.count > "https://aa4c.com/s/#".count {
            return try runCommand("share.preview", params: ["link": trimmed], humanPresent: true)
        }
        if trimmed.hasPrefix("https://aa4c.com/i/#"), trimmed.count > "https://aa4c.com/i/#".count {
            return try runCommand("contacts.invite.preview", params: ["link": trimmed], humanPresent: true)
        }
        if trimmed.hasPrefix("aa4c://join#"), trimmed.count > "aa4c://join#".count {
            return try runCommand("devices.join.preview", params: ["code": trimmed], humanPresent: true)
        }
        throw MobileError.CommandFailed(
            code: "invalid_params",
            detail: "链接必须以 https://aa4c.com/i/#、https://aa4c.com/s/# 或 aa4c://join# 开头且包含完整片段",
            hint: "请从原消息完整复制包含 # 及之后内容的网址或加入码",
            retryable: false
        )
    }

    /// 邀请方人工批准或拒绝入站联系人邀请申请（`contacts.invite.approve`，P0-04）。
    public func approveContactInvite(approvalId: String, approve: Bool) throws -> String {
        try runCommand(
            "contacts.invite.approve",
            params: [
                "approval_id": approvalId,
                "approve": approve,
            ],
            humanPresent: true
        )
    }

    /// 在新设备上生成 5 分钟有效的一次性加入码（`devices.join.code`，P1-01）。
    public func generateDeviceJoinCode() throws -> String {
        try runCommand("devices.join.code", params: [:], humanPresent: true)
    }

    /// 新设备人工确认或拒绝来自主设备的入组请求（`devices.join.confirm`，P1-01）。
    public func confirmDeviceJoin(requestId: String, approve: Bool) throws -> String {
        try runCommand(
            "devices.join.confirm",
            params: [
                "approval_id": requestId,
                "approve": approve,
            ],
            humanPresent: true
        )
    }

    /// 打开邀请链接、一次性发送链接或设备加入码（严格校验完整前缀；应在用户核对预览后在后台线程调用）。
    public func openConfirmedLink(_ rawLink: String) throws -> String {
        let trimmed = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("https://aa4c.com/s/#"), trimmed.count > "https://aa4c.com/s/#".count {
            return try runCommand("share.accept", params: ["link": trimmed], humanPresent: true)
        }
        if trimmed.hasPrefix("https://aa4c.com/i/#"), trimmed.count > "https://aa4c.com/i/#".count {
            return try runCommand("contacts.invite.accept", params: ["link": trimmed], humanPresent: true)
        }
        if trimmed.hasPrefix("aa4c://join#"), trimmed.count > "aa4c://join#".count {
            return try runCommand("devices.join.approve", params: ["code": trimmed], humanPresent: true)
        }
        throw MobileError.CommandFailed(
            code: "invalid_params",
            detail: "链接必须以 https://aa4c.com/i/#、https://aa4c.com/s/# 或 aa4c://join# 开头且包含完整片段",
            hint: "请从原消息完整复制包含 # 及之后内容的网址或加入码",
            retryable: false
        )
    }

    /// 供 `BGProcessingTask` 与前台补传调用：遍历全部未退出的活跃空间并执行 `folders.sync`。
    /// 任一活跃空间同步失败时返回 `false`，绝不吞错报成功。
    public func syncActiveSpaces() -> Bool {
        guard let raw = try? runCommand("spaces.list", params: [:], humanPresent: false),
              let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let spaces = obj["spaces"] as? [[String: Any]]
        else {
            return false
        }
        var allOk = true
        for sp in spaces {
            if (sp["left"] as? Bool) == true { continue }
            guard let spaceId = sp["space_id"] as? String, !spaceId.isEmpty else { continue }
            if (try? runCommand("folders.sync", params: ["space_id": spaceId], humanPresent: false)) == nil {
                allOk = false
            }
        }
        return allOk
    }

    /// 在 iOS 前台为「我的设备」打开只监听 `127.0.0.1` 的远程服务端口转发（供 SSH / SubnetDesk 使用）。
    public func openForegroundTunnel(
        device: String,
        service: String,
        localPort: Int = 0
    ) throws -> String {
        try runCommand(
            "tunnel.open",
            params: [
                "device": device,
                "service": service,
                "local_port": localPort,
            ],
            humanPresent: true
        )
    }

    public func closeTunnel(id: String) throws -> String {
        try runCommand("tunnel.close", params: ["tunnel": id], humanPresent: true)
    }

    public func shutdown() {
        engine.shutdown()
    }
}
