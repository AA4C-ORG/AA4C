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
/// 2. 将 `IosProximityBridge` 探测到的实时网络能力上报给引擎；
/// 3. 对接 iOS 前后台生命周期（切后台调用 `enterBackground()` 释放临时本地端口转发，回前台自动重投队列）。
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

    /// 打开邀请链接或一次性发送链接（由用户点「粘贴链接」或 Universal Links 人工确认后调用）。
    public func openConfirmedLink(_ rawLink: String) throws -> String {
        let trimmed = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        let cmd = trimmed.contains("/s/#") ? "share.accept" : "contacts.invite.accept"
        return try runCommand(cmd, params: ["link": trimmed], humanPresent: true)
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
