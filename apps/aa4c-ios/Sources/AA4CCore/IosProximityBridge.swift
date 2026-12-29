import Foundation
#if canImport(Network)
import Network
#endif

/// iOS 窄平台近场适配器（ADR 0001 / book/src/network/proximity.md）。
///
/// 职责仅限两件事：
/// 1. 经 Apple `Network.framework` (`NWPathMonitor`) 实时探测当前 Wi-Fi / 有线局域网可用性，
///    严禁按机型名称或系统版本号猜测；
/// 2. 在用户显式选择「用系统直接发送」时回调注入的 `UIActivityViewController`（含 AirDrop）展示器，
///    且仅返回 `.submitted` 或 `.cancelled`，绝不伪造「对方已收到」。
public final class IosProximityBridge: MobilePlatformBridge, @unchecked Sendable {
    public typealias HandoffPresenter = @Sendable ([URL]) -> MobileHandoffOutcome

    private let lock = NSLock()
    private var lanAvailable: Bool
    private let systemHandoffAvailable: Bool
    private let handoffPresenter: HandoffPresenter
    private var onCapabilitiesChanged: (@Sendable (MobileProximityCapabilities) -> Void)?

    #if canImport(Network)
    private let pathMonitor: NWPathMonitor
    private let monitorQueue = DispatchQueue(label: "com.aa4c.ios.network-monitor")
    #endif

    public init(
        initialLanAvailable: Bool = true,
        systemHandoffAvailable: Bool = true,
        handoffPresenter: @escaping HandoffPresenter
    ) {
        self.lanAvailable = initialLanAvailable
        self.systemHandoffAvailable = systemHandoffAvailable
        self.handoffPresenter = handoffPresenter

        #if canImport(Network)
        let monitor = NWPathMonitor()
        self.pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let isLan = path.status == .satisfied
                && (path.usesInterfaceType(.wifi) || path.usesInterfaceType(.wiredEthernet))
            let callback: (@Sendable (MobileProximityCapabilities) -> Void)?
            let caps: MobileProximityCapabilities
            self.lock.lock()
            self.lanAvailable = isLan
            callback = self.onCapabilitiesChanged
            caps = self.buildCapabilitiesLocked()
            self.lock.unlock()
            callback?(caps)
        }
        monitor.start(queue: monitorQueue)
        #endif
    }

    deinit {
        #if canImport(Network)
        pathMonitor.cancel()
        #endif
    }

    public func setCapabilitiesObserver(
        _ observer: @escaping @Sendable (MobileProximityCapabilities) -> Void
    ) {
        lock.lock()
        onCapabilitiesChanged = observer
        let current = buildCapabilitiesLocked()
        lock.unlock()
        observer(current)
    }

    public func probeCapabilities() -> MobileProximityCapabilities {
        lock.lock()
        defer { lock.unlock() }
        return buildCapabilitiesLocked()
    }

    private func buildCapabilitiesLocked() -> MobileProximityCapabilities {
        MobileProximityCapabilities(
            lanAvailable: lanAvailable,
            wifiDirectAvailable: false,
            wifiDirectReason: "iOS 不公开通用 Wi-Fi Direct 建组 API，请使用同一 Wi-Fi 或系统 AirDrop",
            localHotspotAvailable: false,
            localHotspotReason: "iOS 不允许应用以代码创建临时个人热点",
            systemHandoffAvailable: systemHandoffAvailable,
            systemHandoffLabel: "用系统直接发送（AirDrop / 系统分享）",
            systemHandoffReason: systemHandoffAvailable ? nil : "当前运行环境没有可用的系统分享面板"
        )
    }

    public func prepareLocalIpLink(kind: MobileLocalLinkKind) -> MobilePreparedLocalLink {
        let reason: String
        switch kind {
        case .wifiDirect:
            reason = "iOS 平台未公开通用 Wi-Fi Direct 建组接口，请在同一 Wi-Fi 下直接发送或使用系统 AirDrop"
        case .localHotspot:
            reason = "iOS 平台不支持应用直接创建临时热点，请先在系统设置开启个人热点再扫码收发"
        }
        return MobilePreparedLocalLink(
            ok: false,
            bindAddr: nil,
            networkName: nil,
            passphrase: nil,
            instructionsZh: "",
            errorReason: reason
        )
    }

    public func handoffFiles(paths: [String]) -> MobileHandoffOutcome {
        guard !paths.isEmpty else {
            return .failed(reason: "未提供可交给系统分享面板的文件")
        }
        let urls = paths.map { URL(fileURLWithPath: $0) }
        return handoffPresenter(urls)
    }

    public func cancelProximity() {
        // iOS 系统分享面板由用户直接在系统 UI 取消，这里无需额外清理 P2P 组。
    }
}
