#if canImport(UIKit)
@preconcurrency import AVFoundation
@preconcurrency import BackgroundTasks
import Foundation
import SwiftUI
import UIKit

/// iOS 系统分享面板（`UIActivityViewController`，含 AirDrop）真调起桥接。
///
/// 严格遵守 `book/src/network/proximity.md`：只报告系统返回的「已提交」或「用户取消」，
/// 绝不假装知晓 AirDrop 逐字节进度或宣称「对方已收到」。
public enum IosActivityHandoff {
    public static func present(urls: [URL]) -> MobileHandoffOutcome {
        let semaphore = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable {
            var outcome: MobileHandoffOutcome = .failed(reason: "无法获取前台窗口展示系统分享面板")
        }
        let box = Box()

        DispatchQueue.main.async {
            guard let scene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene })
                .first(where: { $0.activationState == .foregroundActive }),
                let rootVC = scene.windows.first(where: { $0.isKeyWindow })?.rootViewController
            else {
                semaphore.signal()
                return
            }

            let presenter = topViewController(from: rootVC)
            let activityVC = UIActivityViewController(activityItems: urls, applicationActivities: nil)
            activityVC.completionWithItemsHandler = { activityType, completed, _, error in
                if let error {
                    box.outcome = .failed(reason: error.localizedDescription)
                } else if completed {
                    let target = activityType?.rawValue ?? "系统分享面板"
                    box.outcome = .submitted(detail: "已交给 iOS 系统处理（\(target)，共 \(urls.count) 个文件）")
                } else {
                    box.outcome = .cancelled
                }
                semaphore.signal()
            }
            if let popover = activityVC.popoverPresentationController {
                popover.sourceView = presenter.view
                popover.sourceRect = CGRect(
                    x: presenter.view.bounds.midX,
                    y: presenter.view.bounds.midY,
                    width: 1,
                    height: 1
                )
            }
            presenter.present(activityVC, animated: true)
        }

        _ = semaphore.wait(timeout: .now() + 180)
        return box.outcome
    }

    @MainActor
    private static func topViewController(from root: UIViewController) -> UIViewController {
        var current = root
        while let presented = current.presentedViewController {
            current = presented
        }
        return current
    }
}

/// iOS `BGProcessingTask` 空间相册补传调度器（结项 #15：后台尽力补传 + 回前台补传，真实反馈成败）。
public enum IosCameraUploadScheduler {
    public static let taskIdentifier = "com.aa4c.ios.camera-upload"

    public static func register(onRun: @escaping @Sendable () -> Bool) {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: taskIdentifier, using: nil) { task in
            scheduleNext()
            guard let processingTask = task as? BGProcessingTask else {
                task.setTaskCompleted(success: false)
                return
            }
            let taskBox = SendableBox(value: processingTask)
            processingTask.expirationHandler = {
                taskBox.value.setTaskCompleted(success: false)
            }
            DispatchQueue.global(qos: .utility).async {
                let ok = onRun()
                taskBox.value.setTaskCompleted(success: ok)
            }
        }
    }

    private final class SendableBox<T>: @unchecked Sendable {
        let value: T
        init(value: T) { self.value = value }
    }

    public static func scheduleNext() {
        let req = BGProcessingTaskRequest(identifier: taskIdentifier)
        req.requiresNetworkConnectivity = true
        req.requiresExternalPower = false
        req.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(req)
    }
}

/// iOS 相机二维码扫描薄视图（用于加入设备、加联系人、扫码收发）。
struct QrScannerSheet: UIViewControllerRepresentable {
    let onScanned: @MainActor (String) -> Void

    func makeUIViewController(context: Context) -> QrScannerViewController {
        QrScannerViewController(onScanned: onScanned)
    }

    func updateUIViewController(_ uiViewController: QrScannerViewController, context: Context) {}
}

final class QrScannerViewController: UIViewController, @preconcurrency AVCaptureMetadataOutputObjectsDelegate {
    private let onScanned: @MainActor (String) -> Void
    private let session = AVCaptureSession()
    private var didDeliver = false

    init(onScanned: @escaping @MainActor (String) -> Void) {
        self.onScanned = onScanned
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input)
        else { return }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.frame = view.layer.bounds
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        final class SessionBox: @unchecked Sendable {
            let session: AVCaptureSession
            init(_ session: AVCaptureSession) { self.session = session }
        }
        let box = SessionBox(session)
        DispatchQueue.global(qos: .userInitiated).async {
            box.session.startRunning()
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        session.stopRunning()
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !didDeliver,
              let first = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              let payload = first.stringValue
        else { return }
        didDeliver = true
        session.stopRunning()
        onScanned(payload)
    }
}
#endif
