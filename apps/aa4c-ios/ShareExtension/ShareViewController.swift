#if canImport(UIKit)
import Foundation
import UIKit
import UniformTypeIdentifiers

/// iOS 系统共享扩展（Share Extension，book/src/surfaces/mobile.md）。
///
/// 职责仅限把其他 App 分享过来的文件复制到 App Group 共享暂存目录，
/// 再唤起主 App `aa4c://share-staged` 由 Rust 引擎完成后续路径选择与发送；
/// 不在扩展里运行完整引擎，也不写业务选择策略。
final class ShareViewController: UIViewController {
    private let appGroupId = "group.com.aa4c.ios"

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        stageSharedItemsAndOpenHostApp()
    }

    private func stageSharedItemsAndOpenHostApp() {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupId
        ) else {
            extensionContext?.completeRequest(returningItems: nil)
            return
        }
        let stagingDir = container.appendingPathComponent("shared-staging", isDirectory: true)
        try? FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)

        let items = extensionContext?.inputItems as? [NSExtensionItem] ?? []
        let group = DispatchGroup()

        for item in items {
            for provider in item.attachments ?? [] {
                if provider.hasItemConformingToTypeIdentifier(UTType.item.identifier) {
                    group.enter()
                    provider.loadFileRepresentation(forTypeIdentifier: UTType.item.identifier) { url, _ in
                        defer { group.leave() }
                        guard let src = url else { return }
                        let safeName = src.lastPathComponent.replacingOccurrences(
                            of: #"[^a-zA-Z0-9._\-\u{4e00}-\u{9fa5}]"#,
                            with: "_",
                            options: .regularExpression
                        )
                        let dest = stagingDir.appendingPathComponent("\(Int(Date().timeIntervalSince1970))_\(safeName)")
                        try? FileManager.default.copyItem(at: src, to: dest)
                    }
                }
            }
        }

        group.notify(queue: .main) { [weak self] in
            self?.openHostApp()
            self?.extensionContext?.completeRequest(returningItems: nil)
        }
    }

    private func openHostApp() {
        guard let url = URL(string: "aa4c://share-staged") else { return }
        var responder: UIResponder? = self
        while let current = responder {
            if let application = current as? UIApplication {
                application.open(url, options: [:], completionHandler: nil)
                return
            }
            responder = current.next
        }
    }
}
#endif
