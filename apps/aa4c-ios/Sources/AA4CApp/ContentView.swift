#if canImport(SwiftUI) && canImport(PhotosUI) && canImport(UIKit)
import PhotosUI
import SwiftUI
import UIKit

/// AA4C iOS 四页原生薄壳主界面（SwiftUI，ADR 0001 / book/src/surfaces/mobile.md）。
///
/// 全部用户操作一律调用 `model.controller.runCommand(...)`，绝不在界面层写路径选择或安全策略：
/// - 首页：PHPicker 选图、当面发送（近场路径）与发送队列；
/// - 收到的：收件箱确认与「打开 AA4C 才能收」诚实提示（结项 #15）；
/// - 空间：共享空间与相册自动上传；
/// - 设备与设置：我的设备、**前台远程访问发起端**（只监听 `127.0.0.1`）与主动点「粘贴链接」。
struct ContentView: View {
    @ObservedObject var model: Aa4cAppModel

    @State private var selectedPhotoItems: [PhotosPickerItem] = []
    @State private var newSpaceName: String = ""
    @State private var tunnelDevice: String = ""
    @State private var tunnelService: String = "ssh"
    @State private var queueTarget: String = ""
    @State private var queueText: String = ""
    @State private var showScanner: Bool = false

    var body: some View {
        TabView {
            homeTab
                .tabItem { Label("首页", systemImage: "paperplane") }
            inboxTab
                .tabItem { Label("收到的", systemImage: "tray.and.arrow.down") }
            spacesTab
                .tabItem { Label("空间", systemImage: "folder.badge.person.crop") }
            settingsTab
                .tabItem { Label("设备与设置", systemImage: "gearshape") }
        }
        .sheet(isPresented: $showScanner) {
            QrScannerSheet { scanned in
                model.incomingLink = scanned
                model.statusBanner = "已扫码获取链接，请在「设备与设置」确认打开。"
                showScanner = false
            }
        }
        .onChange(of: selectedPhotoItems) { items in
            Task { await importPickedPhotos(items) }
        }
    }

    private var homeTab: some View {
        NavigationStack {
            List {
                Section {
                    Text(model.statusBanner)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("选文件与当面发送") {
                    PhotosPicker(
                        selection: $selectedPhotoItems,
                        maxSelectionCount: 30,
                        matching: .any(of: [.images, .videos])
                    ) {
                        Label("从系统相册选取照片/视频", systemImage: "photo.on.rectangle")
                    }

                    if !model.stagedPaths.isEmpty {
                        HStack {
                            Text("已待发送：\(model.stagedPaths.count) 项")
                            Spacer()
                            Button("清空", role: .destructive) {
                                model.stagedPaths.removeAll()
                            }
                        }
                    }

                    ForEach(parsedRoutes(), id: \.id) { route in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(route.labelZh).font(.headline)
                            Text(route.available ? route.security : "当前不可用：\(route.unavailableReason)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if route.available && !model.stagedPaths.isEmpty {
                                Button("使用此方式发送") {
                                    executeProximityRoute(route)
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("离线排队发送（对方打开 AA4C 自动重投）") {
                    TextField("目标设备（如 my:MacBook）", text: $queueTarget)
                    TextField("文字内容（或使用已选文件）", text: $queueText)
                    Button("加入发送队列") {
                        enqueueSend()
                    }
                    Text(model.queueJson)
                        .font(.caption2.monospaced())
                }
            }
            .navigationTitle("AA4C")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showScanner = true } label: { Image(systemName: "qrcode.viewfinder") }
                }
            }
        }
    }

    private var inboxTab: some View {
        NavigationStack {
            List {
                Section("iOS 接收说明") {
                    Text("iOS 限制应用在后台常驻监听：AA4C 无推送服务器，请保持本 App 打开在前台接收新文件；电脑端发送若本机未打开会自动排队并在本机打开后重投。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Section("收件箱快照") {
                    Text(model.inboxJson)
                        .font(.caption2.monospaced())
                }
            }
            .navigationTitle("收到的")
            .refreshable { model.refreshAll() }
        }
    }

    private var spacesTab: some View {
        NavigationStack {
            List {
                Section("新建共享空间") {
                    TextField("空间名称（如：全家相册）", text: $newSpaceName)
                    Button("创建空间") {
                        let name = newSpaceName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !name.isEmpty else { return }
                        do {
                            _ = try model.controller.runCommand("spaces.create", params: ["name": name])
                            newSpaceName = ""
                            model.statusBanner = "已创建空间「\(name)」"
                            model.refreshAll()
                        } catch {
                            model.statusBanner = "创建失败：\(error.localizedDescription)"
                        }
                    }
                }
                Section("已加入空间") {
                    Text(model.spacesJson)
                        .font(.caption2.monospaced())
                }
            }
            .navigationTitle("空间")
            .refreshable { model.refreshAll() }
        }
    }

    private var settingsTab: some View {
        NavigationStack {
            List {
                Section("前台远程访问发起端（仅 127.0.0.1，切后台自动断开）") {
                    Text("iPhone 不作为远程访问目标（services.publish 已禁用），仅在前台作为发起端将家里 NAS / 电脑的服务接到本机 127.0.0.1 端口供 SSH 或 SubnetDesk 连接。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("目标我的设备（如 Home-NAS）", text: $tunnelDevice)
                    TextField("服务名（如 ssh / remote-desktop）", text: $tunnelService)
                    Button("在前台打开端口转发") {
                        do {
                            let res = try model.controller.openForegroundTunnel(
                                device: tunnelDevice.trimmingCharacters(in: .whitespacesAndNewlines),
                                service: tunnelService.trimmingCharacters(in: .whitespacesAndNewlines)
                            )
                            model.statusBanner = "远程转发已打开：\(res)"
                            model.refreshAll()
                        } catch {
                            model.statusBanner = "打开转发失败：\(error.localizedDescription)"
                        }
                    }
                    Text(model.tunnelsJson)
                        .font(.caption2.monospaced())
                }

                Section("粘贴邀请链接 / 一次性发送链接") {
                    TextField("https://aa4c.com/i/#... 或 /s/#...", text: $model.incomingLink)
                    HStack {
                        Button("粘贴链接") {
                            // 仅在用户主动点「粘贴」时读取剪贴板，绝不静默读取（mobile.md）。
                            if let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
                               !text.isEmpty
                            {
                                model.incomingLink = text
                                model.statusBanner = "已粘贴链接，请核对后点「确认打开」。"
                            }
                        }
                        Spacer()
                        Button("确认打开") {
                            do {
                                let res = try model.controller.openConfirmedLink(model.incomingLink)
                                model.statusBanner = "已打开链接：\(res)"
                                model.refreshAll()
                            } catch {
                                model.statusBanner = "打开链接失败：\(error.localizedDescription)"
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                Section("我的设备与引擎状态") {
                    Text(model.devicesJson).font(.caption2.monospaced())
                    Text(model.statusJson).font(.caption2.monospaced())
                }
            }
            .navigationTitle("设备与设置")
            .refreshable { model.refreshAll() }
        }
    }

    private struct RouteItem {
        let id: String
        let labelZh: String
        let available: Bool
        let security: String
        let unavailableReason: String
    }

    private func parsedRoutes() -> [RouteItem] {
        guard let data = model.routesJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let arr = obj["routes"] as? [[String: Any]]
        else { return [] }
        return arr.compactMap { dict in
            guard let id = dict["id"] as? String else { return nil }
            return RouteItem(
                id: id,
                labelZh: dict["label_zh"] as? String ?? id,
                available: dict["available"] as? Bool ?? false,
                security: dict["security"] as? String ?? "",
                unavailableReason: dict["unavailable_reason"] as? String ?? ""
            )
        }
    }

    private func executeProximityRoute(_ route: RouteItem) {
        do {
            let res: String
            if route.id == "system_handoff" {
                res = try model.controller.runCommand(
                    "proximity.handoff",
                    params: ["paths": model.stagedPaths]
                )
            } else {
                res = try model.controller.runCommand(
                    "proximity.send",
                    params: ["route_id": route.id, "paths": model.stagedPaths]
                )
            }
            model.statusBanner = "已执行 \(route.labelZh)：\(res)"
            model.refreshAll()
        } catch {
            model.statusBanner = "执行失败：\(error.localizedDescription)"
        }
    }

    private func enqueueSend() {
        let target = queueTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }
        var params: [String: Any] = ["to": target]
        if !model.stagedPaths.isEmpty {
            params["paths"] = model.stagedPaths
        } else {
            params["text"] = queueText
        }
        do {
            let res = try model.controller.runCommand("send.queue", params: params)
            model.statusBanner = "已加入发送队列：\(res)"
            queueText = ""
            model.refreshAll()
        } catch {
            model.statusBanner = "排队失败：\(error.localizedDescription)"
        }
    }

    private func importPickedPhotos(_ items: [PhotosPickerItem]) async {
        guard !items.isEmpty else { return }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("picked-media", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var added = 0
        for (idx, item) in items.enumerated() {
            if let data = try? await item.loadTransferable(type: Data.self) {
                let dest = dir.appendingPathComponent("photo_\(Int(Date().timeIntervalSince1970))_\(idx).bin")
                if (try? data.write(to: dest)) != nil {
                    model.stagedPaths.append(dest.path)
                    added += 1
                }
            }
        }
        if added > 0 {
            model.statusBanner = "已通过 PHPicker 选取 \(added) 项媒体文件。"
        }
    }
}
#endif
