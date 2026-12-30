#if canImport(SwiftUI) && canImport(PhotosUI) && canImport(UIKit)
import PhotosUI
import SwiftUI
import UIKit

/// AA4C iOS 四页原生薄壳主界面（SwiftUI，ADR 0001 / book/src/surfaces/mobile.md）。
///
/// 全部用户操作一律调用 `controller.runCommand(...)`，绝不在界面层写路径选择或安全策略：
/// - 首页：PHPicker 选图、目标设备选择、当面发送（近场路径）与发送队列；
/// - 收到的：可交互的接收/拒绝按钮与「打开 AA4C 才能收」诚实提示；
/// - 空间：共享空间创建与手动触发同步；
/// - 设备与设置：我的设备、前台远程访问发起端（只监听 `127.0.0.1`）与主动点「粘贴链接」。
struct ContentView: View {
    @ObservedObject var model: Aa4cAppModel

    @State private var selectedPhotoItems: [PhotosPickerItem] = []
    @State private var selectedTarget: String = ""
    @State private var newSpaceName: String = ""
    @State private var tunnelDevice: String = ""
    @State private var tunnelService: String = "ssh"
    @State private var queueTarget: String = ""
    @State private var queueText: String = ""
    @State private var showScanner: Bool = false

    var body: some View {
        if let err = model.initError, model.controller == nil {
            VStack(spacing: 16) {
                Text("AA4C 引擎未能启动").font(.title2.bold())
                Text(err).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                Button("重试启动") { model.startEngine() }
                    .buttonStyle(.borderedProminent)
            }
            .padding(24)
        } else {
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
    }

    private var homeTab: some View {
        NavigationStack {
            List {
                Section {
                    Text(model.statusBanner)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("选文件与接收目标") {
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

                    TextField("接收目标（选「用 AA4C 接收」时必填）", text: $selectedTarget)
                    ForEach(parsedPeerOptions(), id: \.target) { opt in
                        Button {
                            selectedTarget = opt.target
                        } label: {
                            HStack {
                                Text(opt.label)
                                Spacer()
                                if selectedTarget == opt.target {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                }

                Section("当面发送路径") {
                    ForEach(parsedRoutes(), id: \.id) { route in
                        let needsTarget = (route.id == "aa4c_direct")
                        let canSend = route.available
                            && !model.stagedPaths.isEmpty
                            && (!needsTarget || !selectedTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        VStack(alignment: .leading, spacing: 6) {
                            Text(route.labelZh).font(.headline)
                            Text(route.available ? route.security : "当前不可用：\(route.unavailableReason)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if route.available && !model.stagedPaths.isEmpty {
                                Button(needsTarget && selectedTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "请先选择接收目标" : "使用此方式发送") {
                                    executeProximityRoute(route)
                                }
                                .disabled(!canSend)
                                .buttonStyle(.borderedProminent)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("离线排队发送（对方上线后自动重投）") {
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
                    Text("iOS 限制应用在后台常驻监听且 AA4C 无推送服务器：请打开并保持本 App 在前台以接收新文件；发端使用离线发送队列（send.queue）时将在本机上线后自动重投。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("待确认的请求") {
                    let pending = parsedPendingInbox()
                    if pending.isEmpty {
                        Text("当前没有待确认的发送请求。").foregroundStyle(.secondary)
                    } else {
                        ForEach(pending, id: \.transferId) { item in
                            VStack(alignment: .leading, spacing: 8) {
                                Text("来自 \(item.fromDevice)（\(item.relation)）").font(.headline)
                                Text(item.summary).font(.caption).foregroundStyle(.secondary)
                                HStack {
                                    Button("接收") {
                                        handleInboxDecision(item: item, accept: true)
                                    }
                                    .buttonStyle(.borderedProminent)
                                    Button("拒绝", role: .destructive) {
                                        handleInboxDecision(item: item, accept: false)
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                Section("收件箱快照") {
                    Text(model.inboxJson)
                        .font(.caption2.monospaced())
                }
            }
            .navigationTitle("收到的")
            .refreshable { model.refreshAllReadOnly() }
        }
    }

    private var spacesTab: some View {
        NavigationStack {
            List {
                Section("新建共享空间") {
                    TextField("空间名称（如：全家相册）", text: $newSpaceName)
                    Button("创建空间") {
                        guard let controller = model.controller else { return }
                        let name = newSpaceName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !name.isEmpty else { return }
                        do {
                            _ = try controller.runCommand("spaces.create", params: ["name": name])
                            newSpaceName = ""
                            model.statusBanner = "已创建空间「\(name)」"
                            model.refreshAllReadOnly()
                        } catch {
                            model.statusBanner = "创建失败：\(error.localizedDescription)"
                        }
                    }
                    Button("立即同步全部活跃空间") {
                        guard let controller = model.controller else { return }
                        let ok = controller.syncActiveSpaces()
                        model.statusBanner = ok ? "已完成活跃空间同步。" : "部分空间同步失败，请稍后重试。"
                        model.refreshAllReadOnly()
                    }
                }
                Section("已加入空间") {
                    Text(model.spacesJson)
                        .font(.caption2.monospaced())
                }
            }
            .navigationTitle("空间")
            .refreshable { model.refreshAllReadOnly() }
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
                        guard let controller = model.controller else { return }
                        do {
                            let res = try controller.openForegroundTunnel(
                                device: tunnelDevice.trimmingCharacters(in: .whitespacesAndNewlines),
                                service: tunnelService.trimmingCharacters(in: .whitespacesAndNewlines)
                            )
                            model.statusBanner = "远程转发已打开：\(res)"
                            model.refreshAllReadOnly()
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
                            guard let controller = model.controller else { return }
                            do {
                                let res = try controller.openConfirmedLink(model.incomingLink)
                                model.statusBanner = "已打开链接：\(res)"
                                model.refreshAllReadOnly()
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
            .refreshable { model.refreshAllReadOnly() }
        }
    }

    private struct RouteItem {
        let id: String
        let labelZh: String
        let available: Bool
        let security: String
        let unavailableReason: String
    }

    private struct PeerOption {
        let target: String
        let label: String
    }

    private struct PendingInboxItem {
        let transferId: String
        let fromDevice: String
        let relation: String
        let summary: String
    }

    private func parsedPeerOptions() -> [PeerOption] {
        var out: [PeerOption] = []
        var seen = Set<String>()
        if let data = model.nearbyJson.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let peers = obj["peers"] as? [[String: Any]]
        {
            for p in peers {
                guard let fp = p["device_fingerprint"] as? String, !fp.isEmpty, seen.insert(fp).inserted else { continue }
                let name = p["display_name"] as? String ?? fp
                let rel = p["relation"] as? String ?? "stranger"
                out.append(PeerOption(target: fp, label: "\(name) [\(rel)] (\(fp))"))
            }
        }
        if let data = model.devicesJson.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let devices = obj["devices"] as? [[String: Any]]
        {
            for d in devices {
                if (d["is_self"] as? Bool) == true || (d["revoked"] as? Bool) == true { continue }
                guard let fp = d["device_fingerprint"] as? String, !fp.isEmpty, seen.insert(fp).inserted else { continue }
                let name = d["name"] as? String ?? fp
                out.append(PeerOption(target: "my:\(fp)", label: "\(name) [我的设备] (\(fp))"))
            }
        }
        return out
    }

    private func parsedPendingInbox() -> [PendingInboxItem] {
        guard let data = model.inboxJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let pending = obj["pending"] as? [[String: Any]]
        else { return [] }
        return pending.compactMap { item in
            guard let tid = item["transfer_id"] as? String, !tid.isEmpty else { return nil }
            let from = item["from_device"] as? String ?? "未知设备"
            let rel = item["relation"] as? String ?? "stranger"
            let text = item["text"] as? String ?? ""
            let files = item["files"] as? [String] ?? []
            let summary = !text.isEmpty ? "文字：\(text)" : "文件数：\(files.count)"
            return PendingInboxItem(transferId: tid, fromDevice: from, relation: rel, summary: summary)
        }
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

    private func handleInboxDecision(item: PendingInboxItem, accept: Bool) {
        guard let controller = model.controller else { return }
        let cmd: String
        if !accept {
            cmd = "inbox.reject"
        } else if item.relation == "stranger" || item.relation == "web_drop" {
            cmd = "inbox.accept_stranger"
        } else {
            cmd = "inbox.accept"
        }
        do {
            _ = try controller.runCommand(cmd, params: ["transfer": item.transferId])
            model.statusBanner = accept ? "已确认接收 \(item.transferId)" : "已拒绝 \(item.transferId)"
            model.refreshAllReadOnly()
        } catch {
            model.statusBanner = "操作失败：\(error.localizedDescription)"
        }
    }

    private func executeProximityRoute(_ route: RouteItem) {
        guard let controller = model.controller else { return }
        do {
            let res: String
            if route.id == "system_handoff" {
                res = try controller.runCommand(
                    "proximity.handoff",
                    params: ["paths": model.stagedPaths]
                )
            } else {
                var params: [String: Any] = [
                    "route_id": route.id,
                    "paths": model.stagedPaths,
                ]
                if route.id == "aa4c_direct" {
                    params["to"] = selectedTarget.trimmingCharacters(in: .whitespacesAndNewlines)
                }
                res = try controller.runCommand("proximity.send", params: params)
            }
            model.statusBanner = "已执行 \(route.labelZh)：\(res)"
            model.refreshAllReadOnly()
        } catch {
            model.statusBanner = "执行失败：\(error.localizedDescription)"
        }
    }

    private func enqueueSend() {
        guard let controller = model.controller else { return }
        let target = queueTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }
        var params: [String: Any] = ["to": target]
        if !model.stagedPaths.isEmpty {
            params["paths"] = model.stagedPaths
        } else {
            params["text"] = queueText
        }
        do {
            let res = try controller.runCommand("send.queue", params: params)
            model.statusBanner = "已加入发送队列：\(res)"
            queueText = ""
            model.refreshAllReadOnly()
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
