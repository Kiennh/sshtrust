import AppKit
import SSHTrustKit
import SSHTrustMacCore
import SwiftUI

// MARK: - Thành phần dùng chung

struct EnvTag: View {
    let env: String
    var color: Color {
        switch env {
        case ServerEnv.prod: return .red
        case ServerEnv.staging: return .orange
        default: return .green
        }
    }
    var body: some View {
        Text(SSHCommand.clean(env).uppercased())
            .font(.system(size: 9, weight: .bold))
            .padding(.horizontal, 5).padding(.vertical, 1)
            .background(color.opacity(0.18), in: Capsule())
            .foregroundStyle(color)
    }
}

/// Hộp xác nhận hủy đăng ký, dùng chung cho banner, màn onboarding và tab Thiết bị.
extension View {
    func unenrollDialog(_ model: AppModel, isPresented: Binding<Bool>) -> some View {
        confirmationDialog("Hủy đăng ký thiết bị ở CA đang chọn? Thiết bị bị thu hồi ở CA và khóa trên máy bị xóa; phải đăng ký lại và chờ admin duyệt.",
                           isPresented: isPresented) {
            Button("Hủy đăng ký", role: .destructive) { Task { await model.unenroll() } }
            Button("Chỉ xóa trên máy (không thu hồi ở CA)", role: .destructive) { Task { await model.unenroll(localOnly: true) } }
        }
    }
}

/// Chọn CA đang làm việc (Trạng thái, đăng nhập, đăng ký). Chỉ hiện khi có nhiều hơn một CA.
struct CAPicker: View {
    @ObservedObject var model: AppModel
    var body: some View {
        Picker("CA", selection: Binding(get: { model.selectedProfile ?? "" }, set: { model.selectProfile($0) })) {
            ForEach(model.profiles) { p in
                Text("\(SSHCommand.clean(p.name)) — \(SSHCommand.clean(p.caURL))").tag(p.name)
            }
        }
        .disabled(model.busy != nil)
    }
}

struct BannerView: View {
    @ObservedObject var model: AppModel
    @State private var confirmUnenroll = false
    var body: some View {
        if let b = model.banner {
            HStack(alignment: .top, spacing: 6) {
                Image(systemName: b.kind == .error ? "exclamationmark.triangle.fill" : "info.circle.fill")
                    .foregroundStyle(b.kind == .error ? .red : .blue)
                VStack(alignment: .leading, spacing: 4) {
                    Text(b.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if b.kind == .error, model.canUnenroll {
                        Button("Hủy đăng ký (unenroll)…", role: .destructive) { confirmUnenroll = true }
                            .controlSize(.small).disabled(model.busy != nil)
                    }
                }
                Spacer(minLength: 0)
                Button { model.dismissBanner() } label: { Image(systemName: "xmark") }.buttonStyle(.plain)
            }
            .padding(8)
            .background((b.kind == .error ? Color.red : Color.blue).opacity(0.12), in: RoundedRectangle(cornerRadius: 6))
            .unenrollDialog(model, isPresented: $confirmUnenroll)
        }
    }
}

/// Đăng nhập / đăng ký thiết bị / chờ duyệt ở CA đang chọn: dùng cả ở menu và cửa sổ chính.
struct OnboardingView: View {
    @ObservedObject var model: AppModel
    @State private var name = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if model.profiles.isEmpty {
                Text("Chưa có CA nào. Thêm địa chỉ CA trong tab Cài đặt.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                if model.profiles.count > 1 { CAPicker(model: model) }
                if let p = model.profiles.first(where: { $0.name == model.selectedProfile }), model.profiles.count > 1 {
                    Text("Đăng nhập và đăng ký thiết bị với CA \(SSHCommand.clean(p.name)).").font(.caption).foregroundStyle(.secondary)
                }
                stageContent
            }
        }
    }

    @ViewBuilder private var stageContent: some View {
        switch model.stage {
        case .signedOut:
            Text("Đăng nhập bằng tài khoản công ty để bắt đầu. Trình duyệt hệ thống sẽ mở trang Keycloak.")
                .font(.callout).foregroundStyle(.secondary)
            Button("Đăng nhập") { NSApp.activate(ignoringOtherApps: true); Task { await model.signIn() } }
                .buttonStyle(.borderedProminent).disabled(model.busy != nil)
        case .needsEnroll:
            Text("Đăng ký máy này với CA đang chọn. Khóa được tạo trong Keychain; thiết bị cần admin duyệt trước khi xin được chứng chỉ.")
                .font(.callout).foregroundStyle(.secondary)
            TextField("Tên thiết bị", text: $name).textFieldStyle(.roundedBorder)
                .onAppear { if name.isEmpty { name = model.defaultDeviceName } }
            Button("Đăng ký thiết bị") { Task { await model.enroll(name: name) } }
                .buttonStyle(.borderedProminent).disabled(model.busy != nil || name.trimmingCharacters(in: .whitespaces).isEmpty)
        case .pending(let id):
            HStack { ProgressView().controlSize(.small); Text("Đang chờ admin duyệt thiết bị…") }
            Text("Mã thiết bị: \(id)").font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            Text("App tự kiểm tra lại mỗi vài giây.").font(.caption).foregroundStyle(.secondary)
            Button("Kiểm tra ngay") { Task { await model.refreshStatus() } }
        case .revoked:
            Text("Thiết bị này đã bị thu hồi. Dùng \"Quên thiết bị\" ở tab Trạng thái rồi đăng ký lại.")
                .font(.callout).foregroundStyle(.red)
            Button("Hủy đăng ký (unenroll)", role: .destructive) { Task { await model.unenroll(localOnly: true) } }
                .disabled(model.busy != nil)
        case .ready:
            EmptyView()
        }
    }
}

/// Một dòng server: một tài khoản trên một server, thuộc một CA.
struct ServerRowItem: Identifiable {
    let entry: ServerEntry
    let account: MyAccount
    var id: String { entry.id + "|" + account.account }
}

/// Tiêu đề nhóm của một CA trong danh sách server. Hiện khi có nhiều CA; CA chưa sẵn sàng ghi rõ lý do.
struct CAGroupHeader: View {
    let profile: CAProfile
    let stage: Stage?

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("CA \(SSHCommand.clean(profile.name))").font(.caption.bold())
            Text(SSHCommand.clean(profile.caURL)).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
            if stage?.isReady != true {
                Text(stage?.title ?? Stage.signedOut.title).font(.caption2).foregroundStyle(.orange)
            }
        }
        .padding(.top, 6)
    }
}

/// Danh sách server nhóm theo CA (theo thứ tự profile). Một CA không có server thì không hiện nhóm, trừ khi nó chưa sẵn sàng.
struct GroupedServerRows: View {
    @ObservedObject var model: AppModel
    let rows: [ServerRowItem]

    var body: some View {
        ForEach(model.profiles) { p in
            let mine = rows.filter { $0.entry.profile == p.name }
            let stage = model.stages[p.name]
            if model.profiles.count > 1, !mine.isEmpty || stage?.isReady != true {
                CAGroupHeader(profile: p, stage: stage)
            }
            ForEach(mine) { r in ServerRow(model: model, row: r) }
        }
    }
}

// MARK: - Menu bar

struct MenuView: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var rows: [ServerRowItem] {
        model.visibleServers.flatMap { e in model.usableAccounts(e.server).map { ServerRowItem(entry: e, account: $0) } }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: model.tray.symbol)
                Text(model.tray.label).font(.headline)
                Spacer()
                if let b = model.busy { ProgressView().controlSize(.small).help(b) }
            }
            BannerView(model: model)
            if model.hasReadyProfile { serverList } else { OnboardingView(model: model) }
            Divider()
            HStack {
                Button("Cửa sổ chính") { show("main") }
                Spacer()
                Button("Thoát") { NSApp.terminate(nil) }
            }
        }
        .padding(12)
        .frame(width: 360)
    }

    @ViewBuilder var serverList: some View {
        TextField("Tìm server, địa chỉ hoặc account", text: $model.query).textFieldStyle(.roundedBorder)
        if rows.isEmpty {
            Text(model.servers.isEmpty ? MacLocalization.text("mac.app.no_servers_granted") : MacLocalization.text("mac.app.no_match"))
                .font(.callout).foregroundStyle(.secondary)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    GroupedServerRows(model: model, rows: rows)
                }
            }.frame(maxHeight: 320)
        }
        HStack {
            Text(model.lastFetch.map { MacLocalization.text("mac.app.last_fetch", $0.formatted(.relative(presentation: .named))) } ?? MacLocalization.text("mac.app.not_fetched"))
                .font(.caption).foregroundStyle(.secondary)
            if model.rejectedServerCount > 0 {
                Text("· \(model.rejectedServerCount) server bị bỏ (dữ liệu không an toàn)").font(.caption).foregroundStyle(.orange)
            }
            Spacer()
            Button { Task { await model.refreshServers(force: true) } } label: { Image(systemName: "arrow.clockwise") }
                .buttonStyle(.borderless).help("Làm mới danh sách")
        }
    }

    private func show(_ id: String) {
        openWindow(id: id)
        NSApp.activate(ignoringOtherApps: true)
    }
}

struct ServerRow: View {
    @ObservedObject var model: AppModel
    let row: ServerRowItem
    @State private var hover = false
    @State private var copied = false

    var body: some View {
        let a = row.account
        let s = row.entry.server
        let hwBlocked = a.hardwareKeyRequired && !model.hardwareKeyUsable(profile: row.entry.profile)
        HStack(spacing: 4) {
        Button {
            Task { await model.connect(server: row.entry, account: a.account) }
        } label: {
            HStack(spacing: 6) {
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text("\(a.account)@\(SSHCommand.clean(s.name))").font(.system(.body, design: .monospaced))
                        EnvTag(env: s.env)
                    }
                    // Đích kết nối (address của CA nếu có); hostname là định danh host, hiện kèm khi có address.
                    Text(ServerLogic.endpoint(s)).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                        .textSelection(.enabled)
                    if !s.description.isEmpty {
                        Text(SSHCommand.clean(s.description)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer()
                if hwBlocked {
                    Label("Cần khóa phần cứng", systemImage: "lock.fill").labelStyle(.iconOnly).foregroundStyle(.secondary)
                        .help("Account này không cấp cho khóa phần mềm; thiết bị này chưa được CA công nhận là khóa phần cứng")
                } else if a.sensitive {
                    Label("MFA", systemImage: "person.badge.key.fill").foregroundStyle(.orange).font(.caption)
                        .help("Cần xác thực MFA khi đăng nhập; nếu CA từ chối, đăng nhập lại và hoàn tất MFA")
                }
            }
            .padding(.horizontal, 6).padding(.vertical, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(hover ? Color.accentColor.opacity(0.15) : .clear, in: RoundedRectangle(cornerRadius: 5))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(hwBlocked || model.busy != nil)
        .onHover { hover = $0 }
        Button {
            Task {
                guard let cmd = await model.sshCommandLine(server: row.entry, account: a.account) else { return }
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(cmd, forType: .string)
                copied = true
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                copied = false
            }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
                .foregroundStyle(copied ? .green : .secondary)
                .frame(width: 22, height: 22)
        }
        .buttonStyle(.borderless)
        .help("Sao chép lệnh ssh để chạy ở terminal khác (xin chứng chỉ nếu cần)")
        .disabled(hwBlocked || model.busy != nil)
        }
    }
}

// MARK: - Cửa sổ chính

struct MainView: View {
    @ObservedObject var model: AppModel
    var body: some View {
        TabView {
            ServersTab(model: model).tabItem { Label("Máy chủ", systemImage: "server.rack") }
            StatusTab(model: model).tabItem { Label("Trạng thái", systemImage: "checkmark.shield") }
            AuditTab(model: model).tabItem { Label("Nhật ký của tôi", systemImage: "list.bullet.rectangle") }
            SettingsTab(model: model).tabItem { Label("Cài đặt", systemImage: "gearshape") }
        }
        .frame(minWidth: 620, minHeight: 460)
        .padding(.top, 6)
    }
}

/// Server list as its own tab, so connecting does not depend on the menu bar icon.
struct ServersTab: View {
    @ObservedObject var model: AppModel

    var rows: [ServerRowItem] {
        model.visibleServers.flatMap { e in model.usableAccounts(e.server).map { ServerRowItem(entry: e, account: $0) } }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            BannerView(model: model)
            if !model.hasReadyProfile {
                GroupBox { OnboardingView(model: model).padding(4).frame(maxWidth: .infinity, alignment: .leading) }
                Spacer()
            } else {
                HStack {
                    TextField("Tìm server, địa chỉ hoặc account", text: $model.query).textFieldStyle(.roundedBorder)
                    Button { Task { await model.refreshServers(force: true) } } label: { Image(systemName: "arrow.clockwise") }
                        .help("Làm mới danh sách")
                    if let b = model.busy { ProgressView().controlSize(.small).help(b) }
                }
                if rows.isEmpty {
                    Text(model.servers.isEmpty ? MacLocalization.text("mac.app.no_servers_granted") : MacLocalization.text("mac.app.no_match"))
                        .foregroundStyle(.secondary)
                    Spacer()
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 2) {
                            GroupedServerRows(model: model, rows: rows)
                        }
                    }
                }
                HStack {
                    Text(model.lastFetch.map { MacLocalization.text("mac.app.last_fetch", $0.formatted(.relative(presentation: .named))) } ?? MacLocalization.text("mac.app.not_fetched"))
                        .font(.caption).foregroundStyle(.secondary)
                    if model.rejectedServerCount > 0 {
                        Text("· \(model.rejectedServerCount) server bị bỏ (dữ liệu không an toàn)").font(.caption).foregroundStyle(.orange)
                    }
                    Spacer()
                    Text("Bấm một dòng để xin chứng chỉ (từ đúng CA của server) và mở Terminal.").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding()
        .task { if model.hasReadyProfile && model.servers.isEmpty { await model.refreshServers(force: false) } }
    }
}

struct StatusTab: View {
    @ObservedObject var model: AppModel
    @State private var confirmForget = false
    @State private var confirmUnenroll = false

    /// Issuer/client_id do CLI lấy từ CA (chỉ đọc): hiện giá trị CLI đang dùng nếu đã biết.
    private var issuerLabel: String {
        model.resolvedIssuer.map { MacLocalization.text("mac.app.from_ca", $0) } ?? MacLocalization.text("mac.app.issuer_unknown")
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                BannerView(model: model)
                if model.profiles.isEmpty {
                    GroupBox { Text("Chưa có CA nào. Thêm địa chỉ CA trong tab Cài đặt.").foregroundStyle(.secondary).padding(4).frame(maxWidth: .infinity, alignment: .leading) }
                } else {
                    GroupBox("Trạng thái") {
                        VStack(alignment: .leading, spacing: 6) {
                            if model.profiles.count > 1 { CAPicker(model: model) }
                            LabeledContent("Giai đoạn", value: model.stage.title)
                            LabeledContent("CA", value: model.selectedProfile == nil ? "—" : model.settings.caURL)
                            LabeledContent("Keycloak", value: issuerLabel)
                            if let cid = model.resolvedClientID { LabeledContent("Client ID", value: MacLocalization.text("mac.app.from_ca", cid)) }
                            LabeledContent("Thiết bị", value: model.settings.deviceName.isEmpty ? "—" : model.settings.deviceName)
                            LabeledContent("Khóa", value: model.keyStatus.label)
                            Text(model.keyStatus.attestationLine(attested: model.currentDeviceAttested)).font(.caption).foregroundStyle(.secondary)
                        }.frame(maxWidth: .infinity, alignment: .leading).padding(4)
                    }
                }
                if model.selectedProfile != nil, !model.stage.isReady {
                    GroupBox { OnboardingView(model: model).padding(4).frame(maxWidth: .infinity, alignment: .leading) }
                }

                GroupBox("Thiết bị của tôi (CA đang chọn)") {
                    if model.devices.isEmpty { Text("Chưa có thiết bị.").foregroundStyle(.secondary).padding(4) }
                    else {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(model.devices) { d in
                                HStack {
                                    Image(systemName: d.id == model.settings.deviceID ? "desktopcomputer" : "iphone")
                                    Text(SSHCommand.clean(d.name)).fontWeight(d.id == model.settings.deviceID ? .semibold : .regular)
                                    Text(d.platform).foregroundStyle(.secondary)
                                    Spacer()
                                    Text(d.status).font(.caption).padding(.horizontal, 6).padding(.vertical, 1)
                                        .background(color(d.status).opacity(0.2), in: Capsule())
                                }
                            }
                        }.padding(4).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                GroupBox("Chứng chỉ trên máy (mọi CA)") {
                    if model.certs.isEmpty { Text("Chưa có chứng chỉ. Mở tab Máy chủ và bấm một server để xin.").foregroundStyle(.secondary).padding(4) }
                    else {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(model.certs.enumerated()), id: \.offset) { _, c in
                                HStack {
                                    Text(SSHCommand.clean(c.principals.joined(separator: ", "))).font(.system(.body, design: .monospaced))
                                    Spacer()
                                    Text(c.remaining().map { $0 > 0 ? MacLocalization.text("mac.app.remaining", ServerLogic.humanDuration($0)) : MacLocalization.text("mac.app.expired") } ?? MacLocalization.text("mac.app.no_expiry"))
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }.padding(4).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                HStack {
                    Button("Làm mới") { Task { await model.refreshStatus(); await model.refreshServers(force: true) } }
                    Spacer()
                    Button("Hủy đăng ký (unenroll)…", role: .destructive) { confirmUnenroll = true }
                        .disabled(!model.canUnenroll || model.busy != nil)
                    Button("Quên thiết bị…", role: .destructive) { confirmForget = true }
                        .disabled(model.settings.deviceID.isEmpty)
                    Button("Đăng xuất") { Task { await model.signOut() } }.disabled(model.stage == .signedOut)
                }
            }.padding()
        }
        .confirmationDialog("Xóa khóa và thông tin thiết bị của CA đang chọn trên máy này? Bạn phải đăng ký lại và chờ admin duyệt.",
                            isPresented: $confirmForget) {
            Button("Quên thiết bị", role: .destructive) { Task { await model.forgetDevice() } }
        }
        .unenrollDialog(model, isPresented: $confirmUnenroll)
        .task { model.recomputeTray(); await model.refreshStatus() }
    }

    func color(_ s: String) -> Color { s == "active" ? .green : s == "pending" ? .orange : .red }
}

struct AuditTab: View {
    @ObservedObject var model: AppModel
    var body: some View {
        VStack(alignment: .leading) {
            BannerView(model: model)
            HStack {
                Text("Hoạt động gần đây của tài khoản bạn ở CA đang chọn").font(.headline)
                Spacer()
                Button { Task { await model.loadAudit() } } label: { Image(systemName: "arrow.clockwise") }
            }
            if model.stage == .signedOut {
                Text("Đăng nhập để xem nhật ký.").foregroundStyle(.secondary)
                Spacer()
            } else if model.auditEvents.isEmpty {
                Text(model.busy == nil ? MacLocalization.text("mac.app.no_events") : MacLocalization.text("mac.app.loading")).foregroundStyle(.secondary)
                Spacer()
            } else {
                List {
                    ForEach(model.auditEvents) { e in
                        HStack(alignment: .firstTextBaseline) {
                            Text(e.at.formatted(date: .abbreviated, time: .standard)).font(.caption).foregroundStyle(.secondary).frame(width: 150, alignment: .leading)
                            Text(SSHCommand.clean(e.action)).frame(width: 130, alignment: .leading)
                            Text(target(e)).font(.system(.body, design: .monospaced)).lineLimit(1)
                            Spacer()
                            Text(SSHCommand.clean(e.result)).font(.caption)
                                .foregroundStyle(e.result == "success" || e.result == "ok" ? .green : .red)
                        }
                    }
                    if model.auditNextCursor != nil {
                        Button("Tải thêm") { Task { await model.loadAudit(more: true) } }
                    }
                }
            }
        }
        .padding()
        .task { if model.auditEvents.isEmpty { await model.loadAudit() } }
    }

    func target(_ e: AuditEvent) -> String {
        let s = SSHCommand.clean(e.server), a = SSHCommand.clean(e.account)
        if !s.isEmpty { return a.isEmpty ? s : "\(a)@\(s)" }
        return SSHCommand.clean(e.targetID)
    }
}

/// Cài đặt: danh sách CA (chọn, mặc định, xóa), thêm CA, và tùy chọn khóa dùng chung.
struct SettingsTab: View {
    @ObservedObject var model: AppModel
    @State private var newURL = ""
    @State private var newName = ""
    @State private var formError: String?
    @State private var removing: CAProfile?

    /// Lý do địa chỉ CA đang nhập không dùng được (http tới máy ngoài, sai định dạng...); nil = hợp lệ hoặc chưa nhập.
    private var urlProblem: String? {
        let t = newURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { return nil }
        do { try ProfileLayout.checkCAURL(t); return nil } catch { return AppModel.message(for: error) }
    }

    var body: some View {
        Form {
            Section {
                if model.profiles.isEmpty {
                    Text("Chưa có CA nào.").foregroundStyle(.secondary)
                }
                ForEach(model.profiles) { p in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(SSHCommand.clean(p.name)).font(.system(.body, design: .monospaced))
                                if p.name == model.defaultProfile { tag(MacLocalization.text("mac.app.tag_default")) }
                                if p.name == model.selectedProfile { tag(MacLocalization.text("mac.app.tag_selected")) }
                            }
                            Text(SSHCommand.clean(p.caURL)).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                        Spacer()
                        if p.name != model.selectedProfile { Button("Chọn") { model.selectProfile(p.name) } }
                        if p.name != model.defaultProfile {
                            Button("Đặt mặc định") { run { try await model.setDefaultProfile(p.name) } }
                        }
                        Button("Xóa…", role: .destructive) { removing = p }
                    }
                    .disabled(model.busy != nil)
                }
            } header: { Text("CA") } footer: {
                Text("Mỗi CA có đăng nhập, thiết bị, khóa và chứng chỉ riêng. Server của mọi CA sẵn sàng hiện chung một danh sách, nhóm theo CA. Đổi địa chỉ một CA: xóa rồi thêm lại.")
                    .font(.caption)
            }

            Section {
                TextField("Địa chỉ CA (https://…)", text: $newURL)
                TextField("Tên (tùy chọn, ví dụ trust)", text: $newName)
                HStack {
                    if let urlProblem { Text(urlProblem).font(.caption).foregroundStyle(.orange) }
                    Spacer()
                    Button("Thêm CA") {
                        run {
                            try await model.addProfile(url: newURL, name: newName.isEmpty ? nil : newName)
                            newURL = ""; newName = ""
                        }
                    }
                        .disabled(newURL.trimmingCharacters(in: .whitespaces).isEmpty || urlProblem != nil || model.busy != nil)
                }
            } header: { Text("Thêm CA") } footer: {
                Text("Để trống tên thì CLI đặt theo tên máy chủ của CA. Thêm xong, đăng nhập CA đó ở tab Trạng thái.").font(.caption)
            }

            Section {
                Toggle("Ưu tiên Secure Enclave", isOn: Binding(
                    get: { model.settings.preferSecureEnclave },
                    set: { on in Task { await model.setPreferSecureEnclave(on) } }))
                LabeledContent("Khóa của CA đang chọn", value: model.keyStatus.label)
                Text(MacLocalization.text("mac.app.keys_hint", model.keyStatus.reason))
                    .font(.caption).foregroundStyle(.secondary)
            } header: { Text("Khóa") }

            if let formError { Text(formError).foregroundStyle(.red) }
        }
        .formStyle(.grouped)
        .confirmationDialog("Xóa CA này khỏi máy?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            presenting: removing) { p in
            Button("Thu hồi thiết bị ở CA rồi xóa", role: .destructive) { run { try await model.removeProfile(p.name, local: false) } }
            Button("Chỉ xóa trên máy (không thu hồi)", role: .destructive) { run { try await model.removeProfile(p.name, local: true) } }
        } message: { p in
            Text("CA \(SSHCommand.clean(p.name)) sẽ bị xóa khỏi máy này cùng khóa, đăng nhập và chứng chỉ của nó. Cách thứ nhất cần CA truy cập được.")
        }
    }

    private func tag(_ s: String) -> some View {
        Text(s).font(.caption2).padding(.horizontal, 5).padding(.vertical, 1)
            .background(Color.secondary.opacity(0.2), in: Capsule())
    }

    /// Chạy thao tác của model; lỗi hiện ngay dưới form.
    private func run(_ op: @escaping () async throws -> Void) {
        Task {
            do {
                try await op()
                formError = nil
            } catch {
                formError = AppModel.message(for: error)
            }
        }
    }
}
