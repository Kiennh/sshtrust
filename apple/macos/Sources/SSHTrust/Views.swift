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
        confirmationDialog("Hủy đăng ký thiết bị? Thiết bị bị thu hồi ở CA và khóa trên máy bị xóa; phải đăng ký lại và chờ admin duyệt.",
                           isPresented: isPresented) {
            Button("Hủy đăng ký", role: .destructive) { Task { await model.unenroll() } }
            Button("Chỉ xóa trên máy (không thu hồi ở CA)", role: .destructive) { Task { await model.unenroll(localOnly: true) } }
        }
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

/// Đăng nhập / đăng ký thiết bị / chờ duyệt: dùng cả ở menu và cửa sổ chính.
struct OnboardingView: View {
    @ObservedObject var model: AppModel
    @State private var name = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            switch model.stage {
            case .signedOut:
                Text("Đăng nhập bằng tài khoản công ty để bắt đầu. Trình duyệt hệ thống sẽ mở trang Keycloak.")
                    .font(.callout).foregroundStyle(.secondary)
                Button("Đăng nhập") { NSApp.activate(ignoringOtherApps: true); Task { await model.signIn() } }
                    .buttonStyle(.borderedProminent).disabled(model.busy != nil)
            case .needsEnroll:
                Text("Đăng ký máy này. Khóa được tạo trong Keychain; thiết bị cần admin duyệt trước khi xin được chứng chỉ.")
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
                Text("Thiết bị này đã bị thu hồi. Dùng \"Quên thiết bị\" ở cửa sổ chính rồi đăng ký lại.")
                    .font(.callout).foregroundStyle(.red)
                Button("Hủy đăng ký (unenroll)", role: .destructive) { Task { await model.unenroll(localOnly: true) } }
                    .disabled(model.busy != nil)
            case .ready:
                EmptyView()
            }
        }
    }
}

// MARK: - Menu bar

struct MenuView: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    struct Row: Identifiable {
        let server: MyServer
        let account: MyAccount
        var id: String { server.id + "|" + account.account }
    }

    var rows: [Row] {
        model.visibleServers.flatMap { s in model.usableAccounts(s).map { Row(server: s, account: $0) } }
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
            if model.stage.isReady { serverList } else { OnboardingView(model: model) }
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
        TextField("Tìm server hoặc account", text: $model.query).textFieldStyle(.roundedBorder)
        if rows.isEmpty {
            Text(model.servers.isEmpty ? "Bạn chưa được cấp quyền server nào." : "Không có server khớp.")
                .font(.callout).foregroundStyle(.secondary)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(rows) { r in ServerRow(model: model, row: r) }
                }
            }.frame(maxHeight: 320)
        }
        HStack {
            Text(model.lastFetch.map { "Cập nhật \($0.formatted(.relative(presentation: .named)))" } ?? "Chưa tải")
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
    let row: MenuView.Row
    @State private var hover = false
    @State private var copied = false

    var body: some View {
        let a = row.account
        HStack(spacing: 4) {
        Button {
            Task { await model.connect(server: row.server, account: a.account) }
        } label: {
            HStack(spacing: 6) {
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text("\(a.account)@\(SSHCommand.clean(row.server.name))").font(.system(.body, design: .monospaced))
                        EnvTag(env: row.server.env)
                    }
                    if !row.server.description.isEmpty {
                        Text(SSHCommand.clean(row.server.description)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer()
                if a.hardwareKeyRequired {
                    Label("Cần khóa phần cứng", systemImage: "lock.fill").labelStyle(.iconOnly).foregroundStyle(.secondary)
                        .help("Account này không cấp cho khóa phần mềm")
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
        .disabled(a.hardwareKeyRequired || model.busy != nil)
        .onHover { hover = $0 }
        Button {
            Task {
                guard let cmd = await model.sshCommandLine(server: row.server, account: a.account) else { return }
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
        .disabled(a.hardwareKeyRequired || model.busy != nil)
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

    var rows: [MenuView.Row] {
        model.visibleServers.flatMap { s in model.usableAccounts(s).map { MenuView.Row(server: s, account: $0) } }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            BannerView(model: model)
            if !model.stage.isReady {
                GroupBox { OnboardingView(model: model).padding(4).frame(maxWidth: .infinity, alignment: .leading) }
                Spacer()
            } else {
                HStack {
                    TextField("Tìm server hoặc account", text: $model.query).textFieldStyle(.roundedBorder)
                    Button { Task { await model.refreshServers(force: true) } } label: { Image(systemName: "arrow.clockwise") }
                        .help("Làm mới danh sách")
                    if let b = model.busy { ProgressView().controlSize(.small).help(b) }
                }
                if rows.isEmpty {
                    Text(model.servers.isEmpty ? "Bạn chưa được cấp quyền server nào." : "Không có server khớp.")
                        .foregroundStyle(.secondary)
                    Spacer()
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 2) {
                            ForEach(rows) { r in ServerRow(model: model, row: r) }
                        }
                    }
                }
                HStack {
                    Text(model.lastFetch.map { "Cập nhật \($0.formatted(.relative(presentation: .named)))" } ?? "Chưa tải")
                        .font(.caption).foregroundStyle(.secondary)
                    if model.rejectedServerCount > 0 {
                        Text("· \(model.rejectedServerCount) server bị bỏ (dữ liệu không an toàn)").font(.caption).foregroundStyle(.orange)
                    }
                    Spacer()
                    Text("Bấm một dòng để xin chứng chỉ và mở Terminal.").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding()
        .task { if model.stage.isReady && model.servers.isEmpty { await model.refreshServers(force: false) } }
    }
}

struct StatusTab: View {
    @ObservedObject var model: AppModel
    @State private var confirmForget = false
    @State private var confirmUnenroll = false

    /// Ô Nâng cao để trống = CLI lấy issuer từ CA; hiện giá trị CLI đang dùng nếu đã biết.
    private var issuerLabel: String {
        if !model.settings.issuer.isEmpty { return model.settings.issuer }
        if let r = model.resolvedIssuer { return "\(r) (từ CA)" }
        return "tự động từ CA"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                BannerView(model: model)
                GroupBox("Trạng thái") {
                    VStack(alignment: .leading, spacing: 6) {
                        LabeledContent("Giai đoạn", value: model.stage.title)
                        LabeledContent("CA", value: model.settings.caURL)
                        LabeledContent("Keycloak", value: issuerLabel)
                        LabeledContent("Thiết bị", value: model.settings.deviceName.isEmpty ? "—" : model.settings.deviceName)
                        LabeledContent("Khóa", value: model.keyStatus.label)
                        Text(model.keyStatus.attestationLine(attested: model.currentDeviceAttested)).font(.caption).foregroundStyle(.secondary)
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(4)
                }
                if !model.stage.isReady { GroupBox { OnboardingView(model: model).padding(4).frame(maxWidth: .infinity, alignment: .leading) } }

                GroupBox("Thiết bị của tôi") {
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

                GroupBox("Chứng chỉ trên máy") {
                    if model.certs.isEmpty { Text("Chưa có chứng chỉ. Mở tab Máy chủ và bấm một server để xin.").foregroundStyle(.secondary).padding(4) }
                    else {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(model.certs.enumerated()), id: \.offset) { _, c in
                                HStack {
                                    Text(SSHCommand.clean(c.principals.joined(separator: ", "))).font(.system(.body, design: .monospaced))
                                    Spacer()
                                    Text(c.remaining().map { $0 > 0 ? "còn \(ServerLogic.humanDuration($0))" : "đã hết hạn" } ?? "không hết hạn")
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
        .confirmationDialog("Xóa khóa và thông tin thiết bị trên máy này? Bạn phải đăng ký lại và chờ admin duyệt.",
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
                Text("Hoạt động gần đây của tài khoản bạn").font(.headline)
                Spacer()
                Button { Task { await model.loadAudit() } } label: { Image(systemName: "arrow.clockwise") }
            }
            if model.stage == .signedOut {
                Text("Đăng nhập để xem nhật ký.").foregroundStyle(.secondary)
                Spacer()
            } else if model.auditEvents.isEmpty {
                Text(model.busy == nil ? "Chưa có sự kiện." : "Đang tải…").foregroundStyle(.secondary)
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

struct SettingsTab: View {
    @ObservedObject var model: AppModel
    @State private var draft = AppSettings()
    @State private var error: String?
    @State private var saved = false

    var body: some View {
        Form {
            Section {
                TextField("Địa chỉ CA", text: $draft.caURL)
            } header: { Text("Kết nối") } footer: {
                Text("Chỉ cần địa chỉ CA: CLI tự lấy Keycloak và Client ID từ CA.").font(.caption)
            }
            Section {
                TextField("Issuer Keycloak", text: $draft.issuer, prompt: Text("để trống: tự động lấy từ CA"))
                TextField("Client ID", text: $draft.clientID, prompt: Text("để trống: tự động lấy từ CA"))
                TextField("Mẫu host CA (known_hosts)", text: $draft.hostPattern, prompt: Text("để trống: tự động lấy từ CA"))
                if draft.issuer.isEmpty {
                    LabeledContent("Issuer đang dùng", value: model.resolvedIssuer ?? "chưa lấy được từ CA")
                }
            } header: { Text("Nâng cao (tùy chọn)") } footer: {
                Text("Để trống cả ba ô thì CLI tự lấy từ CA. Chỉ nhập khi cần giá trị khác CA công bố. "
                     + "CA cũ chưa có endpoint /v1/client-config: nhập Issuer Keycloak ở đây, nếu không đăng nhập sẽ báo thiếu issuer.")
                    .font(.caption)
            }
            Section {
                Toggle("Ưu tiên Secure Enclave", isOn: $draft.preferSecureEnclave)
                LabeledContent("Khóa của thiết bị", value: model.keyStatus.label)
                Text("Dùng khóa trong chip nếu Mac có (Apple Silicon hoặc Intel có chip T2). Chỉ áp dụng cho lần đăng ký tiếp theo: "
                     + "thiết bị đã đăng ký giữ nguyên loại khóa cho tới khi \"Quên thiết bị\". \(model.keyStatus.reason)")
                    .font(.caption).foregroundStyle(.secondary)
                Text(model.keyStatus.attestationLine(attested: model.currentDeviceAttested)).font(.caption).foregroundStyle(.secondary)
            } header: { Text("Khóa") }
            if draft.isInsecureRemote {
                Text("Cảnh báo: đang dùng http không mã hóa tới máy ngoài. Chỉ dùng cho dev.").foregroundStyle(.orange)
            }
            if let error { Text(error).foregroundStyle(.red) }
            HStack {
                Button("Về mặc định dev") {
                    draft.caURL = AppSettings.defaultCAURL; draft.issuer = ""
                    draft.clientID = ""; draft.hostPattern = ""
                }
                Spacer()
                if saved { Text("Đã lưu").foregroundStyle(.green) }
                Button("Lưu") {
                    Task {
                        do { try await model.apply(settings: draft); error = nil; saved = true }
                        catch { self.error = AppModel.message(for: error); saved = false }
                    }
                }.keyboardShortcut(.defaultAction)
            }
            Text("Đổi CA hoặc Keycloak sẽ đăng xuất và xóa thông tin thiết bị đã lưu. Dev: cần dòng `127.0.0.1 keycloak` trong /etc/hosts.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .formStyle(.grouped)
        .onAppear { draft = model.settings }
    }
}
