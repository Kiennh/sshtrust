import SSHTrustiOSCore
import SSHTrustKit
import SwiftUI
import UIKit

// MARK: - Thành phần dùng chung

struct EnvTag: View {
    let env: String
    var color: Color { env == ServerEnv.prod ? .red : env == ServerEnv.staging ? .orange : .green }
    var body: some View {
        Text(Validation.clean(env).uppercased())
            .font(.system(size: 10, weight: .bold))
            .padding(.horizontal, 6).padding(.vertical, 1)
            .background(color.opacity(0.18), in: Capsule())
            .foregroundColor(color)
    }
}

struct BannerView: View {
    @ObservedObject var model: AppModel
    var body: some View {
        if let b = model.banner {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: b.kind == .error ? "exclamationmark.triangle.fill" : "info.circle.fill")
                    .foregroundColor(b.kind == .error ? .red : .blue)
                Text(b.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Button { model.dismissBanner() } label: { Image(systemName: "xmark") }.buttonStyle(.plain)
            }
            .padding(10)
            .background((b.kind == .error ? Color.red : Color.blue).opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

/// Đặt chuỗi vào clipboard của máy này (không đồng bộ Universal Clipboard), tự hết hạn sau `seconds`.
func copyLocally(_ s: String, expiresIn seconds: TimeInterval = 60) {
    UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: s]],
                                  options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(seconds)])
}

/// Share sheet tự dựng để loại các đích rủi ro (thư, tin nhắn, AirDrop, mạng xã hội, lưu ảnh/sách...).
/// excludedActivityTypes là danh sách chặn nên KHÔNG đầy đủ (extension của app bên thứ ba vẫn có thể hiện ra);
/// vì vậy chỉ dùng cho dữ liệu công khai (chứng chỉ, known_hosts), còn khóa riêng không có nút chia sẻ.
struct ActivityView: UIViewControllerRepresentable {
    let text: String
    static var excluded: [UIActivity.ActivityType] {
        var t: [UIActivity.ActivityType] = [
            .mail, .message, .airDrop, .addToReadingList, .saveToCameraRoll, .openInIBooks, .markupAsPDF,
            .assignToContact, .print, .postToFacebook, .postToTwitter, .postToWeibo, .postToVimeo,
            .postToFlickr, .postToTencentWeibo, .sharePlay,
        ]
        t.append(UIActivity.ActivityType(rawValue: "com.apple.CloudSharingUI.Collaborate"))
        return t
    }
    func makeUIViewController(context: Context) -> UIActivityViewController {
        let c = UIActivityViewController(activityItems: [text], applicationActivities: nil)
        c.excludedActivityTypes = Self.excluded
        return c
    }
    func updateUIViewController(_ c: UIActivityViewController, context: Context) {}
}

// MARK: - Gốc

struct RootView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var external: ExternalStore
    @ObservedObject var history: CommandHistoryStore
    @ObservedObject var shortcuts: ShortcutStore
    var body: some View {
        TabView {
            ServersTab(model: model, external: external, history: history, shortcuts: shortcuts)
                .tabItem { Label("Máy chủ", systemImage: "server.rack") }
            AuditTab(model: model).tabItem { Label("Nhật ký", systemImage: "list.bullet.rectangle") }
            SettingsTab(model: model, external: external, history: history, shortcuts: shortcuts)
                .tabItem { Label("Cài đặt", systemImage: "gearshape") }
        }
    }
}

// MARK: - Nguồn terminal

extension TerminalSource {
    /// Máy chủ của SSHTrust: chứng chỉ do CA cấp.
    @MainActor static func ca(model: AppModel, server: MyServer, account: String) -> TerminalSource {
        TerminalSource(title: "\(account)@\(Validation.clean(server.name))",
                       historyKey: "ca:\(server.name):\(account)",
                       prepare: { _ in await model.prepareTerminal(server: server, account: account).map(TerminalLaunch.trusted) },
                       failureText: { model.banner?.text ?? "Không chuẩn bị được kết nối." })
    }

    /// Máy chủ tự thêm: khóa SSH hoặc mật khẩu, host key ghim.
    @MainActor static func external(store: ExternalStore, server: ExternalServer) -> TerminalSource {
        final class Box { var text = "Không chuẩn bị được kết nối." }
        let box = Box()
        var s = TerminalSource(title: "\(Validation.clean(server.username))@\(Validation.clean(server.name))",
                               historyKey: server.historyKey,
                               needsPassword: store.needsPasswordPrompt(server.id),
                               prepare: { pw in
                                   do { return .external(try store.target(for: server.id, passwordOverride: pw)) }
                                   catch { box.text = AppModel.message(for: error); return nil }
                               },
                               failureText: { box.text })
        s.pinHostKey = { fp, host, port in store.setHostPin(fp, host: host, port: port) }
        return s
    }
}

// MARK: - Onboarding

struct OnboardingView: View {
    @ObservedObject var model: AppModel
    @State private var name = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(model.stage.title, systemImage: "iphone").font(.headline)
            switch model.stage {
            case .signedOut:
                Text("Đăng nhập bằng tài khoản công ty để bắt đầu. Trình duyệt hệ thống sẽ mở trang Keycloak.")
                    .font(.callout).foregroundColor(.secondary)
                Button("Đăng nhập") { Task { await model.signIn() } }
                    .buttonStyle(.borderedProminent).disabled(model.busy != nil)
            case .needsEnroll:
                Text("Đăng ký thiết bị này. \(model.keyStatus.enrollDescription); thiết bị cần admin duyệt trước khi xin được chứng chỉ.")
                    .font(.callout).foregroundColor(.secondary)
                TextField("Tên thiết bị", text: $name).textFieldStyle(.roundedBorder)
                    .onAppear { if name.isEmpty { name = model.defaultDeviceName } }
                Button("Đăng ký thiết bị") { Task { await model.enroll(name: name) } }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.busy != nil || name.trimmingCharacters(in: .whitespaces).isEmpty)
            case .pending(let id):
                HStack { ProgressView(); Text("Đang chờ admin duyệt thiết bị…") }
                Text("Mã thiết bị: \(id)").font(.caption).foregroundColor(.secondary)
                Text("App tự kiểm tra lại mỗi 5 giây.").font(.caption).foregroundColor(.secondary)
                Button("Kiểm tra ngay") { Task { await model.refreshStatus() } }
            case .revoked:
                Text("Thiết bị này đã bị thu hồi. Vào Cài đặt, chọn \"Quên thiết bị\" rồi đăng ký lại.")
                    .font(.callout).foregroundColor(.red)
            case .ready:
                EmptyView()
            }
        }
    }
}

// MARK: - Máy chủ

struct ServersTab: View {
    @ObservedObject var model: AppModel
    @ObservedObject var external: ExternalStore
    @ObservedObject var history: CommandHistoryStore
    @ObservedObject var shortcuts: ShortcutStore
    @State private var connecting: ExternalServer?
    @State private var adding = false
    @State private var editing: ExternalServer?
    @State private var deleting: ExternalServer?

    var body: some View {
        NavigationView {
            List {
                if let _ = model.banner { Section { BannerView(model: model) } }
                ExternalServersSection(external: external, onConnect: { connecting = $0 }, onAdd: { adding = true },
                                       onEdit: { editing = $0 }, onDelete: { deleting = $0 })
                if !model.stage.isReady {
                    Section { OnboardingView(model: model).padding(.vertical, 4) }
                } else if model.rows.isEmpty {
                    Section {
                        Text(model.servers.isEmpty ? "Bạn chưa được cấp quyền server nào." : "Không có server khớp.")
                            .foregroundColor(.secondary)
                    }
                } else {
                    Section(header: Text("Máy chủ của công ty (SSHTrust)"), footer: footer) {
                        ForEach(model.rows) { r in
                            NavigationLink(destination: CertDetailView(model: model, history: history, shortcuts: shortcuts, server: r.server, account: r.account)) {
                                RowView(row: r)
                            }
                            .disabled(r.account.hardwareKeyRequired)
                        }
                    }
                }
            }
            .navigationTitle("Máy chủ")
            .searchable(text: $model.query, prompt: "Tìm server hoặc account")
            .refreshable { await model.refreshStatus(); await model.refreshServers() }
            .overlay { if let b = model.busy { BusyView(text: b) } }
            .fullScreenCover(item: $connecting) { srv in
                TerminalScreen(source: .external(store: external, server: srv), history: history, shortcuts: shortcuts)
            }
            .sheet(isPresented: $adding) { NavigationStack { ExternalServerForm(external: external, server: nil) } }
            .sheet(item: $editing) { s in NavigationStack { ExternalServerForm(external: external, server: s) } }
            .confirmationDialog("Xóa máy chủ \(Validation.clean(deleting?.name ?? ""))? Mật khẩu đã lưu của máy này cũng bị xóa (khóa SSH và lịch sử lệnh giữ nguyên).",
                                isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
                Button("Xóa", role: .destructive) { if let d = deleting { external.deleteServer(d.id) }; deleting = nil }
            }
        }
        .navigationViewStyle(.stack)
    }

    var footer: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(model.lastFetch.map { "Cập nhật \($0.formatted(.relative(presentation: .named)))" } ?? "Chưa tải")
            if model.rejectedServerCount > 0 {
                Text("\(model.rejectedServerCount) server bị bỏ (dữ liệu không an toàn)").foregroundColor(.orange)
            }
        }
    }
}

struct BusyView: View {
    let text: String
    var body: some View {
        VStack(spacing: 8) { ProgressView(); Text(text).font(.footnote) }
            .padding(16).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }
}

struct RowView: View {
    let row: AppModel.Row
    var body: some View {
        let a = row.account
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("\(a.account)@\(Validation.clean(row.server.name))").font(.system(.body, design: .monospaced))
                    EnvTag(env: row.server.env)
                }
                if !row.server.description.isEmpty {
                    Text(Validation.clean(row.server.description)).font(.caption).foregroundColor(.secondary).lineLimit(1)
                }
            }
            Spacer()
            if a.hardwareKeyRequired {
                Image(systemName: "lock.fill").foregroundColor(.secondary) // không cấp cho khóa phần mềm
            } else if a.sensitive {
                Label("MFA", systemImage: "person.badge.key.fill").font(.caption).foregroundColor(.orange)
            }
        }
    }
}

// MARK: - Chi tiết chứng chỉ

struct CertDetailView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var history: CommandHistoryStore
    @ObservedObject var shortcuts: ShortcutStore
    let server: MyServer
    let account: MyAccount
    @State private var bundle: CompatBundle?
    @State private var confirmExport = false
    @State private var copied: String?
    @State private var sharing: String?
    @State private var showTerminal = false

    var held: HeldCert? { model.heldCert(server: server.name, account: account.account) }

    var body: some View {
        List {
            if let _ = model.banner { Section { BannerView(model: model) } }
            Section("Đích") {
                LabeledContent("Server", value: Validation.clean(server.name))
                LabeledContent("Máy", value: "\(Validation.clean(server.hostname)):\(server.port)")
                LabeledContent("Account", value: account.account)
                LabeledContent("Principal", value: Validation.principal(server: server.name, account: account.account))
            }
            if let h = held {
                certSection(h)
                terminalSection
                if model.keyProtection == .secureEnclave { secureEnclaveSection }
                else if model.settings.compatMode { exportSection(h) } else { compatOffSection }
            } else {
                Section {
                    Button("Xin chứng chỉ") { Task { await model.requestCert(server: server, account: account.account) } }
                        .disabled(model.busy != nil)
                } footer: {
                    Text(model.keyProtection == .secureEnclave
                         ? "CA cấp chứng chỉ ngắn hạn cho khóa Secure Enclave của thiết bị này, đúng principal ở trên. Bạn sẽ được hỏi Face ID/Touch ID."
                         : "CA cấp chứng chỉ ngắn hạn cho khóa phần mềm của thiết bị này, đúng principal ở trên.")
                }
            }
        }
        .navigationTitle("\(account.account)@\(Validation.clean(server.name))")
        .navigationBarTitleDisplayMode(.inline)
        .fullScreenCover(isPresented: $showTerminal) {
            TerminalScreen(source: .ca(model: model, server: server, account: account.account), history: history, shortcuts: shortcuts)
        }
        .overlay { if let b = model.busy { BusyView(text: b) } }
        .task { if held == nil { await model.requestCert(server: server, account: account.account) } }
        .confirmationDialog(CompatWarning.title, isPresented: $confirmExport, titleVisibility: .visible) {
            Button("Tôi hiểu rủi ro, tạo khóa tạm", role: .destructive) {
                Task { bundle = await model.exportBundle(server: server, account: account.account) }
            }
            Button("Hủy", role: .cancel) {}
        } message: { Text(CompatWarning.body) }
    }

    func certSection(_ h: HeldCert) -> some View {
        Section("Chứng chỉ") {
            LabeledContent("KeyID", value: Validation.clean(h.cert.keyID))
            LabeledContent("Principals", value: Validation.clean(h.cert.principals.joined(separator: ", ")))
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let left = h.cert.remaining(now: ctx.date)
                LabeledContent("Còn lại", value: left.map { $0 > 0 ? ServerLogic.humanDuration($0) : "đã hết hạn" } ?? "không hết hạn")
                    .foregroundColor((left ?? 1) <= 0 ? .red : .primary)
            }
            Button("Xin lại chứng chỉ") { Task { await model.requestCert(server: server, account: account.account) } }
                .disabled(model.busy != nil)
        }
    }

    var terminalSection: some View {
        Section {
            Button { showTerminal = true } label: { Label("Kết nối", systemImage: "terminal") }
                .disabled(model.busy != nil || !HostPattern.isAcceptable(model.settings.hostPattern))
        } header: { Text("Terminal") } footer: {
            if !HostPattern.isAcceptable(model.settings.hostPattern) {
                Text(TerminalText.needsHostPattern).foregroundColor(.red)
            } else {
                Text("Mở phiên SSH ngay trong app, xác thực bằng chứng chỉ ở trên và khóa của thiết bị (\(model.keyProtection == .secureEnclave ? "trong Secure Enclave, hỏi Face ID/Touch ID" : "khóa phần mềm")). Chỉ kết nối tới máy chủ có chứng chỉ host do host CA của SSHTrust ký; máy khác bị từ chối. App xuống nền thì phiên đóng.")
            }
        }
    }

    var secureEnclaveSection: some View {
        Section {
            Label(TerminalText.secureEnclaveTitle, systemImage: "lock.shield.fill").foregroundColor(.secondary)
            Text(TerminalText.secureEnclaveBody).font(.callout).foregroundColor(.secondary)
        }
    }

    var compatOffSection: some View {
        Section {
            Text("Muốn dùng chứng chỉ này với app SSH khác (Termius...), bật \"Chế độ tương thích\" trong Cài đặt. Mặc định tắt vì phải xuất khóa riêng phần mềm.")
                .font(.callout).foregroundColor(.secondary)
        }
    }

    func exportSection(_ h: HeldCert) -> some View {
        Section {
            Label(CompatWarning.title, systemImage: "exclamationmark.triangle.fill").foregroundColor(.orange)
            if let b = bundle {
                exportRow("Khóa tạm (OpenSSH PEM)", "id_ecdsa", b.privateKeyPEM, secret: true)
                exportRow("Chứng chỉ", "id_ecdsa-cert.pub", b.certificate + "\n", secret: false)
                if let kh = b.knownHosts { exportRow("known_hosts (host CA)", "known_hosts", kh + "\n", secret: false) }
                else if let why = b.knownHostsIssue { Text(why).font(.callout).foregroundColor(.red) }
                Button("Xóa bản xuất khỏi màn hình", role: .destructive) { bundle = nil }
            } else {
                Button("Tạo khóa tạm + chứng chỉ để dùng app khác…") { confirmExport = true }
                    .disabled(model.busy != nil)
            }
        } header: { Text("Chế độ tương thích") } footer: {
            Text("Mỗi lần xuất là một khóa tạm mới, chỉ hợp lệ tới khi chứng chỉ hết hạn và không lưu trong app. Sao chép: chỉ trên máy này, tự xóa sau 60 giây. Khóa riêng không có nút chia sẻ; chỉ chứng chỉ và known_hosts (công khai) mới chia sẻ được.")
        }
    }

    func exportRow(_ title: String, _ file: String, _ text: String, secret: Bool) -> some View {
        HStack {
            Text(title)
            Spacer()
            Button {
                copyLocally(text); copied = file
            } label: { Image(systemName: copied == file ? "checkmark" : "doc.on.doc") }
                .buttonStyle(.borderless)
            if !secret {
                Button { sharing = file } label: { Image(systemName: "square.and.arrow.up") }
                    .buttonStyle(.borderless)
                    .sheet(isPresented: Binding(get: { sharing == file }, set: { if !$0 { sharing = nil } })) {
                        ActivityView(text: text).ignoresSafeArea()
                    }
            }
        }
    }
}

// MARK: - Nhật ký

struct AuditTab: View {
    @ObservedObject var model: AppModel
    var body: some View {
        NavigationView {
            List {
                if let _ = model.banner { Section { BannerView(model: model) } }
                if model.stage == .signedOut {
                    Text("Đăng nhập để xem nhật ký.").foregroundColor(.secondary)
                } else if model.auditEvents.isEmpty {
                    Text(model.busy == nil ? "Chưa có sự kiện." : "Đang tải…").foregroundColor(.secondary)
                } else {
                    ForEach(model.auditEvents) { e in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(Validation.clean(e.action)).font(.subheadline.weight(.semibold))
                                Spacer()
                                Text(Validation.clean(e.result)).font(.caption)
                                    .foregroundColor(e.result == "success" || e.result == "ok" ? .green : .red)
                            }
                            Text(target(e)).font(.system(.caption, design: .monospaced))
                            Text(e.at.formatted(date: .abbreviated, time: .standard)).font(.caption2).foregroundColor(.secondary)
                        }
                    }
                    if model.auditNextCursor != nil {
                        Button("Tải thêm") { Task { await model.loadAudit(more: true) } }
                    }
                }
            }
            .navigationTitle("Nhật ký của tôi")
            .refreshable { await model.loadAudit() }
            .task { if model.auditEvents.isEmpty { await model.loadAudit() } }
        }
        .navigationViewStyle(.stack)
    }

    func target(_ e: AuditEvent) -> String {
        let s = Validation.clean(e.server), a = Validation.clean(e.account)
        if !s.isEmpty { return a.isEmpty ? s : "\(a)@\(s)" }
        return Validation.clean(e.targetID)
    }
}

// MARK: - Cài đặt

struct SettingsTab: View {
    @ObservedObject var model: AppModel
    @ObservedObject var external: ExternalStore
    @ObservedObject var history: CommandHistoryStore
    @ObservedObject var shortcuts: ShortcutStore
    @State private var confirmClearHistory = false
    @State private var confirmWipeExternal = false
    @State private var draft = AppSettings()
    @State private var error: String?
    @State private var saved = false
    @State private var confirmForget = false
    @State private var confirmEndpoints = false
    @State private var confirmResetPin = false

    func field(_ title: String, _ text: Binding<String>, locked: Bool) -> some View {
        HStack {
            if locked {
                LabeledContent(title, value: text.wrappedValue)
                Image(systemName: "lock.fill").foregroundColor(.secondary)
            } else {
                TextField(title, text: text).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
        }
    }

    func save(confirmed: Bool) {
        Task {
            do { try await model.apply(settings: draft, confirmedEndpoints: confirmed); error = nil; saved = true; draft = model.settings }
            catch { self.error = AppModel.message(for: error); saved = false }
        }
    }

    var body: some View {
        NavigationView {
            Form {
                Section {
                    field("Địa chỉ CA", $draft.caURL, locked: draft.caLocked)
                    field("Issuer Keycloak", $draft.issuer, locked: draft.issuerLocked)
                    field("Client ID", $draft.clientID, locked: draft.clientIDLocked)
                    field("Mẫu host CA (known_hosts), ví dụ *.corp.example", $draft.hostPattern, locked: draft.hostPatternLocked)
                    if let p = draft.problem() { Text(p).font(.callout).foregroundColor(draft.hasInsecureEndpoint() ? .red : .orange) }
                    if draft.hostPattern.isEmpty && draft.problem() == nil {
                        Text("Chưa đặt mẫu host: chế độ tương thích sẽ không xuất known_hosts cho tới khi bạn đặt mẫu cụ thể.")
                            .font(.callout).foregroundColor(.orange)
                    }
                } header: { Text("Kết nối") } footer: {
                    Text(draft.caLocked || draft.issuerLocked || draft.clientIDLocked || draft.hostPatternLocked
                         ? "Ô có biểu tượng khóa do tổ chức cấp sẵn, không sửa được."
                         : "Bản phát hành chỉ chấp nhận https. Đổi CA/Issuer sẽ hỏi xác nhận host đích.")
                }
                Section {
                    Toggle("Chế độ tương thích (Termius...)", isOn: $draft.compatMode)
                        .disabled(KeyStatus.make(settings: draft).compatBlocked)
                } header: { Text("Tương thích") } footer: {
                    Text(KeyStatus.make(settings: draft).compatExplanation(compatOn: draft.compatMode))
                }
                Section {
                    Toggle("Ưu tiên Secure Enclave", isOn: $draft.preferSecureEnclave)
                } header: { Text("Khóa") } footer: {
                    Text("Dùng khóa trong chip nếu máy có (iPhone thật; Simulator thì tự dùng khóa phần mềm). Chỉ áp dụng cho lần đăng ký tiếp theo. "
                         + "\(KeyStoreSelection.choose(settings: model.settings).reason)")
                }
                Section {
                    NavigationLink { ShortcutsEditor(store: shortcuts) } label: { Label("Phím tắt bàn phím", systemImage: "keyboard") }
                    NavigationLink { KeysView(external: external) } label: { Label("Khóa SSH của tôi", systemImage: "key") }
                    Toggle("Lưu lịch sử lệnh theo máy chủ", isOn: $history.isEnabled)
                    Button("Xóa toàn bộ lịch sử lệnh…", role: .destructive) { confirmClearHistory = true }
                    Button("Xóa mọi máy chủ ngoài, khóa và mật khẩu…", role: .destructive) { confirmWipeExternal = true }
                        .disabled(external.servers.isEmpty && external.keys.isEmpty)
                } header: { Text("Terminal & máy chủ ngoài") } footer: {
                    Text("Lịch sử lưu trên máy này (mã hóa theo khóa màn hình, không vào bản sao lưu) và bỏ qua dòng gõ ở lời nhắc mật khẩu, trong vim/less..., hoặc bắt đầu bằng dấu cách.")
                }
                Section {
                    Button("Lưu cài đặt") {
                        if model.needsEndpointConfirmation(draft), draft.problem() == nil { confirmEndpoints = true }
                        else { save(confirmed: false) }
                    }
                    .disabled(draft.problem() != nil)
                    if let e = error { Text(e).foregroundColor(.red) }
                    if saved { Text("Đã lưu.").foregroundColor(.green) }
                }
                Section {
                    LabeledContent("Host CA đã ghim", value: model.hostCAPin ?? "chưa có")
                    if model.settings.managed.hostCAFingerprint != nil {
                        Text("Dùng fingerprint host CA cấp sẵn của tổ chức.").font(.callout).foregroundColor(.secondary)
                    }
                    Button("Xóa ghim host CA…", role: .destructive) { confirmResetPin = true }
                        .disabled(model.hostCAPin == nil)
                } header: { Text("Host CA") } footer: {
                    Text("Lần xuất known_hosts đầu tiên ghim fingerprint host CA. Nếu sau đó khác, app từ chối xuất. Chỉ xóa ghim khi quản trị viên xác nhận đã đổi CA.")
                }
                Section("Trạng thái") {
                    LabeledContent("Giai đoạn", value: model.stage.title)
                    LabeledContent("Thiết bị", value: model.settings.deviceName.isEmpty ? "—" : model.settings.deviceName)
                    LabeledContent("Khóa", value: model.keyStatus.label)
                }
                Section {
                    Button("Đăng xuất") { Task { await model.signOut() } }.disabled(model.stage == .signedOut)
                    Button("Quên thiết bị…", role: .destructive) { confirmForget = true }
                        .disabled(model.settings.deviceID.isEmpty)
                }
            }
            .navigationTitle("Cài đặt")
            .onAppear { draft = model.settings }
            .confirmationDialog("Đổi máy chủ đích? Từ nay app gửi token và yêu cầu chứng chỉ tới CA \(draft.endpointHosts.ca) và đăng nhập tại \(draft.endpointHosts.issuer). Bạn sẽ phải đăng nhập và đăng ký lại thiết bị.",
                                isPresented: $confirmEndpoints, titleVisibility: .visible) {
                Button("Đúng, đổi sang máy chủ này", role: .destructive) { save(confirmed: true) }
            }
            .confirmationDialog("Xóa toàn bộ lịch sử lệnh của mọi máy chủ?", isPresented: $confirmClearHistory, titleVisibility: .visible) {
                Button("Xóa lịch sử", role: .destructive) { history.clearAll() }
            }
            .confirmationDialog("Xóa mọi máy chủ ngoài, khóa SSH, mật khẩu đã lưu và host key đã ghim? Không hoàn tác được.", isPresented: $confirmWipeExternal, titleVisibility: .visible) {
                Button("Xóa tất cả", role: .destructive) { external.wipeAll(); history.clearAll() }
            }
            .confirmationDialog("Xóa ghim host CA? Chỉ làm khi quản trị viên xác nhận đã đổi CA.",
                                isPresented: $confirmResetPin, titleVisibility: .visible) {
                Button("Xóa ghim", role: .destructive) { model.resetHostCAPin() }
            }
            .confirmationDialog("Xóa khóa và thông tin thiết bị trên máy này? Bạn phải đăng ký lại và chờ admin duyệt.",
                                isPresented: $confirmForget, titleVisibility: .visible) {
                Button("Quên thiết bị", role: .destructive) { Task { await model.forgetDevice() } }
            }
        }
        .navigationViewStyle(.stack)
    }
}
