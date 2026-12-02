import SSHTrustiOSCore
import SSHTrustKit
import SSHTrustTerminal
import SwiftUI
import UIKit
import UniformTypeIdentifiers

// MARK: - Danh sách máy chủ ngoài

/// Phần "Máy chủ của tôi" trong tab Máy chủ: máy chủ tự thêm, đăng nhập bằng khóa SSH hoặc mật khẩu. Luôn hiện, kể cả khi chưa
/// đăng nhập SSHTrust (không cần CA).
struct ExternalServersSection: View {
    @ObservedObject var external: ExternalStore
    let onConnect: (ExternalServer) -> Void
    let onAdd: () -> Void
    let onEdit: (ExternalServer) -> Void
    let onDelete: (ExternalServer) -> Void

    var body: some View {
        Section {
            if external.servers.isEmpty {
                Text("Chưa có máy chủ nào. Bấm \"Thêm máy chủ\" để kết nối tới máy ngoài SSHTrust bằng khóa SSH hoặc mật khẩu.")
                    .font(.callout).foregroundColor(.secondary)
            }
            ForEach(external.servers) { s in
                Button { onConnect(s) } label: { row(s) }
                    .buttonStyle(.plain)
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) { onDelete(s) } label: { Label("Xóa", systemImage: "trash") }
                        Button { onEdit(s) } label: { Label("Sửa", systemImage: "pencil") }.tint(.blue)
                    }
            }
            Button(action: onAdd) { Label("Thêm máy chủ", systemImage: "plus.circle") }
        } header: { Text("Máy chủ của tôi") } footer: {
            Text("Máy chủ ngoài không đi qua CA của SSHTrust: host key được ghim ở lần kết nối đầu (bạn đối chiếu dấu vân tay), đổi host key sẽ bị từ chối.")
        }
    }

    func row(_ s: ExternalServer) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(Validation.clean(s.name)).font(.body)
                Text("\(Validation.clean(s.username))@\(Validation.clean(s.host)):\(s.port)").font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
            }
            Spacer()
            switch s.auth {
            case .key(let id): Label(external.keyName(id).map(Validation.clean) ?? String(localized: "khóa?"), systemImage: "key.fill").labelStyle(.titleAndIcon).font(.caption).foregroundColor(.secondary)
            case .password: Image(systemName: "textformat.abc.dottedunderline").foregroundColor(.secondary)
            }
            Image(systemName: "chevron.right").font(.caption).foregroundColor(.secondary)
        }
        .contentShape(Rectangle())
    }
}

// MARK: - Thêm / sửa máy chủ

struct ExternalServerForm: View {
    @ObservedObject var external: ExternalStore
    let server: ExternalServer?
    @Environment(\.dismiss) private var dismiss

    enum Method: String, CaseIterable, Identifiable { case key = "Khóa SSH", password = "Mật khẩu"; var id: String { rawValue } }

    @State private var name = ""
    @State private var host = ""
    @State private var port = "22"
    @State private var username = ""
    @State private var method: Method = .key
    @State private var keyID = ""
    @State private var password = ""
    @State private var askEveryTime = false
    @State private var error: String?
    @State private var confirmClearPin = false

    var body: some View {
        Form {
            Section("Máy chủ") {
                TextField("Tên hiển thị", text: $name)
                TextField("Địa chỉ (tên miền hoặc IP)", text: $host).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                TextField("Cổng", text: $port).keyboardType(.numberPad)
                TextField("Tên đăng nhập", text: $username).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            Section {
                Picker("Đăng nhập bằng", selection: $method) { ForEach(Method.allCases) { Text(LocalizedStringKey($0.rawValue)).tag($0) } }.pickerStyle(.segmented)
                switch method {
                case .key:
                    if external.keys.isEmpty {
                        Text("Chưa có khóa nào. Tạo khóa mới (rồi dán khóa công khai vào ~/.ssh/authorized_keys của máy chủ) hoặc nhập khóa có sẵn.")
                            .font(.callout).foregroundColor(.secondary)
                    } else {
                        Picker("Khóa", selection: $keyID) {
                            Text("Chọn…").tag("")
                            ForEach(external.keys) { Text(Validation.clean($0.name)).tag($0.id) }
                        }
                    }
                    NavigationLink("Quản lý khóa SSH") { KeysView(external: external) }
                case .password:
                    Toggle("Hỏi mật khẩu mỗi lần kết nối", isOn: $askEveryTime)
                    if !askEveryTime {
                        SecureField(server == nil ? "Mật khẩu" : "Mật khẩu (để trống = giữ mật khẩu đã lưu)", text: $password)
                            .textContentType(.password).textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                }
            } header: { Text("Xác thực") } footer: {
                Text(method == .password
                     ? "Mật khẩu lưu trong Keychain của máy này (không đồng bộ iCloud, không vào bản sao lưu). Khóa SSH an toàn hơn mật khẩu."
                     : "Khóa riêng nằm trong Keychain của máy này, không bao giờ hiển thị hay gửi đi.")
            }
            if let s = server, let pin = external.hostPin(host: s.host, port: s.port) {
                Section {
                    LabeledContent("Host key đã ghim") { Text(pin).font(.system(.caption2, design: .monospaced)).textSelection(.enabled) }
                    Button("Xóa ghim host key…", role: .destructive) { confirmClearPin = true }
                } footer: { Text("Chỉ xóa khi quản trị viên máy chủ xác nhận đã đổi host key (cài lại máy, đổi khóa). Lần kết nối sau sẽ hỏi xác nhận dấu vân tay mới.") }
            }
            if let e = error { Section { Text(e).foregroundColor(.red) } }
        }
        .navigationTitle(server == nil ? "Thêm máy chủ" : "Sửa máy chủ")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Hủy") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) { Button("Lưu", action: save) }
        }
        .onAppear(perform: load)
        .confirmationDialog("Xóa ghim host key của máy này?", isPresented: $confirmClearPin, titleVisibility: .visible) {
            Button("Xóa ghim", role: .destructive) { if let s = server { external.clearHostPin(host: s.host, port: s.port) } }
        }
    }

    func load() {
        guard let s = server else { return }
        name = s.name; host = s.host; port = String(s.port); username = s.username
        switch s.auth {
        case .key(let id): method = .key; keyID = id
        case .password(let ask): method = .password; askEveryTime = ask
        }
    }

    func save() {
        guard let p = Int(port.trimmingCharacters(in: .whitespaces)) else { error = String(localized: "Cổng phải là số từ 1 đến 65535."); return }
        let auth: ExternalAuthMethod = method == .key ? .key(keyID: keyID) : .password(askEveryTime: askEveryTime)
        let pw: String? = (method == .password && !askEveryTime && !password.isEmpty) ? password : nil
        do {
            if let s = server { try external.updateServer(s.id, name: name, host: host, port: p, username: username, auth: auth, password: pw) }
            else { try external.addServer(name: name, host: host, port: p, username: username, auth: auth, password: pw) }
            password = ""
            dismiss()
        } catch { self.error = AppModel.message(for: error) }
    }
}

// MARK: - Thư viện khóa SSH

struct KeysView: View {
    @ObservedObject var external: ExternalStore
    @State private var creating: ExternalKeyType?
    @State private var importing = false
    @State private var error: String?

    var body: some View {
        List {
            if let e = error { Section { Text(e).foregroundColor(.red) } }
            Section {
                if external.keys.isEmpty { Text("Chưa có khóa nào.").foregroundColor(.secondary) }
                ForEach(external.keys) { k in
                    NavigationLink { KeyDetail(external: external, keyID: k.id) } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(Validation.clean(k.name))
                            (k.imported ? Text("\(k.type.displayName) · đã nhập") : Text(verbatim: k.type.displayName)).font(.caption).foregroundColor(.secondary)
                            Text(k.fingerprint).font(.system(.caption2, design: .monospaced)).foregroundColor(.secondary).lineLimit(1)
                        }
                    }
                    .swipeActions {
                        Button(role: .destructive) {
                            do { try external.deleteKey(k.id); error = nil } catch { self.error = AppModel.message(for: error) }
                        } label: { Label("Xóa", systemImage: "trash") }
                    }
                }
            } footer: { Text("Khóa riêng lưu trong Keychain của máy này (không đồng bộ iCloud). Chỉ khóa công khai được hiển thị/sao chép.") }
        }
        .navigationTitle("Khóa SSH của tôi")
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Menu {
                    Button { creating = .ed25519 } label: { Label("Tạo khóa Ed25519 (khuyên dùng)", systemImage: "key") }
                    Button { creating = .p256 } label: { Label("Tạo khóa ECDSA P-256", systemImage: "key") }
                    Button { importing = true } label: { Label("Nhập khóa riêng có sẵn…", systemImage: "square.and.arrow.down") }
                } label: { Image(systemName: "plus") }
            }
        }
        .sheet(item: $creating) { t in NavigationStack { KeyCreateForm(external: external, type: t) } }
        .sheet(isPresented: $importing) { NavigationStack { KeyImportForm(external: external) } }
    }
}

struct KeyCreateForm: View {
    @ObservedObject var external: ExternalStore
    let type: ExternalKeyType
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                TextField("Tên khóa (ví dụ iPhone của tôi)", text: $name)
            } footer: { Text("Sinh khóa \(type.displayName) ngay trên máy này. Sau khi tạo, sao chép khóa công khai và thêm vào ~/.ssh/authorized_keys của máy chủ.") }
            if let e = error { Section { Text(e).foregroundColor(.red) } }
        }
        .navigationTitle("Tạo khóa")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Hủy") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Tạo") {
                    do { try external.generateKey(name: name, type: type); dismiss() } catch { self.error = AppModel.message(for: error) }
                }
            }
        }
    }
}

struct KeyImportForm: View {
    @ObservedObject var external: ExternalStore
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var pem = ""
    @State private var error: String?
    @State private var pickFile = false

    var body: some View {
        Form {
            Section("Tên khóa") { TextField("Tên khóa", text: $name) }
            Section {
                TextEditor(text: $pem)
                    .font(.system(.caption, design: .monospaced)).frame(minHeight: 160)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                Button("Dán từ clipboard") { if let s = UIPasteboard.general.string { pem = s } }
                Button("Chọn file…") { pickFile = true }
            } header: { Text("Khóa riêng (OpenSSH)") } footer: {
                Text("Chấp nhận -----BEGIN OPENSSH PRIVATE KEY----- không đặt passphrase: Ed25519 hoặc ECDSA P-256/384/521. Khóa RSA hoặc có passphrase chưa hỗ trợ. Sau khi nhập, nội dung trên màn hình bị xóa; hãy xóa cả clipboard/file tạm nếu cần.")
            }
            if let e = error { Section { Text(e).foregroundColor(.red) } }
        }
        .navigationTitle("Nhập khóa")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Hủy") { pem = ""; dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Nhập") {
                    do { try external.importKey(name: name, openSSHPrivateKey: pem); pem = ""; dismiss() } catch { self.error = AppModel.message(for: error) }
                }
            }
        }
        .fileImporter(isPresented: $pickFile, allowedContentTypes: [.data, .text, .plainText]) { result in
            switch result {
            case .success(let url):
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                guard let d = try? Data(contentsOf: url), d.count <= 16 * 1024, let s = String(data: d, encoding: .utf8) else {
                    error = String(localized: "Không đọc được file (hoặc quá lớn: khóa SSH nhỏ hơn 16 KB)."); return
                }
                pem = s
            case .failure(let e): error = e.localizedDescription
            }
        }
    }
}

struct KeyDetail: View {
    @ObservedObject var external: ExternalStore
    let keyID: String
    @State private var copied = false
    @State private var name = ""
    @State private var error: String?

    var info: ExternalKeyInfo? { external.keys.first { $0.id == keyID } }

    var body: some View {
        if let k = info {
            List {
                Section("Tên") {
                    TextField("Tên khóa", text: $name).onSubmit { rename() }.onAppear { name = k.name }
                }
                Section {
                    LabeledContent("Loại", value: k.type.displayName)
                    LabeledContent("Dấu vân tay") { Text(k.fingerprint).font(.system(.caption2, design: .monospaced)).textSelection(.enabled) }
                } header: { Text("Thông tin") }
                Section {
                    Text(k.publicKey).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    Button { UIPasteboard.general.string = k.publicKey; copied = true } label: {
                        Label(copied ? "Đã sao chép" : "Sao chép khóa công khai", systemImage: copied ? "checkmark" : "doc.on.doc")
                    }
                    ShareLink(item: k.publicKey) { Label("Chia sẻ khóa công khai", systemImage: "square.and.arrow.up") }
                } header: { Text("Khóa công khai") } footer: {
                    Text("Thêm dòng này vào ~/.ssh/authorized_keys của tài khoản trên máy chủ. Đây là khóa công khai nên chia sẻ được; khóa riêng không bao giờ rời máy.")
                }
                if let e = error { Section { Text(e).foregroundColor(.red) } }
            }
            .navigationTitle(Validation.clean(k.name))
            .navigationBarTitleDisplayMode(.inline)
        } else {
            Text("Khóa đã bị xóa.").foregroundColor(.secondary)
        }
    }

    func rename() {
        do { try external.renameKey(keyID, to: name); error = nil } catch { self.error = AppModel.message(for: error) }
    }
}
