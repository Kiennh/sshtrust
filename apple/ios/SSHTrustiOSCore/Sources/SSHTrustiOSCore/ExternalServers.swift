import Foundation
import SSHTrustKit
import SSHTrustTerminal

// MARK: - Mô hình

/// Cách đăng nhập vào máy chủ ngoài.
public enum ExternalAuthMethod: Codable, Equatable, Sendable {
    /// Mật khẩu. `askEveryTime == false` thì mật khẩu lưu trong Keychain (chỉ máy này); true thì hỏi mỗi lần kết nối, không lưu.
    case password(askEveryTime: Bool)
    /// Khóa riêng trong thư viện khóa của app (`ExternalKeyInfo.id`).
    case key(keyID: String)
}

/// Máy chủ do người dùng tự thêm (không đi qua CA của SSHTrust). Không chứa bí mật: mật khẩu/khóa nằm ở Keychain.
public struct ExternalServer: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var host: String
    public var port: Int
    public var username: String
    public var auth: ExternalAuthMethod
    public var createdAt: Date

    public init(id: String = UUID().uuidString, name: String, host: String, port: Int = 22, username: String,
                auth: ExternalAuthMethod, createdAt: Date = Date()) {
        self.id = id; self.name = name; self.host = host; self.port = port; self.username = username
        self.auth = auth; self.createdAt = createdAt
    }

    /// Khóa lịch sử lệnh (tách khỏi server của CA).
    public var historyKey: String { "ext:" + id }
}

/// Thông tin khóa trong thư viện (không chứa khóa riêng).
public struct ExternalKeyInfo: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var type: ExternalKeyType
    public var fingerprint: String
    /// Dòng authorized_keys công khai (để dán vào `~/.ssh/authorized_keys` của máy chủ).
    public var publicKey: String
    public var imported: Bool
    public var createdAt: Date
}

public struct ExternalError: Error, LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }
    public init(_ m: String) { message = m }
}

public enum ExternalValidation {
    /// Hostname/IP an toàn: bắt đầu bằng chữ-số, chỉ chữ-số `.` `-` `_` `:` (IPv6 viết không ngoặc). Không khoảng trắng, không `/`, không ký tự điều khiển.
    public static func isValidHost(_ s: String) -> Bool {
        s.range(of: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}\\z", options: .regularExpression) != nil
    }

    public static func isValidUsername(_ s: String) -> Bool {
        guard !s.isEmpty, s.utf8.count <= 128 else { return false }
        return s.unicodeScalars.allSatisfy { !$0.properties.isWhitespace && $0.properties.generalCategory != .control && $0 != "\0" }
    }

    /// Chuẩn hóa và kiểm tra các trường nhập tay. Ném `ExternalError` tiếng Việt.
    public static func normalized(name: String, host: String, port: Int, username: String) throws -> (name: String, host: String, port: Int, username: String) {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let u = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !n.isEmpty, n.count <= 100 else { throw ExternalError(IOSCoreLocalization.text("ios.external.name_invalid")) }
        guard isValidHost(h) else { throw ExternalError(IOSCoreLocalization.text("ios.external.address_invalid")) }
        guard (1...65535).contains(port) else { throw ExternalError(IOSCoreLocalization.text("ios.external.port_range")) }
        guard isValidUsername(u) else { throw ExternalError(IOSCoreLocalization.text("ios.external.username_invalid")) }
        return (n, h, port, u)
    }

    /// Khóa ghim host key theo máy:cổng (không theo id, để tạo lại mục cũng không mất ghim đã xác nhận).
    public static func pinKey(host: String, port: Int) -> String { "\(host.lowercased()):\(port)" }
}

/// Mọi thứ cần để mở một phiên tới máy chủ ngoài. Chỉ ở bộ nhớ.
public struct ExternalTarget: Sendable {
    public let serverID: String
    public let serverName: String
    public let host: String
    public let port: Int
    public let username: String
    public let credential: ExternalCredential
    public let pinnedHostKey: String?
    public var historyKey: String { "ext:" + serverID }
}

// MARK: - Kho

/// Máy chủ ngoài + thư viện khóa + ghim host key. Metadata ở UserDefaults (không bí mật); khóa riêng và mật khẩu ở Keychain
/// (`SecretStorage`, `ThisDeviceOnly`, không iCloud). Ghi log: không bao giờ log bí mật.
@MainActor
public final class ExternalStore: ObservableObject {
    @Published public private(set) var servers: [ExternalServer] = []
    @Published public private(set) var keys: [ExternalKeyInfo] = []

    static let serversKey = "external.servers.v1"
    static let keysKey = "external.keys.v1"
    static let pinsKey = "external.hostpins.v1"
    static let service = "vn.evgcorp.sshtrust.external"

    private let defaults: UserDefaults
    private let secrets: any SecretStorage
    private let now: () -> Date

    public init(defaults: UserDefaults = .standard, secrets: any SecretStorage = KeychainStorage(), now: @escaping () -> Date = { Date() }) {
        self.defaults = defaults; self.secrets = secrets; self.now = now
        servers = Self.load([ExternalServer].self, defaults, Self.serversKey) ?? []
        keys = Self.load([ExternalKeyInfo].self, defaults, Self.keysKey) ?? []
    }

    private static func load<T: Decodable>(_ t: T.Type, _ d: UserDefaults, _ k: String) -> T? {
        guard let data = d.data(forKey: k) else { return nil }
        return try? JSONDecoder().decode(T.self, from: data)
    }

    private func persist() {
        if let d = try? JSONEncoder().encode(servers) { defaults.set(d, forKey: Self.serversKey) }
        if let d = try? JSONEncoder().encode(keys) { defaults.set(d, forKey: Self.keysKey) }
    }

    private func secretAccount(password id: String) -> String { "pw." + id }
    private func secretAccount(key id: String) -> String { "key." + id }

    // MARK: Máy chủ

    /// Thêm máy chủ. `password` chỉ dùng khi `auth == .password(askEveryTime: false)` và được lưu ở Keychain.
    @discardableResult
    public func addServer(name: String, host: String, port: Int, username: String, auth: ExternalAuthMethod, password: String? = nil) throws -> ExternalServer {
        let v = try ExternalValidation.normalized(name: name, host: host, port: port, username: username)
        try checkAuth(auth, password: password, existing: nil)
        let s = ExternalServer(name: v.name, host: v.host, port: v.port, username: v.username, auth: auth, createdAt: now())
        try storeSecret(for: s, password: password)
        servers.append(s)
        persist()
        return s
    }

    /// Sửa máy chủ. `password == nil` giữ mật khẩu đã lưu (nếu vẫn dùng mật khẩu lưu). Đổi host/cổng KHÔNG xóa ghim cũ của host cũ nhưng host mới chưa có ghim.
    public func updateServer(_ id: String, name: String, host: String, port: Int, username: String, auth: ExternalAuthMethod, password: String? = nil) throws {
        guard let i = servers.firstIndex(where: { $0.id == id }) else { throw ExternalError(IOSCoreLocalization.text("ios.external.server_not_found")) }
        let v = try ExternalValidation.normalized(name: name, host: host, port: port, username: username)
        try checkAuth(auth, password: password, existing: servers[i])
        var s = servers[i]
        s.name = v.name; s.host = v.host; s.port = v.port; s.username = v.username; s.auth = auth
        try storeSecret(for: s, password: password)
        servers[i] = s
        persist()
    }

    private func checkAuth(_ auth: ExternalAuthMethod, password: String?, existing: ExternalServer?) throws {
        switch auth {
        case .key(let id):
            guard keys.contains(where: { $0.id == id }) else { throw ExternalError(IOSCoreLocalization.text("ios.external.no_key")) }
        case .password(let ask):
            if !ask {
                let hasStored = existing.flatMap { try? secrets.read(service: Self.service, account: secretAccount(password: $0.id)) } != nil
                if (password ?? "").isEmpty && !hasStored { throw ExternalError(IOSCoreLocalization.text("ios.external.password_or_prompt")) }
            }
        }
    }

    private func storeSecret(for s: ExternalServer, password: String?) throws {
        let acct = secretAccount(password: s.id)
        switch s.auth {
        case .password(askEveryTime: false):
            if let p = password, !p.isEmpty { try secrets.write(Data(p.utf8), service: Self.service, account: acct) }
        default:
            try secrets.delete(service: Self.service, account: acct) // không giữ mật khẩu khi không còn dùng
        }
    }

    /// Xóa máy chủ cùng mật khẩu đã lưu. Ghim host key được giữ (xóa riêng bằng `clearHostPin`). Lịch sử lệnh do `CommandHistoryStore` xóa.
    public func deleteServer(_ id: String) {
        guard servers.contains(where: { $0.id == id }) else { return }
        try? secrets.delete(service: Self.service, account: secretAccount(password: id))
        servers.removeAll { $0.id == id }
        persist()
    }

    public func server(_ id: String) -> ExternalServer? { servers.first { $0.id == id } }

    public func keyName(_ id: String) -> String? { keys.first { $0.id == id }?.name }

    // MARK: Khóa

    @discardableResult
    public func generateKey(name: String, type: ExternalKeyType = .ed25519) throws -> ExternalKeyInfo {
        try add(key: ExternalPrivateKey.generate(type), name: name, imported: false)
    }

    @discardableResult
    public func importKey(name: String, openSSHPrivateKey text: String) throws -> ExternalKeyInfo {
        try add(key: try ExternalPrivateKey.parseOpenSSH(text), name: name, imported: true)
    }

    private func add(key: ExternalPrivateKey, name: String, imported: Bool) throws -> ExternalKeyInfo {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !n.isEmpty, n.count <= 100 else { throw ExternalError(IOSCoreLocalization.text("ios.external.key_name_invalid")) }
        if let dup = keys.first(where: { $0.fingerprint == key.fingerprint }) { throw ExternalError(IOSCoreLocalization.text("ios.external.key_duplicate", String(describing: Validation.clean(dup.name)))) }
        let info = ExternalKeyInfo(id: UUID().uuidString, name: n, type: key.type, fingerprint: key.fingerprint,
                                   publicKey: key.publicKeyLine, imported: imported, createdAt: now())
        let blob = try JSONEncoder().encode(StoredKey(type: key.type, raw: key.rawRepresentation))
        try secrets.write(blob, service: Self.service, account: secretAccount(key: info.id))
        keys.append(info)
        persist()
        return info
    }

    /// Xóa khóa; từ chối nếu còn máy chủ đang dùng.
    public func deleteKey(_ id: String) throws {
        let users = servers.filter { $0.auth == .key(keyID: id) }
        guard users.isEmpty else {
            throw ExternalError(IOSCoreLocalization.text("ios.external.key_in_use", String(describing: users.map { Validation.clean($0.name) }.joined(separator: ", "))))
        }
        try secrets.delete(service: Self.service, account: secretAccount(key: id))
        keys.removeAll { $0.id == id }
        persist()
    }

    public func renameKey(_ id: String, to name: String) throws {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !n.isEmpty, n.count <= 100, let i = keys.firstIndex(where: { $0.id == id }) else { throw ExternalError(IOSCoreLocalization.text("ios.external.key_name_bad")) }
        keys[i].name = n
        persist()
    }

    private struct StoredKey: Codable { var type: ExternalKeyType; var raw: Data }

    func privateKey(_ id: String) throws -> ExternalPrivateKey {
        guard let data = try secrets.read(service: Self.service, account: secretAccount(key: id)),
              let s = try? JSONDecoder().decode(StoredKey.self, from: data) else {
            throw ExternalError(IOSCoreLocalization.text("ios.external.keychain_read_failed"))
        }
        return try ExternalPrivateKey(type: s.type, raw: s.raw)
    }

    // MARK: Ghim host key

    private func pins() -> [String: String] { (defaults.dictionary(forKey: Self.pinsKey) as? [String: String]) ?? [:] }

    public func hostPin(host: String, port: Int) -> String? { pins()[ExternalValidation.pinKey(host: host, port: port)] }

    /// Ghim dấu vân tay do người dùng vừa xác nhận.
    public func setHostPin(_ fingerprint: String, host: String, port: Int) {
        var p = pins(); p[ExternalValidation.pinKey(host: host, port: port)] = fingerprint
        defaults.set(p, forKey: Self.pinsKey)
        objectWillChange.send()
    }

    public func clearHostPin(host: String, port: Int) {
        var p = pins(); p[ExternalValidation.pinKey(host: host, port: port)] = nil
        defaults.set(p, forKey: Self.pinsKey)
        objectWillChange.send()
    }

    // MARK: Kết nối

    /// Dựng thông tin kết nối. `passwordOverride`: mật khẩu người dùng vừa nhập (cho `askEveryTime`). nil nếu thiếu thông tin cần thiết.
    public func target(for id: String, passwordOverride: String? = nil) throws -> ExternalTarget {
        guard let s = server(id) else { throw ExternalError(IOSCoreLocalization.text("ios.external.server_not_found")) }
        let cred: ExternalCredential
        switch s.auth {
        case .key(let kid): cred = .privateKey(try privateKey(kid))
        case .password(let ask):
            if let o = passwordOverride, !o.isEmpty { cred = .password(o) }
            else if ask { throw ExternalError(IOSCoreLocalization.text("ios.external.password_needed")) }
            else if let d = try secrets.read(service: Self.service, account: secretAccount(password: s.id)), let p = String(data: d, encoding: .utf8), !p.isEmpty { cred = .password(p) }
            else { throw ExternalError(IOSCoreLocalization.text("ios.external.no_saved_password")) }
        }
        return ExternalTarget(serverID: s.id, serverName: s.name, host: s.host, port: s.port, username: s.username,
                              credential: cred, pinnedHostKey: hostPin(host: s.host, port: s.port))
    }

    /// Máy này có cần hỏi mật khẩu trước khi kết nối không.
    public func needsPasswordPrompt(_ id: String) -> Bool {
        if case .password(askEveryTime: true)? = server(id)?.auth { return true }
        return false
    }

    /// Xóa mọi dữ liệu của máy chủ ngoài (khóa, mật khẩu, ghim). Dùng cho "xóa dữ liệu".
    public func wipeAll() {
        for s in servers { try? secrets.delete(service: Self.service, account: secretAccount(password: s.id)) }
        for k in keys { try? secrets.delete(service: Self.service, account: secretAccount(key: k.id)) }
        servers = []; keys = []
        defaults.removeObject(forKey: Self.pinsKey)
        persist()
    }
}
