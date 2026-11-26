import Foundation

/// Cấu hình kết nối, lưu trong UserDefaults. Mặc định là stack dev (`make up`).
public struct AppSettings: Equatable, Sendable {
    public static let defaultCAURL = "http://localhost:8443"
    public static let defaultIssuer = "http://keycloak:8080/realms/evg-dev"
    public static let defaultClientID = "sshtrust-client"

    public var caURL = AppSettings.defaultCAURL
    public var issuer = AppSettings.defaultIssuer
    public var clientID = AppSettings.defaultClientID
    /// Thiết bị đã enroll (rỗng = chưa).
    public var deviceID = ""
    public var deviceName = ""
    /// Mẫu host của dòng `@cert-authority` trong known_hosts.
    public var hostPattern = "*"
    /// Chế độ tương thích Termius/JuiceSSH: cho phép xuất khóa riêng + chứng chỉ. Mặc định TẮT.
    public var compatMode = false
    /// Ưu tiên Secure Enclave khi máy có. Chỉ có hiệu lực cho lần enroll KẾ TIẾP: thiết bị đã enroll giữ
    /// loại khóa đã ghi ở `keyProtection` cho tới khi "Quên thiết bị".
    public var preferSecureEnclave = true
    /// Loại khóa của thiết bị đã enroll (`software` | `secure_enclave`); rỗng = chưa enroll hoặc enroll
    /// từ bản cũ (luôn là khóa phần mềm).
    public var keyProtection = ""

    public init() {}

    enum Key: String { case caURL, issuer, clientID, deviceID, deviceName, hostPattern, compatMode, preferSecureEnclave, keyProtection }
    static let prefix = "sshtrust."

    public static func load(_ d: UserDefaults = .standard) -> AppSettings {
        var s = AppSettings()
        func get(_ k: Key) -> String? { d.string(forKey: prefix + k.rawValue) }
        if let v = get(.caURL), !v.isEmpty { s.caURL = v }
        if let v = get(.issuer), !v.isEmpty { s.issuer = v }
        if let v = get(.clientID), !v.isEmpty { s.clientID = v }
        if let v = get(.hostPattern), !v.isEmpty { s.hostPattern = v }
        s.deviceID = get(.deviceID) ?? ""
        s.deviceName = get(.deviceName) ?? ""
        s.compatMode = d.bool(forKey: prefix + Key.compatMode.rawValue)
        if d.object(forKey: prefix + Key.preferSecureEnclave.rawValue) != nil {
            s.preferSecureEnclave = d.bool(forKey: prefix + Key.preferSecureEnclave.rawValue)
        }
        s.keyProtection = get(.keyProtection) ?? ""
        return s
    }

    public func save(_ d: UserDefaults = .standard) {
        func set(_ k: Key, _ v: String) { d.set(v, forKey: Self.prefix + k.rawValue) }
        set(.caURL, caURL); set(.issuer, issuer); set(.clientID, clientID)
        set(.deviceID, deviceID); set(.deviceName, deviceName); set(.hostPattern, hostPattern)
        d.set(compatMode, forKey: Self.prefix + Key.compatMode.rawValue)
        d.set(preferSecureEnclave, forKey: Self.prefix + Key.preferSecureEnclave.rawValue)
        set(.keyProtection, keyProtection)
    }

    public struct Invalid: Error, LocalizedError, Equatable {
        public let message: String
        public var errorDescription: String? { message }
    }

    static func parseHTTP(_ raw: String, what: String) throws -> URL {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let u = URL(string: t), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = u.host, !host.isEmpty else {
            throw Invalid(message: "\(what) phải là địa chỉ http(s) hợp lệ, ví dụ \(what == "Địa chỉ CA" ? defaultCAURL : defaultIssuer)")
        }
        return u
    }

    public func caBaseURL() throws -> URL { try Self.parseHTTP(caURL, what: "Địa chỉ CA") }
    public func issuerURL() throws -> URL { try Self.parseHTTP(issuer, what: "Issuer Keycloak") }

    public func validate() throws {
        _ = try caBaseURL(); _ = try issuerURL()
        if clientID.trimmingCharacters(in: .whitespaces).isEmpty { throw Invalid(message: "Client ID không được để trống") }
        if hostPattern.contains(where: { $0.isWhitespace }) { throw Invalid(message: "Mẫu host CA không được chứa khoảng trắng") }
    }

    /// true khi dùng http không mã hóa tới máy không phải local (cảnh báo trong UI).
    public var isInsecureRemote: Bool {
        func bad(_ s: String) -> Bool {
            guard let u = URL(string: s), u.scheme?.lowercased() == "http", let h = u.host?.lowercased() else { return false }
            return !(h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "keycloak" || !h.contains("."))
        }
        return bad(caURL) || bad(issuer)
    }
}
