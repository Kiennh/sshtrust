import Foundation

/// Cấu hình kết nối, lưu trong UserDefaults và `config.json` dùng chung với CLI (xem `ConfigFile`).
///
/// Chỉ `caURL` là bắt buộc. `issuer`, `clientID`, `hostPattern` rỗng = "tự động": CLI lấy từ CA
/// (`GET /v1/client-config`). Giá trị không rỗng được ghi vào `config.json` như giá trị tường minh,
/// và CLI ưu tiên nó hơn CA, nên app không ghi giá trị mặc định xuống file.
public struct AppSettings: Equatable, Sendable {
    public static let defaultCAURL = "http://localhost:8443"
    /// Mặc định dev cũ của app. Chỉ dùng làm ví dụ trong thông báo lỗi và đặt lại "về mặc định dev".
    public static let devIssuerExample = "http://keycloak:8080/realms/evg-dev"
    /// Giá trị mặc định cũ của app (từng được ghi vào config.json). Khi gặp đúng giá trị này, coi như "tự động".
    public static let legacyClientID = "sshtrust-client"
    /// Giá trị mặc định cũ của app (từng được ghi vào config.json). Khi gặp đúng giá trị này, coi như "tự động".
    public static let legacyHostPattern = "*"

    public var caURL = AppSettings.defaultCAURL
    /// Rỗng = tự động lấy từ CA. Giá trị cũ `devIssuerExample` (do app ghi trước đây) được giữ nguyên.
    public var issuer = ""
    /// Rỗng = tự động lấy từ CA.
    public var clientID = ""
    /// Thiết bị đã enroll (rỗng = chưa).
    public var deviceID = ""
    public var deviceName = ""
    /// Mẫu host của dòng `@cert-authority` trong known_hosts (như `host_pattern` của CLI). Rỗng = tự động lấy từ CA.
    public var hostPattern = ""
    /// Ưu tiên Secure Enclave khi máy có. Chỉ có hiệu lực cho lần enroll KẾ TIẾP: thiết bị đã enroll giữ
    /// loại khóa đã ghi ở `keyProtection` cho tới khi "Quên thiết bị".
    public var preferSecureEnclave = true
    /// Loại khóa của thiết bị đã enroll (`software` | `secure_enclave`); rỗng = chưa enroll hoặc enroll
    /// từ bản cũ (luôn là khóa phần mềm).
    public var keyProtection = ""

    public init() {}

    enum Key: String { case caURL, issuer, clientID, deviceID, deviceName, hostPattern, preferSecureEnclave, keyProtection }
    static let prefix = "sshtrust."

    public static func load(_ d: UserDefaults = .standard) -> AppSettings {
        var s = AppSettings()
        func get(_ k: Key) -> String? { d.string(forKey: prefix + k.rawValue) }
        if let v = get(.caURL), !v.isEmpty { s.caURL = v }
        s.issuer = get(.issuer) ?? ""
        s.clientID = get(.clientID) ?? ""
        s.hostPattern = get(.hostPattern) ?? ""
        s.deviceID = get(.deviceID) ?? ""
        s.deviceName = get(.deviceName) ?? ""
        if d.object(forKey: prefix + Key.preferSecureEnclave.rawValue) != nil {
            s.preferSecureEnclave = d.bool(forKey: prefix + Key.preferSecureEnclave.rawValue)
        }
        s.keyProtection = get(.keyProtection) ?? ""
        return s.normalized()
    }

    public func save(_ d: UserDefaults = .standard) {
        func set(_ k: Key, _ v: String) { d.set(v, forKey: Self.prefix + k.rawValue) }
        set(.caURL, caURL); set(.issuer, issuer); set(.clientID, clientID)
        set(.deviceID, deviceID); set(.deviceName, deviceName); set(.hostPattern, hostPattern)
        d.set(preferSecureEnclave, forKey: Self.prefix + Key.preferSecureEnclave.rawValue)
        set(.keyProtection, keyProtection)
    }

    /// Bản chuẩn hóa để hiển thị, kiểm tra và ghi: cắt khoảng trắng đầu/cuối; `client_id` và `host_pattern`
    /// đúng bằng mặc định cũ của app thì thành rỗng (tự động). Issuer cũ không bị đổi: có thể do người dùng nhập.
    public func normalized() -> AppSettings {
        var s = self
        s.caURL = caURL.trimmingCharacters(in: .whitespacesAndNewlines)
        s.issuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        s.clientID = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        s.hostPattern = hostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.clientID == Self.legacyClientID { s.clientID = "" }
        if s.hostPattern == Self.legacyHostPattern { s.hostPattern = "" }
        return s
    }

    public struct Invalid: Error, LocalizedError, Equatable {
        public let message: String
        public var errorDescription: String? { message }
    }

    static func parseHTTP(_ raw: String, what: String) throws -> URL {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let u = URL(string: t), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = u.host, !host.isEmpty else {
            throw Invalid(message: "\(what) phải là địa chỉ http(s) hợp lệ, ví dụ \(what == "Địa chỉ CA" ? defaultCAURL : devIssuerExample)")
        }
        return u
    }

    public func caBaseURL() throws -> URL { try Self.parseHTTP(caURL, what: "Địa chỉ CA") }
    /// Issuer hiệu lực tường minh; nil khi để trống (tự động từ CA). Ném lỗi nếu có nhưng không hợp lệ.
    public func explicitIssuerURL() throws -> URL? {
        let n = normalized()
        return n.issuer.isEmpty ? nil : try Self.parseHTTP(n.issuer, what: "Issuer Keycloak")
    }
    /// Issuer dùng cho OIDC trực tiếp (không qua CLI, ví dụ `LiveBackend`): bắt buộc phải có giá trị tường minh.
    public func issuerURL() throws -> URL {
        guard let u = try explicitIssuerURL() else {
            throw Invalid(message: "Chưa có Issuer Keycloak: nhập trong Cài đặt > Nâng cao (hoặc để CLI tự lấy từ CA)")
        }
        return u
    }
    /// Mẫu host dùng khi ghi known_hosts cục bộ: rỗng thì `*` (như mặc định của CLI).
    public var effectiveHostPattern: String { hostPattern.isEmpty ? "*" : hostPattern }

    /// Kiểm tra toàn bộ cấu hình; ném lỗi tiếng Việt. Ô nâng cao rỗng là hợp lệ (tự động từ CA);
    /// ô có giá trị phải đúng luật của CLI (`internal/agent/discovery.go`).
    public func validate() throws {
        let n = normalized()
        _ = try n.caBaseURL()
        _ = try n.explicitIssuerURL()
        if !n.issuer.isEmpty {
            if n.issuer.contains(where: { $0.isWhitespace || $0.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f } }) {
                throw Invalid(message: "Issuer Keycloak không được chứa khoảng trắng hoặc ký tự điều khiển")
            }
        }
        if !n.clientID.isEmpty, !Self.isValidClientID(n.clientID) {
            throw Invalid(message: "Client ID chỉ gồm chữ, số, '.', '_', '-', bắt đầu bằng chữ hoặc số, tối đa 128 ký tự")
        }
        if let why = Self.hostPatternProblem(n.hostPattern) { throw Invalid(message: why) }
    }

    /// Cùng mẫu với CLI: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
    static func isValidClientID(_ s: String) -> Bool {
        guard let first = s.unicodeScalars.first, s.unicodeScalars.count <= 128 else { return false }
        func alnum(_ c: Unicode.Scalar) -> Bool { (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") }
        guard alnum(first) else { return false }
        return s.unicodeScalars.allSatisfy { alnum($0) || $0 == "." || $0 == "_" || $0 == "-" }
    }

    /// Cùng luật với CLI: ASCII in được, không khoảng trắng, độ dài tối đa 1024. Rỗng không gọi hàm này.
    static func hostPatternProblem(_ s: String) -> String? {
        if s.isEmpty { return nil }
        if s.utf8.count > 1024 { return "Mẫu host CA quá dài (tối đa 1024 ký tự)" }
        for b in s.utf8 {
            if b == 0x0a || b == 0x0d || b < 0x20 || b == 0x7f {
                return "Mẫu host CA không được chứa xuống dòng hoặc ký tự điều khiển"
            }
            if b == 0x20 || b >= 0x80 {
                return "Mẫu host CA không được chứa khoảng trắng hoặc ký tự ngoài ASCII"
            }
        }
        return nil
    }

    /// true khi dùng http không mã hóa tới máy không phải local (cảnh báo trong UI).
    public var isInsecureRemote: Bool {
        func bad(_ s: String) -> Bool {
            guard let u = URL(string: s), u.scheme?.lowercased() == "http", let h = u.host?.lowercased() else { return false }
            return !(h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "keycloak" || !h.contains("."))
        }
        return bad(caURL) || (!issuer.isEmpty && bad(issuer))
    }
}
