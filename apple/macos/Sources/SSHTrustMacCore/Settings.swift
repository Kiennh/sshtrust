import Foundation

/// Cấu hình kết nối của app, lưu trong UserDefaults và `config.json` dùng chung với CLI (xem `ConfigFile`).
///
/// Chỉ có `caURL` là cài đặt người dùng nhập. Keycloak (issuer), client_id và mẫu host của known_hosts
/// KHÔNG nhập tay: CLI lấy từ CA (`GET /v1/client-config`), app chỉ hiển thị ở tab Trạng thái.
/// Các khóa cũ `issuer`/`client_id`/`host_pattern` (do bản app/CLI trước ghi) bị bỏ qua khi đọc và xóa khi lưu.
public struct AppSettings: Equatable, Sendable {
    public static let defaultCAURL = "http://localhost:8443"

    public var caURL = AppSettings.defaultCAURL
    /// Thiết bị đã enroll (rỗng = chưa).
    public var deviceID = ""
    public var deviceName = ""
    /// Ưu tiên Secure Enclave khi máy có. Chỉ có hiệu lực cho lần enroll KẾ TIẾP: thiết bị đã enroll giữ
    /// loại khóa đã ghi ở `keyProtection` cho tới khi "Quên thiết bị".
    public var preferSecureEnclave = true
    /// Loại khóa của thiết bị đã enroll (`software` | `secure_enclave`); rỗng = chưa enroll hoặc enroll
    /// từ bản cũ (luôn là khóa phần mềm).
    public var keyProtection = ""

    public init() {}

    enum Key: String { case caURL, deviceID, deviceName, preferSecureEnclave, keyProtection }
    static let prefix = "sshtrust."
    /// Khóa UserDefaults của bản cũ (đã bỏ khỏi UI): không đọc, xóa khi lưu.
    static let retiredDefaultsKeys = ["issuer", "clientID", "hostPattern"].map { prefix + $0 }

    public static func load(_ d: UserDefaults = .standard) -> AppSettings {
        var s = AppSettings()
        func get(_ k: Key) -> String? { d.string(forKey: prefix + k.rawValue) }
        if let v = get(.caURL), !v.isEmpty { s.caURL = v }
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
        set(.caURL, caURL)
        set(.deviceID, deviceID); set(.deviceName, deviceName)
        d.set(preferSecureEnclave, forKey: Self.prefix + Key.preferSecureEnclave.rawValue)
        set(.keyProtection, keyProtection)
        for k in Self.retiredDefaultsKeys { d.removeObject(forKey: k) }
    }

    /// Bản chuẩn hóa để hiển thị, kiểm tra và ghi: cắt khoảng trắng đầu/cuối của địa chỉ CA.
    public func normalized() -> AppSettings {
        var s = self
        s.caURL = caURL.trimmingCharacters(in: .whitespacesAndNewlines)
        return s
    }

    public struct Invalid: Error, LocalizedError, Equatable {
        public let message: String
        public var errorDescription: String? { message }
    }

    /// Địa chỉ CA phải là http(s) có host.
    public func caBaseURL() throws -> URL {
        let t = caURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let u = URL(string: t), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = u.host, !host.isEmpty else {
            throw Invalid(message: "Địa chỉ CA phải là địa chỉ http(s) hợp lệ, ví dụ \(Self.defaultCAURL)")
        }
        return u
    }

    /// Kiểm tra cấu hình; ném lỗi tiếng Việt.
    public func validate() throws {
        _ = try normalized().caBaseURL()
    }

    /// true khi dùng http không mã hóa tới máy không phải local (cảnh báo trong UI).
    public var isInsecureRemote: Bool {
        guard let u = URL(string: caURL.trimmingCharacters(in: .whitespacesAndNewlines)),
              u.scheme?.lowercased() == "http", let h = u.host?.lowercased() else { return false }
        return !(h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "keycloak" || !h.contains("."))
    }
}
