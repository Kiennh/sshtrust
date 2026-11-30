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

    /// Chỉ ghi tùy chọn của cả app (ưu tiên Secure Enclave, tên máy mặc định). Trạng thái của từng CA (địa chỉ, thiết bị,
    /// loại khóa) nằm trong thư mục profile (`config.json`), không ở UserDefaults, nên không lẫn giữa các CA.
    public func savePrefs(_ d: UserDefaults = .standard) {
        d.set(preferSecureEnclave, forKey: Self.prefix + Key.preferSecureEnclave.rawValue)
        d.set(deviceName, forKey: Self.prefix + Key.deviceName.rawValue)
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

    /// Máy được phép dùng http (không mã hóa): loopback, như `TransportPolicy` của iOS (bản Debug). Chỉ là chính sách
    /// của app; mọi máy khác phải dùng https.
    static let plainHTTPHosts: Set<String> = ["localhost", "127.0.0.1", "::1"]

    /// Địa chỉ CA phải là https (hoặc http tới loopback), có host, không có user:pass. Ném lỗi tiếng Việt.
    /// Đây là chốt duy nhất: `validate` (khi lưu) và `AppModel.start` (khi dựng backend) đều đi qua đây.
    public func caBaseURL() throws -> URL {
        let t = caURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let u = URL(string: t), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = u.host, !host.isEmpty, u.user == nil, u.password == nil else {
            throw Invalid(message: "Địa chỉ CA phải là địa chỉ https hợp lệ, ví dụ https://ca.corp.example (không chứa user:pass)")
        }
        // URL.host giữ ngoặc vuông cho IPv6 ("[::1]"): bỏ đi trước khi so.
        let h = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if scheme == "http", !Self.plainHTTPHosts.contains(h) {
            throw Invalid(message: "Địa chỉ CA dùng http không mã hóa tới \(host): chỉ cho phép http tới localhost, 127.0.0.1 hoặc ::1. Máy khác phải dùng https.")
        }
        return u
    }

    /// Kiểm tra cấu hình; ném lỗi tiếng Việt.
    public func validate() throws {
        _ = try normalized().caBaseURL()
    }
}
