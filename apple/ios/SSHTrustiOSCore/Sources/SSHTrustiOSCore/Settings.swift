import Foundation
import SSHTrustKit
import SSHTrustTerminal

/// Chính sách kênh truyền. Bản Release chỉ chấp nhận https; bản Debug cho phép http tới một danh sách
/// host dev RÕ RÀNG (không suy ra từ "host không có dấu chấm").
public struct TransportPolicy: Equatable, Sendable {
    public var allowInsecureHTTP: Bool
    public var insecureHosts: Set<String>
    /// Đuôi mDNS cho phép http (chỉ Debug): để iPhone thử với stack dev trên Mac qua `<tên-máy>.local`.
    public var insecureHostSuffixes: [String]

    public init(allowInsecureHTTP: Bool, insecureHosts: Set<String>, insecureHostSuffixes: [String] = []) {
        self.allowInsecureHTTP = allowInsecureHTTP
        self.insecureHosts = insecureHosts
        self.insecureHostSuffixes = insecureHostSuffixes
    }

    public static let release = TransportPolicy(allowInsecureHTTP: false, insecureHosts: [])
    /// `keycloak` có mặt vì stack dev (`make up`) đặt KC_HOSTNAME=http://keycloak:8080 và OIDC kiểm tra issuer khớp tuyệt đối.
    public static let debug = TransportPolicy(allowInsecureHTTP: true, insecureHosts: ["localhost", "127.0.0.1", "::1", "keycloak"],
                                                insecureHostSuffixes: [".local"])

    #if DEBUG
    public static let current = TransportPolicy.debug
    #else
    public static let current = TransportPolicy.release
    #endif

    func permitsHTTP(host: String) -> Bool {
        guard allowInsecureHTTP else { return false }
        // URL.host giữ ngoặc vuông cho IPv6 ("[::1]"): bỏ đi trước khi so với danh sách.
        let h = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if insecureHosts.contains(h) { return true }
        // Chỉ nhận `<nhãn>.local` đúng một nhãn (tên mDNS của máy dev), không nhận `a.b.local`.
        return insecureHostSuffixes.contains { suf in
            h.hasSuffix(suf) && h.count > suf.count && !h.dropLast(suf.count).contains(".")
        }
    }
}

/// Cấu hình cấp sẵn: Managed App Config (`com.apple.configuration.managed` trong UserDefaults, do MDM đẩy)
/// hoặc khóa Info.plist lúc build (`SSHTrustCAURL`... điền từ build setting). Managed ghi đè Info.plist.
/// `ca_url` (một CA chính) và `ca_urls` (mảng, thêm CA khác): profile do MDM cấp, không xóa/sửa được.
/// `host_ca_fingerprint` chỉ áp dụng cho `ca_url` (CA chính); không bao giờ áp cho CA khác để không ghim nhầm host CA.
/// Issuer, client_id và mẫu host do CA cấp qua discovery, không cấu hình ở client.
public struct ManagedConfig: Equatable, Sendable {
    public var caURL: String?
    /// Các CA cấp sẵn bổ sung (`ca_urls`), không gồm `caURL` khi trùng.
    public var caURLs: [String]
    /// `SHA256:...` của host CA tin cậy của `caURL`; có thì không dùng TOFU.
    public var hostCAFingerprint: String?

    public init(caURL: String? = nil, hostCAFingerprint: String? = nil, caURLs: [String] = []) {
        self.caURL = caURL; self.hostCAFingerprint = hostCAFingerprint; self.caURLs = caURLs
    }

    /// Mọi CA cấp sẵn, `caURL` trước, không trùng (so sau chuẩn hóa).
    public var allCAURLs: [String] {
        var out: [String] = []
        for u in ([caURL].compactMap { $0 } + caURLs) {
            let n = TokenBinding.normalizeCAURL(u)
            if !n.isEmpty, !out.contains(where: { TokenBinding.normalizeCAURL($0) == n }) { out.append(u) }
        }
        return out
    }

    public static let managedKey = "com.apple.configuration.managed"

    public static func load(defaults: UserDefaults = .standard, info: [String: Any]? = Bundle.main.infoDictionary) -> ManagedConfig {
        func clean(_ v: Any?) -> String? {
            guard let s = (v as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
            return s
        }
        let m = defaults.dictionary(forKey: managedKey) ?? [:]
        func pick(_ managedKey: String, _ infoKey: String) -> String? {
            clean(m[managedKey]) ?? clean(info?[infoKey])
        }
        let list = (m["ca_urls"] as? [Any] ?? []).compactMap(clean)
        return ManagedConfig(caURL: pick("ca_url", "SSHTrustCAURL"),
                             hostCAFingerprint: pick("host_ca_fingerprint", "SSHTrustHostCAFingerprint"),
                             caURLs: list)
    }
}

/// Cấu hình kết nối, lưu trong UserDefaults. Client chỉ nhập địa chỉ CA; mọi thứ khác lấy từ CA (`ClientDiscovery`).
public struct AppSettings: Equatable, Sendable {
    /// Stack dev (`make up`). Chỉ là mặc định của bản Debug; bản Release để trống cho tới khi nhập https.
    public static let devCAURL = "http://localhost:8443"
    #if DEBUG
    public static let defaultCAURL = devCAURL
    #else
    public static let defaultCAURL = ""
    #endif

    public var caURL = AppSettings.defaultCAURL
    /// Profile (CA) mà các cài đặt này thuộc về. KHÔNG lưu trong khóa chung: quyết định khóa UserDefaults và Keychain
    /// (`CAScope`). Mặc định là profile cũ (`CAScope.legacyID`) để code và test một CA chạy như trước.
    public private(set) var scopeID = CAScope.legacyID
    /// Thiết bị đã enroll (rỗng = chưa).
    public var deviceID = ""
    public var deviceName = ""
    /// Chế độ tương thích Termius/JuiceSSH: cho phép xuất khóa tạm + chứng chỉ. Mặc định TẮT.
    public var compatMode = false
    /// Ưu tiên Secure Enclave khi máy có. Chỉ có hiệu lực cho lần enroll KẾ TIẾP: thiết bị đã enroll giữ
    /// loại khóa đã ghi ở `keyProtection` cho tới khi "Quên thiết bị".
    public var preferSecureEnclave = true
    /// Loại khóa của thiết bị đã enroll (`software` | `secure_enclave`); rỗng = chưa enroll hoặc enroll
    /// từ bản cũ (luôn là khóa phần mềm).
    public var keyProtection = ""
    /// Cấu hình cấp sẵn đang áp dụng (không lưu vào UserDefaults).
    public private(set) var managed = ManagedConfig()

    public init() {}

    public var caLocked: Bool { managed.caURL != nil }

    /// Ghi đè các trường đã được cấp sẵn (người dùng không sửa được).
    public mutating func applyManaged(_ m: ManagedConfig) {
        managed = m
        if let v = m.caURL { caURL = v }
    }

    enum Key: String { case caURL, deviceID, deviceName, compatMode, preferSecureEnclave, keyProtection }
    static let prefix = "sshtrust."
    /// Khóa UserDefaults của bản cũ (issuer, client_id, mẫu host do người dùng nhập). Nay do CA cấp: bỏ và dọn.
    static let retiredKeys = ["issuer", "clientID", "hostPattern"]

    /// Đọc cài đặt của profile `scope`. Với profile cũ, khóa trùng đúng khóa của bản một CA trước đây.
    public static func load(_ d: UserDefaults = .standard, managed: ManagedConfig? = nil, scope: String = CAScope.legacyID) -> AppSettings {
        var s = AppSettings()
        s.scopeID = scope
        func key(_ k: Key) -> String { CAScope.defaultsKey(k.rawValue, scope: scope) }
        if CAScope.isLegacy(scope) { for k in retiredKeys { d.removeObject(forKey: prefix + k) } }
        func get(_ k: Key) -> String? { d.string(forKey: key(k)) }
        if let v = get(.caURL), !v.isEmpty { s.caURL = v }
        s.deviceID = get(.deviceID) ?? ""
        s.deviceName = get(.deviceName) ?? ""
        s.compatMode = d.bool(forKey: key(.compatMode))
        if d.object(forKey: key(.preferSecureEnclave)) != nil {
            s.preferSecureEnclave = d.bool(forKey: key(.preferSecureEnclave))
        }
        s.keyProtection = get(.keyProtection) ?? ""
        s.applyManaged(managed ?? ManagedConfig.load(defaults: d))
        return s
    }

    public func save(_ d: UserDefaults = .standard) {
        func key(_ k: Key) -> String { CAScope.defaultsKey(k.rawValue, scope: scopeID) }
        func set(_ k: Key, _ v: String) { d.set(v, forKey: key(k)) }
        // Giá trị cấp sẵn không ghi xuống máy: gỡ cấu hình cấp sẵn thì quay về mặc định.
        if !caLocked { set(.caURL, caURL) }
        set(.deviceID, deviceID); set(.deviceName, deviceName)
        d.set(compatMode, forKey: key(.compatMode))
        d.set(preferSecureEnclave, forKey: key(.preferSecureEnclave))
        set(.keyProtection, keyProtection)
    }

    public struct Invalid: Error, LocalizedError, Equatable {
        public let message: String
        public var errorDescription: String? { message }
    }

    static func parseURL(_ raw: String, what: String, policy: TransportPolicy) throws -> URL {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty {
            throw Invalid(message: IOSCoreLocalization.text("ios.settings.not_configured", String(describing: what)))
        }
        guard let u = URL(string: t), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = u.host, !host.isEmpty, u.user == nil, u.password == nil else {
            throw Invalid(message: IOSCoreLocalization.text("ios.settings.https_invalid", String(describing: what)))
        }
        if scheme == "http" && !policy.permitsHTTP(host: host) {
            throw Invalid(message: policy.allowInsecureHTTP
                ? IOSCoreLocalization.text("ios.settings.http_not_allowed", String(describing: what), String(describing: host), String(describing: policy.insecureHosts.sorted().joined(separator: ", ")))
                : IOSCoreLocalization.text("ios.settings.https_required", String(describing: what)))
        }
        return u
    }

    public func caBaseURL(policy: TransportPolicy = .current) throws -> URL { try Self.parseURL(caURL, what: IOSCoreLocalization.text("ios.ca.address_label"), policy: policy) }

    public func validate(policy: TransportPolicy = .current) throws {
        _ = try caBaseURL(policy: policy)
    }

    /// Lý do cấu hình hiện tại không dùng được (nil = hợp lệ), để hiển thị ngay trong UI.
    public func problem(policy: TransportPolicy = .current) -> String? {
        do { try validate(policy: policy); return nil } catch { return (error as? Invalid)?.message ?? "\(error)" }
    }

    /// true khi ca_url là http không được chính sách cho phép (Release: mọi http; Debug: http tới host ngoài danh sách dev).
    public func hasInsecureEndpoint(policy: TransportPolicy = .current) -> Bool {
        guard let u = URL(string: caURL.trimmingCharacters(in: .whitespaces)), u.scheme?.lowercased() == "http", let h = u.host else { return false }
        return !policy.permitsHTTP(host: h)
    }

    /// Host của CA, để hiện trong hộp xác nhận khi đổi CA.
    public var caHost: String {
        let t = caURL.trimmingCharacters(in: .whitespaces)
        guard let u = URL(string: t), let h = u.host else { return t.isEmpty ? IOSCoreLocalization.text("ios.settings.empty") : t }
        return u.port.map { "\(h):\($0)" } ?? h
    }

    func sameEndpoints(as o: AppSettings) -> Bool {
        caURL.trimmingCharacters(in: .whitespaces) == o.caURL.trimmingCharacters(in: .whitespaces)
    }
}

/// Mẫu host của dòng `@cert-authority`. Phải đủ cụ thể: không chấp nhận `*` trần.
public enum HostPattern {
    public static let rejectionMessage = IOSCoreLocalization.text("ios.settings.host_pattern_invalid")

    /// Đủ cụ thể để xác minh host: cùng quy tắc với `HostPatternMatcher` (SSHTrustTerminal, một nguồn duy nhất).
    /// Chỉ gọi ở nơi KẾT NỐI / ghi known_hosts, không ở discovery (discovery chỉ kiểm cú pháp).
    public static func isAcceptable(_ p: String) -> Bool {
        HostPatternMatcher.isAcceptable(p)
    }
}
