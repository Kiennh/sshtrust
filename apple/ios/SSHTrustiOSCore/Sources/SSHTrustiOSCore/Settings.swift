import Foundation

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
        let h = host.lowercased()
        if insecureHosts.contains(h) { return true }
        // Chỉ nhận `<nhãn>.local` đúng một nhãn (tên mDNS của máy dev), không nhận `a.b.local`.
        return insecureHostSuffixes.contains { suf in
            h.hasSuffix(suf) && h.count > suf.count && !h.dropLast(suf.count).contains(".")
        }
    }
}

/// Cấu hình cấp sẵn: Managed App Config (`com.apple.configuration.managed` trong UserDefaults, do MDM đẩy)
/// hoặc khóa Info.plist lúc build (`SSHTrustCAURL`... điền từ build setting). Managed ghi đè Info.plist.
/// Trường nào có giá trị thì ô tương ứng trong Cài đặt chỉ đọc.
public struct ManagedConfig: Equatable, Sendable {
    public var caURL: String?
    public var issuer: String?
    public var clientID: String?
    public var hostPattern: String?
    /// `SHA256:...` của host CA tin cậy; có thì không dùng TOFU.
    public var hostCAFingerprint: String?

    public init(caURL: String? = nil, issuer: String? = nil, clientID: String? = nil,
                hostPattern: String? = nil, hostCAFingerprint: String? = nil) {
        self.caURL = caURL; self.issuer = issuer; self.clientID = clientID
        self.hostPattern = hostPattern; self.hostCAFingerprint = hostCAFingerprint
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
        return ManagedConfig(caURL: pick("ca_url", "SSHTrustCAURL"), issuer: pick("issuer", "SSHTrustIssuer"),
                             clientID: pick("client_id", "SSHTrustClientID"), hostPattern: pick("host_pattern", "SSHTrustHostPattern"),
                             hostCAFingerprint: pick("host_ca_fingerprint", "SSHTrustHostCAFingerprint"))
    }
}

/// Cấu hình kết nối, lưu trong UserDefaults.
public struct AppSettings: Equatable, Sendable {
    /// Stack dev (`make up`). Chỉ là mặc định của bản Debug; bản Release để trống cho tới khi cấu hình
    /// (cấp sẵn hoặc nhập https).
    public static let devCAURL = "http://localhost:8443"
    public static let devIssuer = "http://keycloak:8080/realms/evg-dev"
    #if DEBUG
    public static let defaultCAURL = devCAURL
    public static let defaultIssuer = devIssuer
    #else
    public static let defaultCAURL = ""
    public static let defaultIssuer = ""
    #endif
    public static let defaultClientID = "sshtrust-client"

    public var caURL = AppSettings.defaultCAURL
    public var issuer = AppSettings.defaultIssuer
    public var clientID = AppSettings.defaultClientID
    /// Thiết bị đã enroll (rỗng = chưa).
    public var deviceID = ""
    public var deviceName = ""
    /// Mẫu host của dòng `@cert-authority` trong known_hosts. Mặc định RỖNG: chưa đặt thì không xuất known_hosts.
    public var hostPattern = ""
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
    public var issuerLocked: Bool { managed.issuer != nil }
    public var clientIDLocked: Bool { managed.clientID != nil }
    public var hostPatternLocked: Bool { managed.hostPattern != nil }

    /// Ghi đè các trường đã được cấp sẵn (người dùng không sửa được).
    public mutating func applyManaged(_ m: ManagedConfig) {
        managed = m
        if let v = m.caURL { caURL = v }
        if let v = m.issuer { issuer = v }
        if let v = m.clientID { clientID = v }
        if let v = m.hostPattern { hostPattern = v }
    }

    enum Key: String { case caURL, issuer, clientID, deviceID, deviceName, hostPattern, compatMode, preferSecureEnclave, keyProtection }
    static let prefix = "sshtrust."

    public static func load(_ d: UserDefaults = .standard, managed: ManagedConfig? = nil) -> AppSettings {
        var s = AppSettings()
        func get(_ k: Key) -> String? { d.string(forKey: prefix + k.rawValue) }
        if let v = get(.caURL), !v.isEmpty { s.caURL = v }
        if let v = get(.issuer), !v.isEmpty { s.issuer = v }
        if let v = get(.clientID), !v.isEmpty { s.clientID = v }
        // Bản cũ lưu "*": mẫu quá rộng không còn được chấp nhận, quay về rỗng.
        if let v = get(.hostPattern), HostPattern.isAcceptable(v) { s.hostPattern = v }
        s.deviceID = get(.deviceID) ?? ""
        s.deviceName = get(.deviceName) ?? ""
        s.compatMode = d.bool(forKey: prefix + Key.compatMode.rawValue)
        if d.object(forKey: prefix + Key.preferSecureEnclave.rawValue) != nil {
            s.preferSecureEnclave = d.bool(forKey: prefix + Key.preferSecureEnclave.rawValue)
        }
        s.keyProtection = get(.keyProtection) ?? ""
        s.applyManaged(managed ?? ManagedConfig.load(defaults: d))
        return s
    }

    public func save(_ d: UserDefaults = .standard) {
        func set(_ k: Key, _ v: String) { d.set(v, forKey: Self.prefix + k.rawValue) }
        // Giá trị cấp sẵn không ghi xuống máy: gỡ cấu hình cấp sẵn thì quay về mặc định.
        if !caLocked { set(.caURL, caURL) }
        if !issuerLocked { set(.issuer, issuer) }
        if !clientIDLocked { set(.clientID, clientID) }
        if !hostPatternLocked { set(.hostPattern, hostPattern) }
        set(.deviceID, deviceID); set(.deviceName, deviceName)
        d.set(compatMode, forKey: Self.prefix + Key.compatMode.rawValue)
        d.set(preferSecureEnclave, forKey: Self.prefix + Key.preferSecureEnclave.rawValue)
        set(.keyProtection, keyProtection)
    }

    public struct Invalid: Error, LocalizedError, Equatable {
        public let message: String
        public var errorDescription: String? { message }
    }

    static func parseURL(_ raw: String, what: String, policy: TransportPolicy) throws -> URL {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty {
            throw Invalid(message: "\(what) chưa được cấu hình. Nhập địa chỉ https trong Cài đặt (hoặc dùng cấu hình cấp sẵn của tổ chức).")
        }
        guard let u = URL(string: t), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = u.host, !host.isEmpty, u.user == nil, u.password == nil else {
            throw Invalid(message: "\(what) phải là địa chỉ https hợp lệ (không chứa user:pass).")
        }
        if scheme == "http" && !policy.permitsHTTP(host: host) {
            throw Invalid(message: policy.allowInsecureHTTP
                ? "\(what) dùng http không mã hóa tới \(host). Chỉ cho phép http tới máy dev (\(policy.insecureHosts.sorted().joined(separator: ", "))); dùng https."
                : "\(what) phải dùng https: bản phát hành không chấp nhận http không mã hóa.")
        }
        return u
    }

    public func caBaseURL(policy: TransportPolicy = .current) throws -> URL { try Self.parseURL(caURL, what: "Địa chỉ CA", policy: policy) }
    public func issuerURL(policy: TransportPolicy = .current) throws -> URL { try Self.parseURL(issuer, what: "Issuer Keycloak", policy: policy) }

    public func validate(policy: TransportPolicy = .current) throws {
        _ = try caBaseURL(policy: policy); _ = try issuerURL(policy: policy)
        if clientID.trimmingCharacters(in: .whitespaces).isEmpty { throw Invalid(message: "Client ID không được để trống") }
        if !hostPattern.isEmpty && !HostPattern.isAcceptable(hostPattern) {
            throw Invalid(message: HostPattern.rejectionMessage)
        }
    }

    /// Lý do cấu hình hiện tại không dùng được (nil = hợp lệ), để hiển thị ngay trong UI.
    public func problem(policy: TransportPolicy = .current) -> String? {
        do { try validate(policy: policy); return nil } catch { return (error as? Invalid)?.message ?? "\(error)" }
    }

    /// true khi có URL http không được chính sách cho phép (Release: mọi http; Debug: http tới host ngoài danh sách dev).
    public func hasInsecureEndpoint(policy: TransportPolicy = .current) -> Bool {
        func bad(_ s: String) -> Bool {
            guard let u = URL(string: s.trimmingCharacters(in: .whitespaces)), u.scheme?.lowercased() == "http", let h = u.host else { return false }
            return !policy.permitsHTTP(host: h)
        }
        return bad(caURL) || bad(issuer)
    }

    /// Host đích của CA và Keycloak, để hiện trong hộp xác nhận khi đổi cấu hình.
    public var endpointHosts: (ca: String, issuer: String) {
        func host(_ s: String) -> String {
            let t = s.trimmingCharacters(in: .whitespaces)
            guard let u = URL(string: t), let h = u.host else { return t.isEmpty ? "(trống)" : t }
            return u.port.map { "\(h):\($0)" } ?? h
        }
        return (host(caURL), host(issuer))
    }

    func sameEndpoints(as o: AppSettings) -> Bool {
        caURL.trimmingCharacters(in: .whitespaces) == o.caURL.trimmingCharacters(in: .whitespaces)
            && issuer.trimmingCharacters(in: .whitespaces) == o.issuer.trimmingCharacters(in: .whitespaces)
    }
}

/// Mẫu host của dòng `@cert-authority`. Phải đủ cụ thể: không chấp nhận `*` trần.
public enum HostPattern {
    public static let rejectionMessage = "Mẫu host CA phải cụ thể (ví dụ *.corp.example), không chứa khoảng trắng/ký tự điều khiển, và không chỉ gồm ký tự đại diện như \"*\"."

    public static func isAcceptable(_ p: String) -> Bool {
        guard !p.isEmpty, p.count <= 253 else { return false }
        for u in p.unicodeScalars {
            if u.properties.isWhitespace || u.properties.generalCategory == .control { return false }
        }
        // Mẫu OpenSSH: danh sách phân tách bằng ',', `!` là phủ định. Mỗi mục dương phải có ký tự chữ-số.
        let items = p.split(separator: ",", omittingEmptySubsequences: false)
        var positives = 0
        for item in items {
            if item.isEmpty { return false }
            if item.hasPrefix("!") { continue }
            positives += 1
            guard item.contains(where: { $0.isLetter || $0.isNumber }) else { return false }
        }
        return positives > 0
    }
}
