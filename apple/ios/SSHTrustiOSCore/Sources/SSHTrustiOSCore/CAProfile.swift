import Foundation
import SSHTrustKit

/// Một CA trên máy (profile). Mọi trạng thái gắn với CA (token, khóa thiết bị, device ID, cache, lịch sử lệnh) nằm
/// dưới `CAScope` của `id`, nên hai profile không dùng chung gì trên đĩa ngoài chính danh sách này.
public struct CAProfile: Codable, Equatable, Sendable, Identifiable {
    /// Định danh nội bộ, ổn định, chỉ `[a-z0-9]`. `CAScope.legacyID` là profile đi từ cấu hình một CA cũ.
    public let id: String
    /// Tên hiển thị (không dùng làm khóa lưu trữ).
    public var name: String
    /// `ca_url` đã chuẩn hóa (`TokenBinding.normalizeCAURL`).
    public var caURL: String
    /// Do MDM cấp (`ManagedConfig`): không xóa, không đổi tên hay URL. KHÔNG lưu: tính lại mỗi lần khởi động.
    public var managed: Bool = false

    enum CodingKeys: String, CodingKey { case id, name, caURL = "ca_url" }

    public init(id: String, name: String, caURL: String, managed: Bool = false) {
        self.id = id; self.name = name; self.caURL = caURL; self.managed = managed
    }
}

/// Quy tắc đặt khóa lưu trữ theo CA. Profile `legacyID` dùng ĐÚNG khóa/service của bản một CA trước đây, nên di trú
/// không cần sao chép gì: token, khóa và trạng thái cũ vẫn đọc được. Profile khác thêm hậu tố `.<id>`.
public enum CAScope {
    public static let legacyID = "default"
    public static let tokenService = "vn.evgcorp.sshtrust.token"
    /// Tên khóa UserDefaults gắn với một CA (không kể ghim host CA, vốn khóa theo URL). Xóa CA thì xóa đủ các khóa này.
    static let stateKeys = ["caURL", "deviceID", "deviceName", "compatMode", "preferSecureEnclave", "keyProtection",
                            "serverCache", "readyDevice", "clientDiscovery"]

    public static func isLegacy(_ id: String) -> Bool { id == legacyID }

    /// `sshtrust.<name>` cho profile cũ; `sshtrust.<id>.<name>` cho profile khác.
    public static func defaultsKey(_ name: String, scope id: String) -> String {
        isLegacy(id) ? "sshtrust." + name : "sshtrust.\(id)." + name
    }

    /// Service Keychain: giữ nguyên với profile cũ, thêm `.<id>` cho profile khác.
    public static func service(_ base: String, scope id: String) -> String {
        isLegacy(id) ? base : base + "." + id
    }

    /// Khóa lịch sử lệnh của một server CA. Có tên CA trong khóa vì hai CA có thể cùng tên server.
    public static func historyKey(serverName: String, account: String, scope id: String) -> String {
        isLegacy(id) ? "ca:\(serverName):\(account)" : "ca@\(id):\(serverName):\(account)"
    }

    /// Tiền tố của mọi khóa lịch sử thuộc một CA (dùng khi xóa CA).
    public static func historyPrefix(scope id: String) -> String { isLegacy(id) ? "ca:" : "ca@\(id):" }

    /// Xóa mọi khóa UserDefaults gắn với CA (không gồm ghim host CA, khóa theo URL: xem `HostCAPinStore`).
    public static func removeState(_ d: UserDefaults, scope id: String) {
        for k in stateKeys { d.removeObject(forKey: defaultsKey(k, scope: id)) }
    }

    /// Xóa mọi bí mật của một CA: token, khóa phần mềm và khóa Secure Enclave. Không gọi mạng, không đụng CA khác.
    public static func wipeSecrets(scope id: String, storage: SecretStorage = KeychainStorage()) throws {
        try KeychainTokenStore(storage: storage, service: service(tokenService, scope: id)).delete()
        try SoftwareKeychainKeyStore(storage: storage, service: service(SoftwareKeychainKeyStore.defaultService, scope: id)).deleteAll()
        try SecureEnclaveKeyStore(storage: storage, service: service(SecureEnclaveKeyStore.defaultService, scope: id)).deleteAll()
    }

    /// Định danh mới, không trùng `taken` và không trùng `legacyID`: 13 ký tự `[a-z0-9]`.
    public static func newID(avoiding taken: [String]) -> String {
        while true {
            let id = "p" + String(UUID().uuidString.lowercased().filter { $0.isHexDigit }.prefix(12))
            if id != legacyID && !taken.contains(id) { return id }
        }
    }

    public static let maxNameLength = 40

    /// Tên hiển thị: bỏ khoảng trắng đầu/cuối, 1...40 ký tự, không ký tự điều khiển.
    public static func cleanName(_ raw: String) throws -> String {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty, t.count <= maxNameLength, !t.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
            throw AppSettings.Invalid(message: "Tên CA không được để trống (tối đa \(maxNameLength) ký tự, không ký tự điều khiển).")
        }
        return t
    }

    /// Tên mặc định: nhãn đầu của host (`trust-dev` cho `trust-dev.wpublishing.io`).
    public static func defaultName(for caURL: String) -> String {
        guard let host = URLComponents(string: caURL)?.host?.lowercased(), let first = host.split(separator: ".").first else {
            return "CA"
        }
        return String(first.prefix(maxNameLength))
    }

    /// `base`, hoặc `base-2`, `base-3`... nếu tên đã có (không phân biệt hoa thường).
    public static func uniqueName(_ base: String, among names: [String]) -> String {
        let taken = Set(names.map { $0.lowercased() })
        guard taken.contains(base.lowercased()) else { return base }
        var n = 2
        while taken.contains("\(base)-\(n)".lowercased()) { n += 1 }
        return "\(base)-\(n)"
    }
}

/// Danh sách profile trong UserDefaults (`sshtrust.profiles.v1`), kèm di trú từ cấu hình một CA.
public enum CAProfileStore {
    public static let key = "sshtrust.profiles.v1"

    /// Danh sách hiện hành: đọc đã lưu (hoặc di trú lần đầu), thêm các `ca_url`/`ca_urls` cấp sẵn còn thiếu,
    /// gắn cờ `managed`, rồi lưu lại. Không bao giờ xóa profile của người dùng vì MDM đã bỏ một URL.
    public static func load(_ d: UserDefaults, managed: ManagedConfig) -> [CAProfile] {
        var list = stored(d) ?? migrate(d, managed: managed)
        let managedURLs = normalizedUnique(managed.allCAURLs)
        for url in managedURLs where !list.contains(where: { same($0.caURL, url) }) {
            let name = CAScope.uniqueName(CAScope.defaultName(for: url), among: list.map(\.name))
            list.append(CAProfile(id: CAScope.newID(avoiding: list.map(\.id)), name: name, caURL: url))
        }
        for i in list.indices {
            list[i].managed = managedURLs.contains { same($0, list[i].caURL) }
        }
        save(list, d)
        return list
    }

    public static func save(_ list: [CAProfile], _ d: UserDefaults) {
        // Best effort: nếu không ghi được, lần khởi động sau sẽ di trú/cấp sẵn lại từ trạng thái cũ.
        if let data = try? JSONEncoder().encode(list) { d.set(data, forKey: key) }
    }

    static func stored(_ d: UserDefaults) -> [CAProfile]? {
        guard let data = d.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode([CAProfile].self, from: data)
    }

    /// Cấu hình một CA cũ (khóa `sshtrust.caURL` ở tầng gốc) thành profile `legacyID`. Trạng thái cũ mà không có
    /// `caURL` (vì CA do MDM khóa thì app không ghi `caURL`) được gán cho `ca_url` cấp sẵn.
    /// Chưa có gì cả: lần đầu chạy bản Debug dùng CA dev mặc định; bản Release không tạo profile nào.
    static func migrate(_ d: UserDefaults, managed: ManagedConfig) -> [CAProfile] {
        let legacyURL = nonEmpty(d.string(forKey: CAScope.defaultsKey("caURL", scope: CAScope.legacyID)))
        let legacyDevice = nonEmpty(d.string(forKey: CAScope.defaultsKey("deviceID", scope: CAScope.legacyID)))
        if let url = legacyURL ?? (legacyDevice != nil ? managed.caURL : nil) {
            let u = TokenBinding.normalizeCAURL(url)
            return [CAProfile(id: CAScope.legacyID, name: CAScope.defaultName(for: u), caURL: u)]
        }
        if managed.allCAURLs.isEmpty, !AppSettings.defaultCAURL.isEmpty {
            let u = TokenBinding.normalizeCAURL(AppSettings.defaultCAURL)
            return [CAProfile(id: CAScope.newID(avoiding: []), name: CAScope.defaultName(for: u), caURL: u)]
        }
        return []
    }

    static func same(_ a: String, _ b: String) -> Bool {
        TokenBinding.normalizeCAURL(a) == TokenBinding.normalizeCAURL(b)
    }

    static func normalizedUnique(_ urls: [String]) -> [String] {
        var out: [String] = []
        for u in urls.map(TokenBinding.normalizeCAURL) where !out.contains(u) { out.append(u) }
        return out
    }

    private static func nonEmpty(_ s: String?) -> String? {
        guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
        return t
    }
}
