import Foundation

/// Nguồn cấp token: OIDC issuer, client_id và `ca_url` đã dùng để đăng nhập (M1, L7; cùng quy tắc với CLI).
/// `caURL` được chuẩn hóa khi tạo (xem `normalizeCAURL`) để so sánh ổn định; cùng issuer/client_id nhưng khác CA
/// (MDM đổi `ca_url`) vẫn là nguồn khác, không được dùng lại token.
public struct TokenBinding: Equatable, Sendable {
    public let issuer: String
    public let clientID: String
    public let caURL: String

    public init(issuer: String, clientID: String, caURL: String) {
        self.issuer = issuer
        self.clientID = clientID
        self.caURL = Self.normalizeCAURL(caURL)
    }

    /// Chuẩn hóa `ca_url` để so sánh: bỏ khoảng trắng đầu/cuối, scheme và host viết thường, bỏ cổng mặc định
    /// (443/https, 80/http), bỏ dấu `/` cuối đường dẫn. Không phân giải DNS và không đổi nghĩa URL.
    /// Chuỗi không parse được thì giữ nguyên (đã trim): khi đó chỉ khớp đúng chuỗi, an toàn hơn là bỏ qua.
    public static func normalizeCAURL(_ raw: String) -> String {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var c = URLComponents(string: t), let scheme = c.scheme?.lowercased(), let host = c.host?.lowercased() else {
            return t
        }
        c.scheme = scheme
        c.host = host
        if (scheme == "https" && c.port == 443) || (scheme == "http" && c.port == 80) { c.port = nil }
        var p = c.path
        while p.hasSuffix("/") { p.removeLast() }
        c.path = p
        return c.string ?? t
    }
}

/// Token gắn với `TokenBinding` lúc lưu. Khi đọc, nếu binding hiện hành khác bản đã lưu, hoặc token là bản cũ
/// không có binding (không chứng minh được nguồn), thì token bị XÓA cục bộ và trả nil: refresh, revoke và
/// `id_token_hint` không bao giờ được gửi tới issuer hoặc CA khác, người dùng phải đăng nhập lại.
///
/// Không log giá trị token. Dùng `SecretStorage` (Keychain thật hoặc bản test).
public struct BoundTokenStore: TokenStore {
    private struct Envelope: Codable {
        var issuer: String
        var clientID: String
        /// Bản ghi trước L7 không có trường này: decode lỗi/lệch nên bị coi là không chứng minh được nguồn.
        var caURL: String
        var token: TokenSet
    }

    private let storage: SecretStorage
    private let service: String
    private let account = "oidc_token"
    private let binding: TokenBinding

    public init(binding: TokenBinding, storage: SecretStorage = KeychainStorage(),
                service: String = "vn.evgcorp.sshtrust.token") {
        self.binding = binding
        self.storage = storage
        self.service = service
    }

    public func load() throws -> TokenSet? {
        guard let d = try storage.read(service: service, account: account) else { return nil }
        if let env = try? JSONDecoder().decode(Envelope.self, from: d),
           env.issuer == binding.issuer, env.clientID == binding.clientID, env.caURL == binding.caURL {
            return env.token
        }
        // Token của issuer/client/CA khác, hoặc định dạng cũ: bỏ hẳn, không dùng lại.
        try? storage.delete(service: service, account: account)
        return nil
    }

    public func save(_ token: TokenSet) throws {
        let env = Envelope(issuer: binding.issuer, clientID: binding.clientID, caURL: binding.caURL, token: token)
        try storage.write(try JSONEncoder().encode(env), service: service, account: account)
    }

    public func delete() throws { try storage.delete(service: service, account: account) }
}
