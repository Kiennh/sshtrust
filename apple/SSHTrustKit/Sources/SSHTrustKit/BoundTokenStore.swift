import Foundation

/// Nguồn cấp token: OIDC issuer và client_id đã dùng để đăng nhập (M1, cùng quy tắc với CLI).
public struct TokenBinding: Equatable, Sendable {
    public let issuer: String
    public let clientID: String

    public init(issuer: String, clientID: String) {
        self.issuer = issuer
        self.clientID = clientID
    }
}

/// Token gắn với `TokenBinding` lúc lưu. Khi đọc, nếu binding hiện hành khác bản đã lưu, hoặc token là bản cũ
/// không có binding (không chứng minh được nguồn), thì token bị XÓA cục bộ và trả nil: refresh, revoke và
/// `id_token_hint` không bao giờ được gửi tới issuer khác, người dùng phải đăng nhập lại.
///
/// Không log giá trị token. Dùng `SecretStorage` (Keychain thật hoặc bản test).
public struct BoundTokenStore: TokenStore {
    private struct Envelope: Codable {
        var issuer: String
        var clientID: String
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
           env.issuer == binding.issuer, env.clientID == binding.clientID {
            return env.token
        }
        // Token của issuer/client khác, hoặc định dạng cũ: bỏ hẳn, không dùng lại.
        try? storage.delete(service: service, account: account)
        return nil
    }

    public func save(_ token: TokenSet) throws {
        let env = Envelope(issuer: binding.issuer, clientID: binding.clientID, token: token)
        try storage.write(try JSONEncoder().encode(env), service: service, account: account)
    }

    public func delete() throws { try storage.delete(service: service, account: account) }
}
