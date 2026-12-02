import Foundation

/// Token OAuth. `description` cố ý không in giá trị token.
public struct TokenSet: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var accessToken: String
    public var refreshToken: String?
    public var idToken: String?
    public var expiry: Date?

    public init(accessToken: String, refreshToken: String? = nil, idToken: String? = nil, expiry: Date? = nil) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.idToken = idToken
        self.expiry = expiry
    }

    /// Còn dùng được ít nhất `leeway` giây nữa.
    public func isValid(now: Date = Date(), leeway: TimeInterval = 10) -> Bool {
        guard !accessToken.isEmpty else { return false }
        guard let e = expiry else { return true }
        return e.timeIntervalSince(now) > leeway
    }

    public var description: String { "TokenSet(<hidden>)" }
    public var debugDescription: String { description }
}

public protocol TokenStore: Sendable {
    /// nil khi chưa đăng nhập.
    func load() throws -> TokenSet?
    func save(_ token: TokenSet) throws
    func delete() throws
}

/// Lưu token trong Keychain; không bao giờ log token.
public struct KeychainTokenStore: TokenStore {
    private let storage: SecretStorage
    private let service: String
    private let account = "oidc_token"

    public init(storage: SecretStorage = KeychainStorage(), service: String = "vn.evgcorp.sshtrust.token") {
        self.storage = storage
        self.service = service
    }

    public func load() throws -> TokenSet? {
        guard let d = try storage.read(service: service, account: account) else { return nil }
        return try JSONDecoder().decode(TokenSet.self, from: d)
    }

    public func save(_ token: TokenSet) throws {
        try storage.write(try JSONEncoder().encode(token), service: service, account: account)
    }

    public func delete() throws { try storage.delete(service: service, account: account) }
}
