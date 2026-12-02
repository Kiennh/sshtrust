import Foundation
import SSHTrustKit

/// Chứng chỉ vừa được CA cấp.
public struct IssuedCert: Sendable {
    public let authorizedKey: String
    public let cert: SSHCertificate
    public let hostCA: String?
    public init(authorizedKey: String, cert: SSHCertificate, hostCA: String?) {
        self.authorizedKey = authorizedKey; self.cert = cert; self.hostCA = hostCA
    }
}

/// Thông tin máy gửi khi enroll. Do app cung cấp (UIDevice) để lõi không phụ thuộc UIKit.
public struct DeviceProfile: Sendable, Equatable {
    public var defaultName: String
    /// Dạng "iOS 17.4". Không gửi serial (iOS không cho đọc).
    public var osVersion: String
    public init(defaultName: String, osVersion: String) { self.defaultName = defaultName; self.osVersion = osVersion }
}

/// Mọi thứ app cần từ CA/Keycloak/Keychain; tách thành protocol để test không cần mạng.
public protocol Backend: Sendable {
    func hasSession() async -> Bool
    func login() async throws
    func logout() async throws
    func enroll(name: String) async throws -> DeviceResponse
    func devices() async throws -> [DeviceResponse]
    /// `deviceID` của thiết bị đã enroll trên máy (rỗng nếu chưa có) để thấy cả server cấp riêng cho thiết bị.
    func servers(deviceID: String) async throws -> ServerListing
    func sign(deviceID: String, principal: String) async throws -> IssuedCert
    func audit(_ q: AuditQuery) async throws -> AuditPage
    func userPublicKey() throws -> SSHPublicKey
    /// Chế độ tương thích: sinh khóa user TẠM (chỉ trong bộ nhớ, khác `id_ecdsa`) và xin cert cho khóa đó.
    /// Chỉ gọi khi người dùng chủ động xuất; ném lỗi nếu khóa thiết bị nằm trong phần cứng.
    func issueExportKey(deviceID: String, principal: String) async throws -> ExportedKey
    func deleteKeys() throws
    /// Khóa SSH của thiết bị (được CA chứng nhận) cho terminal nhúng, để ký trực tiếp bằng khóa trong chip/Keychain.
    /// Không xuất khóa; Secure Enclave vẫn đòi Face ID/Touch ID ở mỗi lần ký.
    func userSigningKey() throws -> any SigningKey
    /// Loại khóa đang dùng. Khóa `.secureEnclave` không xuất được nên chế độ tương thích bị vô hiệu.
    var keyProtection: KeyProtection { get }
}

public extension Backend {
    var keyProtection: KeyProtection { .software }
    func userSigningKey() throws -> any SigningKey {
        throw ConnectError(message: IOSCoreLocalization.text("ios.backend.terminal_unsupported"))
    }
}

/// Cài đặt thật: Keycloak (OIDC + PKCE qua ASWebAuthenticationSession) + CA + khóa trong Keychain (phần mềm) hoặc Secure Enclave.
/// `client` là cấu hình CA trả về (issuer, client_id); token được gắn với đúng cặp này (`BoundTokenStore`).
public final class LiveBackend: Backend, @unchecked Sendable {
    private let ca: CAClient
    private let oidc: OIDCClient
    private let tokens: TokenStore
    private let keys: any KeyStore
    private let browser: BrowserAuthenticating
    private let profile: DeviceProfile
    private let requiredACR: String

    public init(settings: AppSettings, client: ClientDiscovery, profile: DeviceProfile, browser: BrowserAuthenticating,
                tokens: TokenStore? = nil, keys: any KeyStore? = nil) throws {
        let cfg = OIDCConfig(issuer: try client.issuerURL(), clientID: client.clientID)
        // Token theo profile: service Keychain riêng (`CAScope`), không bao giờ đọc được token của CA khác.
        let store = tokens ?? BoundTokenStore(binding: TokenBinding(issuer: client.issuer, clientID: client.clientID, caURL: settings.caURL),
                                              service: CAScope.service(CAScope.tokenService, scope: settings.scopeID))
        self.requiredACR = client.requiredACR
        self.oidc = OIDCClient(flow: OIDCFlow(config: cfg), store: store)
        self.ca = CAClient(baseURL: try settings.caBaseURL())
        self.tokens = store; self.keys = keys ?? KeyStoreSelection.makeStore(settings: settings); self.browser = browser; self.profile = profile
    }

    public func hasSession() async -> Bool { ((try? tokens.load()) ?? nil) != nil }
    public func login() async throws { _ = try await oidc.login(browser: browser, acrValues: requiredACR.isEmpty ? nil : requiredACR) }
    public func logout() async throws { try await oidc.logout(browser: browser) }

    public func enroll(name: String) async throws -> DeviceResponse {
        let info = DeviceInfo(name: name, platform: "ios", osVersion: profile.osVersion, serial: nil)
        return try await ca.enroll(token: try await oidc.validAccessToken(), keyStore: keys, info: info)
    }

    public func devices() async throws -> [DeviceResponse] { try await ca.devices(token: try await oidc.validAccessToken()) }
    public func servers(deviceID: String) async throws -> ServerListing {
        try await ca.serverListing(token: try await oidc.validAccessToken(), deviceId: deviceID)
    }
    public func audit(_ q: AuditQuery) async throws -> AuditPage { try await ca.auditMe(token: try await oidc.validAccessToken(), query: q) }

    public func sign(deviceID: String, principal: String) async throws -> IssuedCert {
        let r = try await ca.sign(token: try await oidc.validAccessToken(), keyStore: keys, deviceID: deviceID, principals: [principal])
        return IssuedCert(authorizedKey: r.response.certificate, cert: r.certificate, hostCA: r.response.hostCA)
    }

    public func userPublicKey() throws -> SSHPublicKey { try keys.userKey().publicKey }
    public func userSigningKey() throws -> any SigningKey { try keys.userKey() }
    public func issueExportKey(deviceID: String, principal: String) async throws -> ExportedKey {
        try await EphemeralExport.issue(ca: ca, token: try await oidc.validAccessToken(), keyStore: keys, deviceID: deviceID, principal: principal)
    }
    public func deleteKeys() throws { try keys.deleteAll() }
    public var keyProtection: KeyProtection { keys.protection }
}
