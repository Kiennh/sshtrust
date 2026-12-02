import Foundation
import SSHTrustKit
#if canImport(IOKit)
import IOKit
#endif

/// Chứng chỉ vừa được CA cấp.
public struct IssuedCert: Sendable {
    public let authorizedKey: String
    public let cert: SSHCertificate
    public let hostCA: String?
    public init(authorizedKey: String, cert: SSHCertificate, hostCA: String?) {
        self.authorizedKey = authorizedKey; self.cert = cert; self.hostCA = hostCA
    }
}

/// Mọi thứ app cần từ CA/Keycloak/Keychain. Tách thành protocol để test logic mà không cần mạng.
public protocol Backend: Sendable {
    func hasSession() async -> Bool
    func login() async throws
    func logout() async throws
    func enroll(name: String) async throws -> DeviceResponse
    func devices() async throws -> [DeviceResponse]
    /// Thu hồi thiết bị ở CA (POST /v1/devices/{id}/revoke).
    func revokeDevice(id: String) async throws
    /// Backend ủy quyền cho CLI `sshtrust`: lệnh (argv đầy đủ) để chạy trong Terminal. nil = app tự xin chứng chỉ (Connector).
    func sshInvocation(server: String, account: String) -> [String]?
    /// `deviceID` của thiết bị đã enroll trên máy (rỗng nếu chưa có) để thấy cả server cấp riêng cho thiết bị.
    func servers(deviceID: String) async throws -> ServerListing
    func sign(deviceID: String, principal: String) async throws -> IssuedCert
    func audit(_ q: AuditQuery) async throws -> AuditPage
    func userPublicKey() throws -> SSHPublicKey
    /// Khóa riêng dạng OpenSSH PEM để `ssh -o IdentityFile`; nil nếu khóa nằm trong phần cứng.
    func userKeyPEM() throws -> String?
    /// Xóa khóa thiết bị + khóa SSH (khi đăng xuất hoàn toàn).
    func deleteKeys() throws
    /// Loại khóa đang dùng. Khóa `.secureEnclave` không xuất được nên ssh lấy chữ ký qua ssh-agent của app.
    var keyProtection: KeyProtection { get }
    /// Khóa người dùng để agent ký (chỉ dùng cho khóa không xuất được).
    func userSigningKey() throws -> any UserSigningKey
    /// Issuer Keycloak mà CLI đang dùng (lấy từ CA) lần `status` gần nhất; nil nếu chưa biết. Chỉ đọc.
    var resolvedIssuer: String? { get }
    /// client_id mà CLI đang dùng (lấy từ CA) lần `status` gần nhất; nil nếu chưa biết. Chỉ đọc.
    var resolvedClientID: String? { get }
    /// device_id mà CA này đã cấp cho máy (theo CLI), lần `status` gần nhất; nil nếu backend không hỏi CLI.
    var enrolledDeviceID: String? { get }
}

public extension Backend {
    var resolvedIssuer: String? { nil }
    var resolvedClientID: String? { nil }
    var enrolledDeviceID: String? { nil }
    func revokeDevice(id: String) async throws {}
    func sshInvocation(server: String, account: String) -> [String]? { nil }
    var keyProtection: KeyProtection { .software }
    func userSigningKey() throws -> any UserSigningKey { throw ConnectError(message: MacLocalization.text("mac.backend.no_agent_key")) }
}

/// Cài đặt thật: Keycloak (OIDC + PKCE) + CA + khóa phần mềm (Keychain) hoặc Secure Enclave.
public final class LiveBackend: Backend, @unchecked Sendable {
    private let ca: CAClient
    private let oidc: OIDCClient
    private let tokens: TokenStore
    private let keys: any KeyStore
    private let browser: BrowserAuthenticating

    /// `oidc`: issuer và client_id do nơi gọi cấp (không đọc từ Settings; app macOS không còn đường này).
    /// `keys` nil = chọn theo `KeyStoreSelection` (Secure Enclave nếu bật ưu tiên và máy có; đã enroll thì giữ loại đã ghi).
    public init(settings: AppSettings, oidc cfg: OIDCConfig, browser: BrowserAuthenticating, dir: StateDir = .standard(),
                tokens: TokenStore? = nil, keys: (any KeyStore)? = nil) throws {
        // Token theo CA: mục Keychain gắn với thư mục profile, không dùng chung giữa các CA.
        let store = tokens ?? KeychainTokenStore(service: "vn.evgcorp.sshtrust.token." + dir.scopeID)
        self.oidc = OIDCClient(flow: OIDCFlow(config: cfg), store: store)
        self.ca = CAClient(baseURL: try settings.caBaseURL())
        self.tokens = store
        self.keys = keys ?? KeyStoreSelection.makeStore(settings: settings, dir: dir)
        self.browser = browser
    }

    public func hasSession() async -> Bool { ((try? tokens.load()) ?? nil) != nil }
    public func login() async throws { _ = try await oidc.login(browser: browser) }
    public func logout() async throws { try await oidc.logout(browser: browser) }

    public func enroll(name: String) async throws -> DeviceResponse {
        let info = DeviceInfo(name: name, platform: "macos", osVersion: HostInfo.osVersion(), serial: HostInfo.serial())
        return try await ca.enroll(token: try await oidc.validAccessToken(), keyStore: keys, info: info)
    }

    public func devices() async throws -> [DeviceResponse] { try await ca.devices(token: try await oidc.validAccessToken()) }
    public func revokeDevice(id: String) async throws {
        try await ca.revokeDevice(token: try await oidc.validAccessToken(), id: id)
    }
    public func servers(deviceID: String) async throws -> ServerListing {
        try await ca.serverListing(token: try await oidc.validAccessToken(), deviceId: deviceID)
    }
    public func audit(_ q: AuditQuery) async throws -> AuditPage { try await ca.auditMe(token: try await oidc.validAccessToken(), query: q) }

    public func sign(deviceID: String, principal: String) async throws -> IssuedCert {
        let r = try await ca.sign(token: try await oidc.validAccessToken(), keyStore: keys, deviceID: deviceID, principals: [principal])
        return IssuedCert(authorizedKey: r.response.certificate, cert: r.certificate, hostCA: r.response.hostCA)
    }

    public func userPublicKey() throws -> SSHPublicKey { try keys.userKey().publicKey }
    public func userKeyPEM() throws -> String? { try keys.userKey().exportOpenSSHPrivateKey(comment: "sshtrust") }
    public func deleteKeys() throws { try keys.deleteAll() }
    public var keyProtection: KeyProtection { keys.protection }
    public func userSigningKey() throws -> any UserSigningKey { try keys.userKey() }
}

/// Thông tin máy gửi khi enroll, giống `osVersion()` / `serialNumber()` của CLI Go.
public enum HostInfo {
    public static func osVersion() -> String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        let patch = v.patchVersion == 0 ? "" : ".\(v.patchVersion)"
        #if arch(arm64)
        let arch = "arm64"
        #else
        let arch = "amd64"
        #endif
        return "macOS \(v.majorVersion).\(v.minorVersion)\(patch) (\(arch))"
    }

    /// Số serial phần cứng; nil khi không đọc được (máy ảo).
    public static func serial() -> String? {
        #if canImport(IOKit)
        let svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard svc != 0 else { return nil }
        defer { IOObjectRelease(svc) }
        let v = IORegistryEntryCreateCFProperty(svc, "IOPlatformSerialNumber" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
        let s = (v as? String) ?? ""
        return s.isEmpty ? nil : s
        #else
        return nil
        #endif
    }

    public static func defaultDeviceName() -> String {
        let n = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        return n.trimmingCharacters(in: .whitespaces).isEmpty ? "mac" : n
    }
}
