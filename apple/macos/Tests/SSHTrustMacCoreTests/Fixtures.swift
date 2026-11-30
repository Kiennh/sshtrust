import CryptoKit
import Foundation
import SSHTrustKit
import SSHTrustMacCore

// Chứng chỉ do ssh-keygen sinh (xem apple/SSHTrustKit tests): KeyID kien@d-7f3a, principals web1:deploy, web1:root,
// hiệu lực 2026-01-01 00:00:00Z .. 01:00:00Z.
let fixtureCert = "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgmpnMaUP240oBeOA3M3spD3fm+ygqyg733EvpdYiAssQAAAAIbmlzdHAyNTYAAABBBBpTOouxCJYrERVemNLsPQo8QH/nXOIMS6+uNNB/lScebQ5/QDlZuyGaJWdrRD79WrOk+NigRmMWbjpX/8QcIgYAAAAAAAAQkgAAAAEAAAALa2llbkBkLTdmM2EAAAAcAAAAC3dlYjE6ZGVwbG95AAAACXdlYjE6cm9vdAAAAABpVbkAAAAAAGlVxxAAAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAaAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQT9P7D+77DMR92or0ky27VcLPFhrHF5e3VFGHyWXPO/Swb+3qdcOhaRurbRV2KGIDKSj2GloxbzI3G9YE/6jHzAAAAZAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASQAAACAizOZppOTMeW1lfqCDVBGq0xVkr2l4QE50/02npujpLwAAACEA03xo7bXJpim9UjSmrallhjtBAJ93wpAK7dYeYWkAix0= kien@host"
let fixtureNow = Date(timeIntervalSince1970: 1767225600 + 600)

/// Host CA hợp lệ (khóa ECDSA P-256 thật, sinh lúc chạy test) để dựng dòng `@cert-authority`.
let fixtureHostCA = SSHPublicKey(P256.Signing.PrivateKey().publicKey).authorizedKey
/// Mẫu host CA của test: đủ cụ thể (không phải `*`).
let fixtureHostPattern = "*.corp.example"
/// KRL giả cho test: ssh không chạy trong test, Connector chỉ truyền đường dẫn vào `RevokedHostKeys`.
let fixtureRevocation: HostRevocation = .krl(path: "/fixture/sshtrust/host_krl")
/// Hostname thuộc phạm vi `fixtureHostPattern` (host certificate do CA cấp).
let fixtureCertifiedHost = "web1.corp.example"

func srv(_ name: String = "web1", host: String = "10.0.0.5", address: String = "", port: Int = 22, env: String = "dev",
         accounts: [MyAccount] = [MyAccount(account: "deploy", principal: "web1:deploy", via: "user")]) -> MyServer {
    MyServer(id: "id-" + name, name: name, hostname: host, address: address, port: port, env: env, description: "", accounts: accounts)
}

func acct(_ n: String, sensitive: Bool = false, expires: Date? = nil, hw: Bool = false) -> MyAccount {
    MyAccount(account: n, principal: "web1:" + n, via: "user", expiresAt: expires, sensitive: sensitive, hardwareKeyRequired: hw)
}

func device(_ id: String, _ status: String) -> DeviceResponse {
    try! JSONDecoder.api.decode(DeviceResponse.self, from: Data("""
    {"id":"\(id)","name":"mac","platform":"macos","key_protection":"software","attested":false,"status":"\(status)",
     "created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}
    """.utf8))
}

extension JSONDecoder { static var api: JSONDecoder { APICoding.makeDecoder() } }

func tempDir() -> StateDir {
    let u = FileManager.default.temporaryDirectory.appendingPathComponent("sshtrust-test-" + UUID().uuidString, isDirectory: true)
    return StateDir(url: u)
}

final class FakeBackend: Backend, @unchecked Sendable {
    var session = true
    var deviceList: [DeviceResponse] = []
    var serverList: [MyServer] = []
    var serversUnrecognized = false
    var serversError: Error?
    var serversDeviceIDs: [String] = []
    var enrolledID = "dev-1"
    var signCalls: [String] = []
    var signError: Error?
    var loginError: Error?
    var logoutError: Error?
    var devicesError: Error?
    var cert: String = fixtureCert
    /// Host CA trả kèm chứng chỉ; mặc định là khóa hợp lệ `fixtureHostCA`.
    var hostCAValue: String? = fixtureHostCA
    var issuedPrincipals: [String]?
    var loggedOut = false, keysDeleted = false, enrolled = 0
    var revoked: [String] = []
    var revokeError: Error?
    var keyProtection: KeyProtection = .software
    var pemCalls = 0
    /// Issuer/client_id "CA trả về" (CLI resolve); chỉ đọc, như `resolvedIssuer` của CLIBackend.
    var issuerFromCA: String?
    var clientIDFromCA: String?
    var resolvedIssuer: String? { issuerFromCA }
    var resolvedClientID: String? { clientIDFromCA }
    var pub = try! SSHPublicKey(x963: try! SSHCertificate(authorizedKey: fixtureCert).ecdsaPoint!)

    func hasSession() async -> Bool { session }
    func login() async throws { if let e = loginError { throw e }; session = true }
    func logout() async throws { loggedOut = true; if let e = logoutError { throw e }; session = false }
    func enroll(name: String) async throws -> DeviceResponse { enrolled += 1; return device(enrolledID, "pending") }
    func revokeDevice(id: String) async throws { if let e = revokeError { throw e }; revoked.append(id) }
    func devices() async throws -> [DeviceResponse] { if let e = devicesError { throw e }; return deviceList }
    func servers(deviceID: String) async throws -> ServerListing {
        serversDeviceIDs.append(deviceID)
        if let e = serversError { throw e }
        return ServerListing(servers: serverList, deviceUnrecognized: serversUnrecognized)
    }
    func sign(deviceID: String, principal: String) async throws -> IssuedCert {
        signCalls.append(principal)
        if let e = signError { throw e }
        let c = try SSHCertificate(authorizedKey: cert)
        return IssuedCert(authorizedKey: cert, cert: c, hostCA: hostCAValue)
    }
    func audit(_ q: AuditQuery) async throws -> AuditPage { try JSONDecoder.api.decode(AuditPage.self, from: Data(#"{"events":[],"next_cursor":null}"#.utf8)) }
    func userPublicKey() throws -> SSHPublicKey { pub }
    func userSigningKey() throws -> any UserSigningKey { SoftwareSigningKey(privateKey: P256.Signing.PrivateKey()) }
    func userKeyPEM() throws -> String? { pemCalls += 1; return "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----\n" }
    func deleteKeys() throws { keysDeleted = true }
}

final class FakeLauncher: TerminalLauncher, @unchecked Sendable {
    var opened: [URL] = []
    var scripts: [String] = []
    func open(script: URL) async throws {
        opened.append(script)
        scripts.append((try? String(contentsOf: script, encoding: .utf8)) ?? "")
    }
}

/// Agent giả: ghi lại các lời gọi, không mở socket.
final class FakeAgent: AgentService, @unchecked Sendable {
    let socketPath: String
    var running = false
    var registered: [SSHCertificate] = []
    var providerSet = 0
    var stops = 0
    var ensureError: Error?
    var registerError: Error?
    init(socketPath: String = "/tmp/fake-agent/run/agent.sock") { self.socketPath = socketPath }
    func setKeyProvider(_ p: @escaping @Sendable () throws -> any UserSigningKey) { providerSet += 1; registered = [] }
    func ensureRunning() throws { if let e = ensureError { throw e }; running = true }
    func register(certificate: SSHCertificate) throws { if let e = registerError { throw e }; registered.append(certificate) }
    func clearIdentities() { registered = [] }
    func stop() { running = false; stops += 1; registered = [] }
}
