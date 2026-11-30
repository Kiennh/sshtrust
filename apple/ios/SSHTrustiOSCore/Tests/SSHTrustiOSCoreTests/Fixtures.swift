import Foundation
import SSHTrustKit
@testable import SSHTrustiOSCore

// Chứng chỉ do ssh-keygen sinh: KeyID kien@d-7f3a, principals web1:deploy, web1:root, hiệu lực 2026-01-01 00:00Z..01:00Z.
let fixtureCert = "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgmpnMaUP240oBeOA3M3spD3fm+ygqyg733EvpdYiAssQAAAAIbmlzdHAyNTYAAABBBBpTOouxCJYrERVemNLsPQo8QH/nXOIMS6+uNNB/lScebQ5/QDlZuyGaJWdrRD79WrOk+NigRmMWbjpX/8QcIgYAAAAAAAAQkgAAAAEAAAALa2llbkBkLTdmM2EAAAAcAAAAC3dlYjE6ZGVwbG95AAAACXdlYjE6cm9vdAAAAABpVbkAAAAAAGlVxxAAAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAaAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQT9P7D+77DMR92or0ky27VcLPFhrHF5e3VFGHyWXPO/Swb+3qdcOhaRurbRV2KGIDKSj2GloxbzI3G9YE/6jHzAAAAZAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASQAAACAizOZppOTMeW1lfqCDVBGq0xVkr2l4QE50/02npujpLwAAACEA03xo7bXJpim9UjSmrallhjtBAJ93wpAK7dYeYWkAix0= kien@host"
let fixtureNow = Date(timeIntervalSince1970: 1767225600 + 600)

/// Host CA hợp lệ (khóa P-256 ngẫu nhiên, một lần mỗi lần chạy test).
let fixtureHostCAKey = SoftwareSigningKey.ephemeral().publicKey
let fixtureHostCA = String(fixtureHostCAKey.authorizedKey.dropLast())

func srv(_ name: String = "web1", host: String = "10.0.0.5", address: String = "", port: Int = 22, env: String = "dev",
         accounts: [MyAccount] = [MyAccount(account: "deploy", principal: "web1:deploy", via: "user")]) -> MyServer {
    MyServer(id: "id-" + name, name: name, hostname: host, address: address, port: port, env: env, description: "", accounts: accounts)
}

func device(_ id: String, _ status: String) -> DeviceResponse {
    try! APICoding.makeDecoder().decode(DeviceResponse.self, from: Data("""
    {"id":"\(id)","name":"iPhone","platform":"ios","key_protection":"software","attested":false,"status":"\(status)",
     "created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}
    """.utf8))
}

/// Cấu hình CA giả cho test (không gọi mạng). `pattern` là mẫu host CA trả về ("" = CA không cấp).
func fakeResolver(pattern: String = "*.corp.example", issuer: String = "https://sso.example.com/realms/x",
                  clientID: String = "sshtrust-ios") -> ClientResolver {
    let c = ClientDiscovery(issuer: issuer, clientID: clientID, hostPattern: pattern)
    return { _, _ in DiscoveryResult(config: c, notice: nil, fromCache: false) }
}

final class FakeBackend: Backend, @unchecked Sendable {
    var session = true
    var deviceList: [DeviceResponse] = []
    var serverList: [MyServer] = []
    var serversUnrecognized = false
    /// Lỗi chung cho devices() và servers() (CA sập); `serversFailure` chỉ cho servers().
    var failure: Error?
    var serversFailure: Error?
    var serversDeviceIDs: [String] = []
    var enrolledID = "dev-1"
    var enrolledNames: [String] = []
    var signCalls: [String] = []
    var signError: Error?
    var logoutError: Error?
    var cert: String = fixtureCert
    var exportCalls: [String] = []
    var exportPEMs: [String] = []
    var hostCA: String? = fixtureHostCA
    var keyProtection: KeyProtection = .software
    var loggedOut = false, keysDeleted = false
    var pub = try! SSHPublicKey(x963: try! SSHCertificate(authorizedKey: fixtureCert).ecdsaPoint!)

    func hasSession() async -> Bool { session }
    func login() async throws { session = true }
    func logout() async throws { loggedOut = true; if let e = logoutError { throw e }; session = false }
    func enroll(name: String) async throws -> DeviceResponse { enrolledNames.append(name); return device(enrolledID, "pending") }
    func devices() async throws -> [DeviceResponse] { if let f = failure { throw f }; return deviceList }
    func servers(deviceID: String) async throws -> ServerListing {
        serversDeviceIDs.append(deviceID)
        if let f = failure ?? serversFailure { throw f }
        return ServerListing(servers: serverList, deviceUnrecognized: serversUnrecognized)
    }
    func sign(deviceID: String, principal: String) async throws -> IssuedCert {
        signCalls.append(principal)
        if let e = signError { throw e }
        return IssuedCert(authorizedKey: cert, cert: try SSHCertificate(authorizedKey: cert), hostCA: hostCA)
    }
    func audit(_ q: AuditQuery) async throws -> AuditPage {
        try APICoding.makeDecoder().decode(AuditPage.self, from: Data(#"{"events":[],"next_cursor":null}"#.utf8))
    }
    var signingKey: (any SigningKey)? = SoftwareSigningKey.ephemeral()
    func userPublicKey() throws -> SSHPublicKey { pub }
    func userSigningKey() throws -> any SigningKey {
        guard let k = signingKey else { throw ConnectError(message: "không có khóa") }
        return k
    }
    /// Cert là fixture (khóa `pub`) vì test không có CA để ký; PEM là khóa tạm thật, mỗi lần một khóa mới.
    func issueExportKey(deviceID: String, principal: String) async throws -> ExportedKey {
        if keyProtection == .secureEnclave { throw ConnectError(message: CompatWarning.secureEnclaveBody) }
        exportCalls.append(principal)
        let eph = SoftwareSigningKey.ephemeral()
        let pem = try eph.exportOpenSSHPrivateKey(comment: "sshtrust-export")!
        exportPEMs.append(pem)
        return ExportedKey(privateKeyPEM: pem, publicKey: exportKeyOverride ?? pub,
                           issued: IssuedCert(authorizedKey: cert, cert: try SSHCertificate(authorizedKey: cert), hostCA: hostCA))
    }
    var exportKeyOverride: SSHPublicKey?
    func deleteKeys() throws { keysDeleted = true }
}
