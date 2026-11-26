import CryptoKit
import Foundation
import XCTest
@testable import SSHTrustKit

final class KeyTests: XCTestCase {
    func testAuthorizedKeyRoundTrip() throws {
        let k = SSHPublicKey(P256.Signing.PrivateKey().publicKey)
        let line = k.authorizedKey
        XCTAssertTrue(line.hasPrefix("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY"))
        XCTAssertTrue(line.hasSuffix("\n"))
        XCTAssertEqual(try SSHPublicKey(authorizedKey: line), k)
        XCTAssertEqual(try SSHPublicKey(authorizedKey: line.trimmingCharacters(in: .newlines) + " comment here"), k)
        XCTAssertTrue(k.fingerprint.hasPrefix("SHA256:"))
    }

    func testRejectsBadKeys() {
        XCTAssertThrowsError(try SSHPublicKey(authorizedKey: "ssh-ed25519 AAAA"))
        XCTAssertThrowsError(try SSHPublicKey(authorizedKey: "ecdsa-sha2-nistp256 !!!"))
        XCTAssertThrowsError(try SSHPublicKey(x963: Data(repeating: 4, count: 65))) // không nằm trên đường cong
    }

    func testSoftwareKeyStorePersistsAndIsDistinct() throws {
        let st = InMemoryStorage()
        let ks = SoftwareKeychainKeyStore(storage: st, service: "t")
        XCTAssertEqual(ks.protection, .software)
        XCTAssertEqual(ks.protection.rawValue, "software")
        let d1 = try ks.deviceKey().publicKey, u1 = try ks.userKey().publicKey
        XCTAssertNotEqual(d1, u1)
        let ks2 = SoftwareKeychainKeyStore(storage: st, service: "t")
        XCTAssertEqual(try ks2.deviceKey().publicKey, d1)
        XCTAssertEqual(try ks2.userKey().publicKey, u1)
        try ks.deleteAll()
        XCTAssertNotEqual(try ks.deviceKey().publicKey, d1)
    }

    /// Keychain thật: dùng service riêng và dọn sau khi chạy.
    func testRealKeychainRoundTrip() throws {
        let svc = "vn.evgcorp.sshtrust.test." + UUID().uuidString
        let st = KeychainStorage()
        defer { try? st.delete(service: svc, account: "a") }
        do {
            XCTAssertNil(try st.read(service: svc, account: "a"))
            try st.write(Data([1, 2, 3]), service: svc, account: "a")
            XCTAssertEqual(try st.read(service: svc, account: "a"), Data([1, 2, 3]))
            try st.write(Data([9]), service: svc, account: "a")
            XCTAssertEqual(try st.read(service: svc, account: "a"), Data([9]))
            try st.delete(service: svc, account: "a")
            XCTAssertNil(try st.read(service: svc, account: "a"))
        } catch let e as KeychainError {
            throw XCTSkip("Keychain không dùng được trong môi trường test này: \(e)")
        }
    }

    func testTokenStoreAndRedaction() throws {
        let ts = KeychainTokenStore(storage: InMemoryStorage(), service: "t")
        XCTAssertNil(try ts.load())
        let tok = TokenSet(accessToken: "SECRET-AT", refreshToken: "SECRET-RT", expiry: Date().addingTimeInterval(60))
        try ts.save(tok)
        XCTAssertEqual(try ts.load(), tok)
        XCTAssertFalse("\(tok)".contains("SECRET"))
        XCTAssertFalse(String(reflecting: tok).contains("SECRET"))
        XCTAssertTrue(tok.isValid())
        XCTAssertFalse(TokenSet(accessToken: "x", expiry: Date().addingTimeInterval(-1)).isValid())
        try ts.delete()
        XCTAssertNil(try ts.load())
    }

    func testOpenSSHPrivateKeyExportShape() throws {
        let key = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let pem = try XCTUnwrap(key.exportOpenSSHPrivateKey(comment: "test"))
        XCTAssertTrue(pem.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
        let b64 = pem.split(separator: "\n").dropFirst().dropLast().joined()
        let raw = try XCTUnwrap(Data(base64Encoded: b64))
        XCTAssertTrue(raw.starts(with: Data("openssh-key-v1\0".utf8)))
    }

    /// Đối chiếu với ssh-keygen thật (chỉ macOS): khóa xuất ra phải đọc được và ra đúng public key.
    func testExportedKeyAcceptedBySSHKeygen() throws {
        #if os(macOS)
        let keygen = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: keygen) else { throw XCTSkip("không có ssh-keygen") }
        let key = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let f = dir.appendingPathComponent("id")
        try XCTUnwrap(key.exportOpenSSHPrivateKey(comment: "t")).write(to: f, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: f.path)
        let p = Process(); p.executableURL = URL(fileURLWithPath: keygen); p.arguments = ["-y", "-f", f.path]
        let out = Pipe(); p.standardOutput = out; p.standardError = Pipe()
        try p.run(); p.waitUntilExit()
        XCTAssertEqual(p.terminationStatus, 0)
        let s = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertEqual(try SSHPublicKey(authorizedKey: s), key.publicKey)
        #else
        throw XCTSkip("chỉ macOS")
        #endif
    }
}
