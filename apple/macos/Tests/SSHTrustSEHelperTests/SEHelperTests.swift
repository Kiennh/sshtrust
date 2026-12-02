import CryptoKit
import Foundation
import XCTest
import SSHTrustKit
@testable import SSHTrustSEHelper

/// Kho khóa giả (khóa phần mềm) để test giao thức mà không cần Secure Enclave/Touch ID.
/// Chứng chỉ ecdsa-sha2-nistp256 tổng hợp cho khóa `pub` (chữ ký CA giả) và dữ liệu userauth cho nó.
func fakeCert(for pub: SSHPublicKey) -> SSHCertificate {
    var w = SSHWriter()
    w.string(UserAuthRequest.certAlgorithm); w.string(Data(repeating: 7, count: 32))
    w.string("nistp256"); w.string(pub.x963)
    w.raw(Data([0, 0, 0, 0, 0, 0, 0, 5])); w.uint32(1); w.string("kien@d-1")
    var p = SSHWriter(); p.string("web1:deploy"); w.string(p.data)
    w.raw(Data([0, 0, 0, 0, 0, 0, 3, 0xe8, 0, 0, 0, 0, 0, 0, 7, 0xd0]))
    w.string(Data()); w.string(Data()); w.string(Data()); w.string(Data([1])); w.string(Data([2]))
    return try! SSHCertificate(blob: w.data)
}
func userAuth(for cert: SSHCertificate, method: String = "publickey", hostKey: Data? = nil, algo: String? = nil) -> Data {
    var w = SSHWriter()
    w.string(Data(repeating: 9, count: 32)); w.byte(50); w.string("kien"); w.string("ssh-connection"); w.string(method)
    w.byte(1); w.string(algo ?? cert.keyType); w.string(cert.blob)
    if let h = hostKey { w.string(h) }
    return w.data
}

final class FakeKeyStore: KeyStore, @unchecked Sendable {
    var keyCalls = 0
    var protection: KeyProtection { .secureEnclave }
    let dev = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
    /// Khóa SSH = khóa thiết bị (một blob `device_se`), như `SecureEnclaveKeyStore.userKey()`.
    var usr: SoftwareSigningKey { dev }
    var error: Error?
    var deleted = false
    func deviceKey() throws -> any SigningKey { keyCalls += 1; if let e = error { throw e }; return dev }
    func userKey() throws -> any UserSigningKey { keyCalls += 1; if let e = error { throw e }; return usr }
    func deleteAll() throws { if let e = error { throw e }; deleted = true }
}

final class SEHelperTests: XCTestCase {
    func run(_ args: [String], stdin: Data = Data(), available: Bool = true, store: FakeKeyStore = FakeKeyStore(),
             dirSeen: ((URL) -> Void)? = nil, reasons: ((SecureEnclaveKeyStore.AuthenticationReasons) -> Void)? = nil) async -> SEHelper.Result {
        await SEHelper.run(args: args, secureEnclaveAvailable: available, readInput: { stdin },
                           makeStore: { dirSeen?($0); reasons?($1); return store })
    }
    let enrollMsg = Data("sshtrust-enroll-v1\n1767225600\nAAAA".utf8)
    let signMsg = Data("sshtrust-sign-v1\n1767225600\nd-1\nAAAA".utf8)

    func testAvailable() async {
        let a = await run(["available"], available: true)
        XCTAssertEqual(a.exit, 0); XCTAssertTrue(a.stdout.isEmpty)
        let b = await run(["available"], available: false)
        XCTAssertEqual(b.exit, 1); XCTAssertTrue(b.stdout.isEmpty)
        XCTAssertTrue(b.stderr.contains("Secure Enclave"))
    }

    func testPubkeyIsExactlyOneAuthorizedKeysLine() async throws {
        let st = FakeKeyStore()
        var seen: URL?
        let r = await run(["pubkey", "--dir", "/tmp/x/../keys", "--role", "user"], store: st) { seen = $0 }
        XCTAssertEqual(r.exit, 0)
        XCTAssertEqual(seen?.path, "/tmp/keys", "đường dẫn được chuẩn hóa")
        let s = String(data: r.stdout, encoding: .utf8)!
        XCTAssertEqual(s, st.usr.publicKey.authorizedKey)
        XCTAssertEqual(s.filter { $0 == "\n" }.count, 1)
        XCTAssertTrue(s.hasPrefix("ecdsa-sha2-nistp256 AAAA"))
        let d = await run(["pubkey", "--dir", "/tmp/k", "--role", "device"], store: st)
        XCTAssertEqual(String(data: d.stdout, encoding: .utf8), st.dev.publicKey.authorizedKey)
        XCTAssertEqual(d.stdout, r.stdout, "hai role in cùng một khóa")
    }

    func testSignOutputVerifiesAgainstRawMessageSHA256() async throws {
        let st = FakeKeyStore()
        let msg = signMsg
        let r = await run(["sign", "--dir", "/tmp/k", "--role", "device"], stdin: msg, store: st)
        XCTAssertEqual(r.exit, 0)
        let s = String(data: r.stdout, encoding: .utf8)!
        XCTAssertTrue(s.hasSuffix("\n")); XCTAssertEqual(s.filter { $0 == "\n" }.count, 1)
        let raw = Data(base64Encoded: s.trimmingCharacters(in: .newlines))!
        XCTAssertEqual(raw.count, 64)
        let sig = try P256.Signing.ECDSASignature(rawRepresentation: raw)
        XCTAssertTrue(st.dev.publicKey.cryptoKitKey.isValidSignature(sig, for: msg))     // ký SHA-256 của đúng từng byte
        // Qua PoP wire: Go VerifyProof nhận cùng định dạng.
        XCTAssertTrue(PoP.verify(publicKey: st.dev.publicKey, message: msg, proof: try PoP.proof(rawRS: raw)))
    }

    func testSignRejectsEmptyAndOversizedInput() async {
        let e = await run(["sign", "--dir", "/tmp/k", "--role", "device"], stdin: Data())
        XCTAssertEqual(e.exit, 1); XCTAssertTrue(e.stdout.isEmpty)
        let prefix = Data("sshtrust-sign-v1\n".utf8)
        let big = await run(["sign", "--dir", "/tmp/k", "--role", "device"], stdin: prefix + Data(repeating: 1, count: SEHelper.maxInput))
        XCTAssertEqual(big.exit, 1); XCTAssertTrue(big.stdout.isEmpty); XCTAssertTrue(big.stderr.contains("1 MiB"))
        let ok = await run(["sign", "--dir", "/tmp/k", "--role", "device"], stdin: prefix + Data(repeating: 1, count: SEHelper.maxInput - prefix.count))
        XCTAssertEqual(ok.exit, 0)
    }

    // MARK: Miền thông điệp theo role (L2)

    func testDeviceRoleSignsOnlyEnrollAndSignMessagesAndNeverTouchesKeyOtherwise() async {
        await SEMessages.$languageOverride.withValue("vi") {
        for (msg, want) in [(enrollMsg, "SSHTrust: đăng ký thiết bị"), (signMsg, "SSHTrust: xin chứng chỉ")] {
            let st = FakeKeyStore()
            var got: SecureEnclaveKeyStore.AuthenticationReasons?
            let r = await run(["sign", "--dir", "/tmp/k", "--role", "device"], stdin: msg, store: st, reasons: { got = $0 })
            XCTAssertEqual(r.exit, 0)
            XCTAssertEqual(got?.device, want)
            XCTAssertNil(got?.user)
        }
        let st = FakeKeyStore()
        let cert = fakeCert(for: st.usr.publicKey)
        let bad: [(String, Data)] = [
            ("tùy ý", Data("hello".utf8)),
            ("thiếu newline", Data("sshtrust-sign-v1".utf8)),
            ("tiền tố khác phiên bản", Data("sshtrust-sign-v2\nx".utf8)),
            ("tiền tố không ở đầu", Data("x sshtrust-sign-v1\n".utf8)),
            ("userauth", userAuth(for: cert)),
            ("SSHSIG", Data("SSHSIG".utf8) + Data(repeating: 0, count: 20)),
            ("host-sign", Data("sshtrust-host-sign-v1\n1\n".utf8)),
        ]
        for (name, d) in bad {
            var made = false
            let r = await SEHelper.run(args: ["sign", "--dir", "/tmp/k", "--role", "device"], secureEnclaveAvailable: true,
                                       readInput: { d }, makeStore: { _, _ in made = true; return st })
            XCTAssertEqual(r.exit, 1, name); XCTAssertTrue(r.stdout.isEmpty, name)
            XCTAssertTrue(r.stderr.contains("EnrollMessage"), name)
            XCTAssertFalse(made, "\(name): không dựng kho khóa")
        }
        XCTAssertEqual(st.keyCalls, 0, "ngoài miền: không gọi Secure Enclave")
    }
    }

    func testUserRoleSignsOnlyUserAuthForItsOwnCertificate() async throws {
        try await SEMessages.$languageOverride.withValue("vi") {
        let st = FakeKeyStore()
        let cert = fakeCert(for: st.usr.publicKey)
        var got: SecureEnclaveKeyStore.AuthenticationReasons?
        let good = userAuth(for: cert)
        let r = await run(["sign", "--dir", "/tmp/k", "--role", "user"], stdin: good, store: st, reasons: { got = $0 })
        XCTAssertEqual(r.exit, 0, r.stderr)
        XCTAssertEqual(got?.user, "SSHTrust: đăng nhập SSH")
        let raw = Data(base64Encoded: String(data: r.stdout, encoding: .utf8)!.trimmingCharacters(in: .newlines))!
        XCTAssertTrue(st.usr.publicKey.cryptoKitKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: raw), for: good))
        let hb = await run(["sign", "--dir", "/tmp/k", "--role", "user"],
                           stdin: userAuth(for: cert, method: "publickey-hostbound-v00@openssh.com", hostKey: Data([1])), store: st)
        XCTAssertEqual(hb.exit, 0)

        let st2 = FakeKeyStore()
        let foreign = fakeCert(for: SSHPublicKey(P256.Signing.PrivateKey().publicKey))      // chứng chỉ của khóa khác
        var plain = SSHWriter(); plain.string(Data(repeating: 9, count: 32)); plain.byte(50); plain.string("kien"); plain.string("ssh-connection")
        plain.string("publickey"); plain.byte(1); plain.string("ecdsa-sha2-nistp256"); plain.string(st2.usr.publicKey.blob)   // khóa trần, không phải chứng chỉ
        let bad: [(String, Data, Int)] = [
            ("tùy ý", Data("hello".utf8), 0),
            ("thông điệp PoP", signMsg, 0),
            ("khóa trần", plain.data, 0),
            ("sai method", userAuth(for: cert, method: "password"), 0),
            ("sai algo", userAuth(for: cert, algo: "ssh-ed25519-cert-v01@openssh.com"), 0),
            ("byte thừa", userAuth(for: cert) + Data([0]), 0),
            ("cắt cụt", Data(userAuth(for: cert).dropLast(3)), 0),
            ("chứng chỉ khóa khác", userAuth(for: foreign), 1),   // qua kiểm cấu trúc, bị chặn sau khi so khóa (không ký)
        ]
        for (name, d, calls) in bad {
            let s = FakeKeyStore()
            let r = await run(["sign", "--dir", "/tmp/k", "--role", "user"], stdin: d, store: s)
            XCTAssertEqual(r.exit, 1, name); XCTAssertTrue(r.stdout.isEmpty, name); XCTAssertFalse(r.stderr.isEmpty, name)
            XCTAssertEqual(s.keyCalls, calls, name)
        }
    }
    }

    /// Vector PoP thật do Go sinh (`go test ./internal/api -run TestPoPVectors -update`) phải qua kiểm miền của role device.
    func testRealGoPoPVectorsPassDeviceDomain() async throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("SSHTrustKit/Tests/SSHTrustKitTests/Resources/pop_vectors.json")
        let data = try Data(contentsOf: url)
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let vectors = try XCTUnwrap(root["vectors"] as? [[String: Any]])
        var seen = Set<String>()
        for v in vectors {
            guard let hex = v["message_hex"] as? String, let kind = v["kind"] as? String else { continue }
            var msg = Data(); var i = hex.startIndex
            while i < hex.endIndex { let j = hex.index(i, offsetBy: 2); msg.append(UInt8(hex[i..<j], radix: 16)!); i = j }
            let r = await run(["sign", "--dir", "/tmp/k", "--role", "device"], stdin: msg)
            if kind == "enroll" || kind == "sign" {
                XCTAssertEqual(r.exit, 0, "\(v["name"] ?? "?") (\(kind)): \(r.stderr)")
                seen.insert(kind)
            } else {
                XCTAssertEqual(r.exit, 1, "vector \(kind) (khóa host của node) không thuộc miền của khóa thiết bị")
            }
            // Cùng thông điệp bị role user từ chối.
            let u = await run(["sign", "--dir", "/tmp/k", "--role", "user"], stdin: msg)
            XCTAssertEqual(u.exit, 1)
        }
        XCTAssertTrue(seen.isSuperset(of: ["enroll", "sign"]), "vector phải gồm cả enroll và sign, có: \(seen)")
    }

    func testDelete() async {
        let st = FakeKeyStore()
        let r = await run(["delete", "--dir", "/tmp/k"], store: st)
        XCTAssertEqual(r.exit, 0); XCTAssertTrue(st.deleted); XCTAssertTrue(r.stdout.isEmpty)
    }

    func testErrorsMapToExitCodesAndVietnameseStderr() async {
        let cases: [(SecureEnclaveError, Int32)] = [
            (.userCancelled, 2), (.unavailable, 3), (.biometryUnavailable, 3), (.creationFailed("x"), 3),
            (.authenticationFailed, 1), (.keyInvalidated, 1), (.missingEntitlement, 1), (.other("x"), 1),
            (.foreignKey, 1), (.keychain(-25300), 1), (.storage("x"), 1),
        ]
        for (err, code) in cases {
            let st = FakeKeyStore(); st.error = err
            for args in [["pubkey", "--dir", "/tmp/k", "--role", "user"], ["sign", "--dir", "/tmp/k", "--role", "device"], ["delete", "--dir", "/tmp/k"]] {
                let r = await run(args, stdin: signMsg, store: st)
                XCTAssertEqual(r.exit, code, "\(err) \(args[0])")
                XCTAssertTrue(r.stdout.isEmpty)
                XCTAssertEqual(r.stderr, (err.errorDescription ?? "") + "\n")
            }
        }
        let st = FakeKeyStore(); st.error = FileStorageError.io(op: "ghi file", errno: EACCES)
        let r = await run(["pubkey", "--dir", "/tmp/k", "--role", "user"], store: st)
        // The errno is shown; the operation name (a catalog key) is not loaded in the helper.
        XCTAssertEqual(r.exit, 1); XCTAssertTrue(r.stderr.contains("(errno \(EACCES))"), r.stderr)
        XCTAssertFalse(r.stderr.contains("storage.op"), r.stderr)
        st.error = NSError(domain: "secret-domain", code: 7, userInfo: [NSLocalizedDescriptionKey: "TOKEN=abc"])
        let g = await run(["pubkey", "--dir", "/tmp/k", "--role", "user"], store: st)
        XCTAssertEqual(g.exit, 1); XCTAssertFalse(g.stderr.contains("TOKEN"))
    }

    func testStrictArgumentParsing() async {
        let bad: [[String]] = [
            [], ["frobnicate"], ["available", "--dir", "/x"], ["pubkey"], ["pubkey", "--dir", "/x"], ["pubkey", "--role", "user"],
            ["pubkey", "--dir", "relative/dir", "--role", "user"], ["pubkey", "--dir", "", "--role", "user"],
            ["pubkey", "--dir", "/x", "--role", "admin"], ["pubkey", "--dir", "/x", "--dir", "/y", "--role", "user"],
            ["pubkey", "--dir", "/x", "--role", "user", "--exec", "sh"], ["delete", "--dir", "/x", "--role", "user"],
            ["sign", "--dir", "/x", "--role"], ["sign", "/x", "user"], ["pubkey", "--dir", "/x\0y", "--role", "user"],
        ]
        for a in bad {
            var called = false
            let r = await SEHelper.run(args: a, secureEnclaveAvailable: true, readInput: { Data([1]) }, makeStore: { _, _ in called = true; return FakeKeyStore() })
            XCTAssertEqual(r.exit, 1, "\(a)")
            XCTAssertTrue(r.stdout.isEmpty, "\(a)")
            XCTAssertFalse(called, "không chạm kho khóa khi tham số sai: \(a)")
            XCTAssertFalse(r.stderr.isEmpty)
        }
    }

    func testReleaseHasNoWayToDisableAuthentication() {
        #if DEBUG
        XCTAssertEqual(SEHelper.accessPolicy(environment: ["SSHTRUST_SE_POLICY": "none"]), .none)
        #endif
        let p = SEHelper.accessPolicy(environment: [:])
        XCTAssertTrue(p == .biometryCurrentSet || p == .userPresence)
        let q = SEHelper.accessPolicy(environment: ["SSHTRUST_SE_POLICY": "bogus"])
        XCTAssertTrue(q == .biometryCurrentSet || q == .userPresence)
    }
}
