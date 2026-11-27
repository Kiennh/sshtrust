import CryptoKit
import Foundation
import XCTest
import SSHTrustKit
@testable import SSHTrustSEHelper

/// Kho khóa giả (khóa phần mềm) để test giao thức mà không cần Secure Enclave/Touch ID.
final class FakeKeyStore: KeyStore, @unchecked Sendable {
    var protection: KeyProtection { .secureEnclave }
    let dev = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
    let usr = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
    var error: Error?
    var deleted = false
    func deviceKey() throws -> any SigningKey { if let e = error { throw e }; return dev }
    func userKey() throws -> any UserSigningKey { if let e = error { throw e }; return usr }
    func deleteAll() throws { if let e = error { throw e }; deleted = true }
}

final class SEHelperTests: XCTestCase {
    func run(_ args: [String], stdin: Data = Data(), available: Bool = true, store: FakeKeyStore = FakeKeyStore(),
             dirSeen: ((URL) -> Void)? = nil) async -> SEHelper.Result {
        await SEHelper.run(args: args, secureEnclaveAvailable: available, readInput: { stdin },
                           makeStore: { dirSeen?($0); return store })
    }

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
        XCTAssertNotEqual(d.stdout, r.stdout)
    }

    func testSignOutputVerifiesAgainstRawMessageSHA256() async throws {
        let st = FakeKeyStore()
        let msg = Data("sshtrust-sign-v1\n1767225600\nd-1\nAAAA".utf8)
        let r = await run(["sign", "--dir", "/tmp/k", "--role", "device"], stdin: msg, store: st)
        XCTAssertEqual(r.exit, 0)
        let s = String(data: r.stdout, encoding: .utf8)!
        XCTAssertTrue(s.hasSuffix("\n")); XCTAssertEqual(s.filter { $0 == "\n" }.count, 1)
        let raw = Data(base64Encoded: s.trimmingCharacters(in: .newlines))!
        XCTAssertEqual(raw.count, 64)
        let sig = try P256.Signing.ECDSASignature(rawRepresentation: raw)
        XCTAssertTrue(st.dev.publicKey.cryptoKitKey.isValidSignature(sig, for: msg))     // ký SHA-256 của đúng từng byte
        XCTAssertFalse(st.usr.publicKey.cryptoKitKey.isValidSignature(sig, for: msg))    // đúng vai trò
        // Qua PoP wire: Go VerifyProof nhận cùng định dạng.
        XCTAssertTrue(PoP.verify(publicKey: st.dev.publicKey, message: msg, proof: try PoP.proof(rawRS: raw)))
    }

    func testSignRejectsEmptyAndOversizedInput() async {
        let e = await run(["sign", "--dir", "/tmp/k", "--role", "user"], stdin: Data())
        XCTAssertEqual(e.exit, 1); XCTAssertTrue(e.stdout.isEmpty)
        let big = await run(["sign", "--dir", "/tmp/k", "--role", "user"], stdin: Data(repeating: 1, count: SEHelper.maxInput + 1))
        XCTAssertEqual(big.exit, 1); XCTAssertTrue(big.stdout.isEmpty); XCTAssertTrue(big.stderr.contains("1 MiB"))
        let ok = await run(["sign", "--dir", "/tmp/k", "--role", "user"], stdin: Data(repeating: 1, count: SEHelper.maxInput))
        XCTAssertEqual(ok.exit, 0)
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
        ]
        for (err, code) in cases {
            let st = FakeKeyStore(); st.error = err
            for args in [["pubkey", "--dir", "/tmp/k", "--role", "user"], ["sign", "--dir", "/tmp/k", "--role", "device"], ["delete", "--dir", "/tmp/k"]] {
                let r = await run(args, stdin: Data([1]), store: st)
                XCTAssertEqual(r.exit, code, "\(err) \(args[0])")
                XCTAssertTrue(r.stdout.isEmpty)
                XCTAssertEqual(r.stderr, (err.errorDescription ?? "") + "\n")
            }
        }
        let st = FakeKeyStore(); st.error = FileStorageError.io(op: "ghi file", errno: EACCES)
        let r = await run(["pubkey", "--dir", "/tmp/k", "--role", "user"], store: st)
        XCTAssertEqual(r.exit, 1); XCTAssertTrue(r.stderr.contains("ghi file"))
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
            let r = await SEHelper.run(args: a, secureEnclaveAvailable: true, readInput: { Data([1]) }, makeStore: { _ in called = true; return FakeKeyStore() })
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
