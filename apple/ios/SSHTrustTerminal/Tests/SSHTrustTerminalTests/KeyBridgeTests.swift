import CryptoKit
import NIOSSH
import SSHTrustKit
import XCTest
@testable import SSHTrustTerminal

private struct ForeignKey: SigningKey {
    var publicKey: SSHPublicKey { SSHPublicKey(P256.Signing.PrivateKey().publicKey) }
    func sign(_ message: Data) async throws -> Data { Data(count: 64) }
}

final class KeyBridgeTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let ca = P256.Signing.PrivateKey()
    let principal = "srv1:ubuntu"

    func userCert(for key: P256.Signing.PublicKey, _ edit: (inout CertForge.Spec) -> Void = { _ in }) -> String {
        var s = CertForge.Spec(kind: 1, keyID: "kien@dev1", principals: [principal], validAfter: nowSeconds(-60), validBefore: nowSeconds(600))
        edit(&s)
        return CertForge.line(CertForge.blob(subject: key, signer: ca, s)) + " comment-ignored"
    }

    func testSoftwareKeyBridgesToMatchingPublicKey() throws {
        let k = P256.Signing.PrivateKey()
        let signing = SoftwareSigningKey(privateKey: k)
        let nio = try KeyBridge.privateKey(for: signing)
        let expected = try NIOSSHPublicKey(openSSHPublicKey: signing.publicKey.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines))
        XCTAssertEqual(nio.publicKey, expected)
        XCTAssertEqual(signing.cryptoKitSigningKey?.publicKey, signing.publicKey)
    }

    func testForeignSigningKeyRejected() {
        XCTAssertThrowsError(try KeyBridge.privateKey(for: ForeignKey())) { e in
            guard case SessionFailure.config = e else { return XCTFail("\(e)") }
        }
    }

    /// `.foreignKey` (khóa không phải của Kit) phải ra cùng thông điệp "khóa thiết bị không dùng được" như trước
    /// (`.config`), không phải lỗi sinh trắc học (`.biometry`) như khi rơi vào nhánh mặc định.
    func testBindRejectsForeignKeyAsDeviceKeyUnusable() {
        XCTAssertThrowsError(try KeyBridge.bind(ForeignKey(), reason: nil)) { e in
            guard case SessionFailure.config(let msg) = e else { return XCTFail("\(e)") }
            XCTAssertEqual(msg, TerminalLocalization.text("ios.bridge.device_key_unusable"))
        }
    }

    func testBindAcceptsSoftwareKey() throws {
        let signing = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let (_, binding) = try KeyBridge.bind(signing, reason: "test")
        XCTAssertEqual(binding.publicKey, signing.publicKey)
    }

    func testCertificateForMatchingKeyAccepted() throws {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let c = try KeyBridge.certifiedKey(line: userCert(for: k.privateKeyPublic), for: k.publicKey, principal: principal)
        XCTAssertEqual(c.keyID, "kien@dev1")
        XCTAssertEqual(c.validPrincipals, [principal])
        // Cặp (khóa, chứng chỉ) dùng được để dựng offer.
        let priv = try KeyBridge.privateKey(for: k)
        _ = NIOSSHUserAuthenticationOffer.Offer.PrivateKey(privateKey: priv, certifiedKey: c)
    }

    func testCertificateForOtherKeyRejected() {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let other = P256.Signing.PrivateKey().publicKey
        XCTAssertThrowsError(try KeyBridge.certifiedKey(line: userCert(for: other), for: k.publicKey, principal: principal))
    }

    func testWrongPrincipalRejected() {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        XCTAssertThrowsError(try KeyBridge.certifiedKey(line: userCert(for: k.privateKeyPublic), for: k.publicKey, principal: "srv2:ubuntu"))
    }

    func testExpiredAndNotYetValidAndForeverRejected() {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        for edit in [{ (s: inout CertForge.Spec) in s.validBefore = nowSeconds(-5) },
                     { (s: inout CertForge.Spec) in s.validAfter = nowSeconds(500) },
                     { (s: inout CertForge.Spec) in s.validBefore = nowSeconds(2) }, // < minLeft
                     { (s: inout CertForge.Spec) in s.validBefore = UInt64.max }] {
            XCTAssertThrowsError(try KeyBridge.certifiedKey(line: userCert(for: k.privateKeyPublic, edit), for: k.publicKey, principal: principal))
        }
    }

    func testHostCertificateRejectedAsUserCertificate() {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        XCTAssertThrowsError(try KeyBridge.certifiedKey(line: userCert(for: k.privateKeyPublic) { $0.kind = 2 }, for: k.publicKey, principal: principal))
    }

    func testGarbageRejected() {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        for l in ["", "ssh-ed25519 AAAA", "ecdsa-sha2-nistp256-cert-v01@openssh.com !!!notbase64", "ecdsa-sha2-nistp256-cert-v01@openssh.com"] {
            XCTAssertThrowsError(try KeyBridge.certifiedKey(line: l, for: k.publicKey, principal: principal), l)
        }
    }

    func testBiometryCancelMapsToVietnameseMessage() {
        let cancelled = NSError(domain: "com.apple.LocalAuthentication", code: -2)
        XCTAssertEqual(SecureEnclaveError.fromSigningError(cancelled), .userCancelled)
        let s = SSHClientSession(config: .init(host: "h", port: 22, username: "u", principal: principal, certificateLine: "",
                                               signingKey: ForeignKey(), hostCA: SSHPublicKey(ca.publicKey), hostPattern: "h"),
                                 onEvent: { _ in })
        s.markKeyOfferedForTesting()
        XCTAssertEqual(s.classify(cancelled), .userCancelled)
        XCTAssertTrue(SessionFailure.userCancelled.errorDescription!.contains("hủy"))
    }
}

private extension SoftwareSigningKey {
    /// Khóa công khai CryptoKit, chỉ để test.
    var privateKeyPublic: P256.Signing.PublicKey { publicKey.cryptoKitKey }
}
