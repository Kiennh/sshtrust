import CryptoKit
import Foundation
import XCTest
@testable import SSHTrustKit

final class CryptoKitSigningKeyTests: XCTestCase {
    private struct Foreign: SigningKey {
        var publicKey: SSHPublicKey { SSHPublicKey(P256.Signing.PrivateKey().publicKey) }
        func sign(_ message: Data) async throws -> Data { Data(count: 64) }
    }

    func testSoftwareKeyExposesMatchingCryptoKitKey() throws {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        guard case .software(let inner)? = k.cryptoKitSigningKey else { return XCTFail("phải là .software") }
        XCTAssertEqual(SSHPublicKey(inner.publicKey), k.publicKey)
        XCTAssertEqual(k.cryptoKitSigningKey?.publicKey, k.publicKey)
        // Ký bằng khóa lộ ra phải xác minh được bằng khóa công khai của SigningKey.
        let msg = Data("sshtrust".utf8)
        let sig = try inner.signature(for: msg)
        XCTAssertTrue(k.publicKey.cryptoKitKey.isValidSignature(sig, for: msg))
    }

    func testForeignSigningKeyHasNoCryptoKitKey() {
        XCTAssertNil(Foreign().cryptoKitSigningKey)
    }

    func testSigningErrorClassificationMatchesSecureEnclaveSign() {
        XCTAssertEqual(SecureEnclaveError.fromSigningError(NSError(domain: "com.apple.LocalAuthentication", code: -2)), .userCancelled)
        XCTAssertEqual(SecureEnclaveError.fromSigningError(NSError(domain: "com.apple.LocalAuthentication", code: -1)), .authenticationFailed)
        XCTAssertEqual(SecureEnclaveError.fromSigningError(NSError(domain: "com.apple.LocalAuthentication", code: -8)), .biometryUnavailable)
        XCTAssertEqual(SecureEnclaveError.fromSigningError(SecureEnclaveError.keyInvalidated), .keyInvalidated)
    }

    func testBindingForSoftwareKeyKeepsKeyAndInvalidateIsNoop() throws {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let b = try SigningKeyBinding(k, reason: "thử")
        XCTAssertEqual(b.publicKey, k.publicKey)
        b.invalidate(); b.invalidate()
        guard case .software(let inner) = b.key else { return XCTFail() }
        let msg = Data("x".utf8)
        XCTAssertTrue(k.publicKey.cryptoKitKey.isValidSignature(try inner.signature(for: msg), for: msg), "khóa mềm vẫn ký được sau invalidate")
    }

    func testBindingRejectsForeignKey() {
        XCTAssertThrowsError(try SigningKeyBinding(Foreign()))
    }
}
