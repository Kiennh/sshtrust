import CryptoKit
import Foundation
import XCTest
@testable import SSHTrustKit

final class SecureEnclaveTests: XCTestCase {
    // MARK: Không cần Secure Enclave (chạy ở mọi nơi)

    func testProtectionRawValueMatchesCA() {
        XCTAssertEqual(SecureEnclaveKeyStore(storage: InMemoryStorage()).protection.rawValue, "secure_enclave")
    }

    func testAttestationIsNilWithoutAppAttest() async throws {
        let ks = SecureEnclaveKeyStore(storage: InMemoryStorage())
        // Không cần khóa thật: attestation không đụng tới khóa.
        let dummy = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let a = try await ks.attestation(for: dummy)
        XCTAssertNil(a)
    }

    func testCreateFailsClearlyWhenUnavailable() throws {
        try XCTSkipIf(SecureEnclave.isAvailable, "máy này có Secure Enclave; ca này chỉ kiểm tra máy không có")
        XCTAssertThrowsError(try SecureEnclaveKeyStore(storage: InMemoryStorage()).deviceKey()) {
            XCTAssertEqual($0 as? SecureEnclaveError, .unavailable)
        }
    }

    #if DEBUG
    func testCorruptBlobIsNotSilentlyReplaced() throws {
        let st = InMemoryStorage()
        try st.write(Data([1, 2, 3]), service: "t", account: "device_se")
        let ks = SecureEnclaveKeyStore(storage: st, service: "t", accessPolicy: .none)
        XCTAssertThrowsError(try ks.deviceKey()) { XCTAssertEqual($0 as? SecureEnclaveError, .keyInvalidated) }
        XCTAssertEqual(try st.read(service: "t", account: "device_se"), Data([1, 2, 3]))
    }
    #endif

    func testDeleteAllRemovesBlobs() throws {
        let st = InMemoryStorage()
        try st.write(Data([1]), service: "t", account: "device_se")
        try st.write(Data([1]), service: "t", account: "id_se")
        try SecureEnclaveKeyStore(storage: st, service: "t").deleteAll()
        XCTAssertNil(try st.read(service: "t", account: "device_se"))
        XCTAssertNil(try st.read(service: "t", account: "id_se"))
    }

    func testBiometricCancelMapsToVietnameseError() {
        XCTAssertEqual(SecureEnclaveError.classify(domain: "com.apple.LocalAuthentication", code: -2), .userCancelled)
        XCTAssertEqual(SecureEnclaveError.classify(domain: "com.apple.LocalAuthentication", code: -4), .userCancelled)
        XCTAssertEqual(SecureEnclaveError.classify(domain: "com.apple.LocalAuthentication", code: -1), .authenticationFailed)
        XCTAssertEqual(SecureEnclaveError.classify(domain: "com.apple.LocalAuthentication", code: -8), .biometryUnavailable)
        XCTAssertEqual(SecureEnclaveError.classify(domain: NSOSStatusErrorDomain, code: -128), .userCancelled)
        XCTAssertEqual(SecureEnclaveError.classify(domain: NSOSStatusErrorDomain, code: -25293), .authenticationFailed)
        XCTAssertEqual(SecureEnclaveError.classify(domain: NSOSStatusErrorDomain, code: -34018), .missingEntitlement)
        XCTAssertNil(SecureEnclaveError.classify(domain: "x", code: 1))
        XCTAssertFalse(SecureEnclaveError.userCancelled.errorDescription!.isEmpty)
        XCTAssertTrue(SecureEnclaveError.map(NSError(domain: "com.apple.LocalAuthentication", code: -2)) == .userCancelled)
    }

    func testPreferredPolicyFollowsBiometry() {
        XCTAssertEqual(SecureEnclaveAccessPolicy.preferred(biometryAvailable: true), .biometryCurrentSet)
        XCTAssertEqual(SecureEnclaveAccessPolicy.preferred(biometryAvailable: false), .userPresence)
        // Gọi LAContext thật: chỉ kiểm tra trả về một trong hai chính sách có xác thực, không bao giờ `.none`.
        let d = SecureEnclaveAccessPolicy.macOSDefault()
        XCTAssertTrue(d == .biometryCurrentSet || d == .userPresence)
    }

    func testStorageErrorsAreSurfacedInVietnamese() throws {
        struct Failing: SecretStorage {
            func read(service: String, account: String) throws -> Data? { throw FileStorageError.io(op: "storage.op.read_file", errno: EACCES) }
            func write(_ data: Data, service: String, account: String) throws {}
            func delete(service: String, account: String) throws {}
        }
        // A storage failure reaches the caller as FileStorageError (not wrapped, so no catalog is loaded while the
        // error is built); its description is localized when it is shown.
        XCTAssertThrowsError(try SecureEnclaveKeyStore(storage: Failing()).deviceKey()) {
            guard let f = $0 as? FileStorageError else { return XCTFail("\($0)") }
            XCTAssertTrue(withLocale("vi") { f.errorDescription ?? "" }.contains("đọc file"))
            XCTAssertTrue(withLocale("en") { f.errorDescription ?? "" }.contains("reading the file"))
        }
    }

    func testAccessPolicyFlags() throws {
        XCTAssertTrue(SecureEnclaveAccessPolicy.biometryCurrentSet.flags.contains(.biometryCurrentSet))
        XCTAssertTrue(SecureEnclaveAccessPolicy.biometryCurrentSet.flags.contains(.privateKeyUsage))
        XCTAssertTrue(SecureEnclaveAccessPolicy.userPresence.flags.contains(.userPresence))
        #if DEBUG
        XCTAssertFalse(SecureEnclaveAccessPolicy.none.flags.contains(.userPresence))
        XCTAssertFalse(SecureEnclaveAccessPolicy.none.flags.contains(.biometryCurrentSet))
        #endif
    }

    /// Chữ ký SE (r||s 64 byte như CryptoKit rawRepresentation) đi qua đúng đường PoP: dùng khóa phần mềm
    /// làm đại diện vì `SigningKey.proof` là cùng một đường mã cho cả hai.
    func testSignatureConversionPathVerifies() async throws {
        let k = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
        let msg = PoP.enrollMessage(timestamp: 1, devicePublicKey: k.publicKey)
        let proof = try await k.proof(for: msg)
        XCTAssertTrue(PoP.verify(publicKey: k.publicKey, message: msg, proof: proof))
        XCTAssertThrowsError(try PoP.sshSignature(rawRS: Data(repeating: 1, count: 63)))
    }

    // MARK: Cần Secure Enclave thật (chỉ bản DEBUG vì dùng policy `.none` để không cần chạm cảm biến)
    #if DEBUG

    private func seStore(_ st: SecretStorage = InMemoryStorage()) throws -> SecureEnclaveKeyStore {
        try XCTSkipUnless(SecureEnclave.isAvailable, "SecureEnclave.isAvailable == false (Simulator/CI): bỏ qua, KHÔNG phải đã pass")
        return SecureEnclaveKeyStore(storage: st, service: "t", accessPolicy: .none)
    }

    /// Bọc: nếu môi trường không ký (không entitlement), skip có thông báo thay vì giả vờ pass.
    private func skipOnEnvError<T>(_ body: () throws -> T) throws -> T {
        do { return try body() }
        catch SecureEnclaveError.missingEntitlement { throw XCTSkip("Secure Enclave không dùng được trong tiến trình chưa ký (-34018)") }
        catch let SecureEnclaveError.creationFailed(d) { throw XCTSkip("Không tạo được khóa SE trong môi trường test: \(d)") }
    }

    func testRealSEKeyPersistsAndSignsValidProof() async throws {
        let st = InMemoryStorage()
        let ks = try seStore(st)
        let dev = try skipOnEnvError { try ks.deviceKey() }
        let user = try skipOnEnvError { try ks.userKey() }
        XCTAssertEqual(dev.publicKey, user.publicKey, "khóa SSH = khóa thiết bị (HardwareBackedKey)")
        XCTAssertNil(try st.read(service: "t", account: "id_se"), "không tạo id_se riêng")
        // Tải lại từ blob (mô phỏng khởi động lại app) ra cùng khóa.
        let ks2 = SecureEnclaveKeyStore(storage: st, service: "t", accessPolicy: .none)
        XCTAssertEqual(try ks2.deviceKey().publicKey, dev.publicKey)
        let msg = PoP.signMessage(timestamp: 1767225600, deviceID: "d-1", sshPublicKey: user.publicKey)
        let proof = try await dev.proof(for: msg)
        XCTAssertTrue(PoP.verify(publicKey: dev.publicKey, message: msg, proof: proof))
        XCTAssertNil(try user.exportOpenSSHPrivateKey(comment: "x"))
        try ks.deleteAll()
        XCTAssertNil(try st.read(service: "t", account: "device_se"))
    }

    func testUserKeyIsDeviceKeyAndLegacyIdSeIsLeftAloneUntilDeleteAll() throws {
        let st = InMemoryStorage()
        let ks = try seStore(st)
        // Bản cũ để lại id_se: userKey() không dùng nó và không đụng tới nó.
        try st.write(Data([9, 9, 9]), service: "t", account: "id_se")
        let u = try skipOnEnvError { try ks.userKey() }
        XCTAssertEqual(try ks.deviceKey().publicKey, u.publicKey)
        XCTAssertEqual(try st.read(service: "t", account: "id_se"), Data([9, 9, 9]))
        XCTAssertEqual(try st.read(service: "t", account: "device_se") != nil, true)
        try ks.deleteAll()
        XCTAssertNil(try st.read(service: "t", account: "id_se"), "deleteAll xóa cả id_se cũ")
        XCTAssertNil(try st.read(service: "t", account: "device_se"))
    }

    func testKeyLoadsAndSignsWithAuthenticationReason() async throws {
        let st = InMemoryStorage()
        let plain = try seStore(st)
        let k0 = try skipOnEnvError { try plain.userKey() }
        let ks = SecureEnclaveKeyStore(storage: st, service: "t", accessPolicy: .none,
                                       authenticationReasons: .init(device: "SSHTrust: đăng ký thiết bị", user: "SSHTrust: đăng nhập SSH"))
        let k = try ks.userKey()
        XCTAssertEqual(k.publicKey, k0.publicKey)
        let msg = Data("m".utf8)
        let proof = try await k.proof(for: msg)
        XCTAssertTrue(PoP.verify(publicKey: k.publicKey, message: msg, proof: proof))
    }
    #endif
}
