import Foundation
import XCTest
@testable import SSHTrustKit

final class FileSecretStorageTests: XCTestCase {
    var root: URL!
    var dir: URL { root.appendingPathComponent("keys", isDirectory: true) }
    override func setUp() {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("fss-" + UUID().uuidString, isDirectory: true)
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: root) }

    func mode(_ u: URL) throws -> Int {
        (try FileManager.default.attributesOfItem(atPath: u.path)[.posixPermissions] as? Int ?? -1) & 0o777
    }

    func testRoundTripPermissionsAndOverwrite() throws {
        let s = FileSecretStorage(directory: dir)
        XCTAssertNil(try s.read(service: "x", account: "id_se"))
        try s.write(Data([1, 2, 3]), service: "x", account: "id_se")
        XCTAssertEqual(try s.read(service: "ignored", account: "id_se"), Data([1, 2, 3]))
        XCTAssertEqual(try mode(dir), 0o700)
        XCTAssertEqual(try mode(dir.appendingPathComponent("id_se")), 0o600)
        try s.write(Data([9]), service: "x", account: "id_se")
        XCTAssertEqual(try s.read(service: "x", account: "id_se"), Data([9]))
        // Không để lại file tạm.
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), ["id_se"])
        try s.delete(service: "x", account: "id_se")
        XCTAssertNil(try s.read(service: "x", account: "id_se"))
        try s.delete(service: "x", account: "id_se") // xóa mục không có: không lỗi
    }

    func testRejectsBadAccountNames() throws {
        let s = FileSecretStorage(directory: dir)
        for bad in ["", "..", "../x", "a/b", "/etc/passwd", "a..b", ".hidden", "a\0b", String(repeating: "a", count: 200)] {
            XCTAssertThrowsError(try s.write(Data([1]), service: "x", account: bad), bad) {
                XCTAssertEqual($0 as? FileStorageError, .invalidAccount(bad))
            }
            XCTAssertThrowsError(try s.read(service: "x", account: bad))
            XCTAssertThrowsError(try s.delete(service: "x", account: bad))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.path), "tên sai không được tạo thư mục")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("x").path))
    }

    func testTightensLoosePermissionsOnExistingDir() throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        let s = FileSecretStorage(directory: dir)
        try s.write(Data([1]), service: "x", account: "a")
        XCTAssertEqual(try mode(dir), 0o700)
    }

    func testRefusesSymlinkDirectory() throws {
        let real = root.appendingPathComponent("real")
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: dir, withDestinationURL: real)
        XCTAssertThrowsError(try FileSecretStorage(directory: dir).write(Data([1]), service: "x", account: "a")) {
            guard case .unsafeDirectory? = $0 as? FileStorageError else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: real.path), [])
    }

    func testRefusesSymlinkFileOnRead() throws {
        let s = FileSecretStorage(directory: dir)
        try s.write(Data([1]), service: "x", account: "a")
        let target = root.appendingPathComponent("target")
        try Data([7]).write(to: target)
        try FileManager.default.createSymbolicLink(at: dir.appendingPathComponent("b"), withDestinationURL: target)
        XCTAssertThrowsError(try s.read(service: "x", account: "b"))
    }

    #if DEBUG
    /// Khóa SE thật (policy .none) giữ qua FileSecretStorage và nạp lại được.
    func testSecureEnclaveKeyPersistsThroughFiles() throws {
        try XCTSkipUnless(SecureEnclave_isAvailable, "không có Secure Enclave")
        let ks = SecureEnclaveKeyStore(storage: FileSecretStorage(directory: dir), accessPolicy: .none)
        let k1: any UserSigningKey
        do { k1 = try ks.userKey() } catch let e as SecureEnclaveError {
            throw XCTSkip("môi trường không tạo được khóa SE: \(e.localizedDescription)")
        }
        let ks2 = SecureEnclaveKeyStore(storage: FileSecretStorage(directory: dir), accessPolicy: .none)
        XCTAssertEqual(try ks2.userKey().publicKey, k1.publicKey)
        try ks2.deleteAll()
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), [])
    }
    #endif
}

import CryptoKit
private var SecureEnclave_isAvailable: Bool { SecureEnclave.isAvailable }
