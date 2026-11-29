import XCTest
import Foundation
@testable import SSHTrustMacCore

/// Kiểm tra `FileIO.writeAtomic` (R4-04): quyền file kết quả, từ chối symlink ở đích tạm, dọn tệp tạm khi lỗi.
final class FileIOTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("fileio-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    private func perms(_ url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs[.posixPermissions] as? NSNumber)?.intValue ?? -1
    }

    /// Danh sách tên trong thư mục (để kiểm tra không còn tệp tạm).
    private func entries() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: dir.path).sorted()
    }

    func testWritesContentWith0600() throws {
        let url = dir.appendingPathComponent("id_ecdsa")
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
        try FileIO.writeAtomic(Data(pem.utf8), to: url, mode: 0o600)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), pem)
        XCTAssertEqual(try perms(url), 0o600)
        XCTAssertEqual(try entries(), ["id_ecdsa"], "không được còn tệp tạm")
    }

    func testAppliesRequestedModeRegardlessOfUmask() throws {
        // Quyền 0644 (cert, known_hosts) phải đúng dù umask là gì: fchmod không chịu umask.
        let url = dir.appendingPathComponent("known_hosts")
        let old = umask(0o077)
        defer { umask(old) }
        try FileIO.writeAtomic(Data("x\n".utf8), to: url, mode: 0o644)
        XCTAssertEqual(try perms(url), 0o644)
    }

    func testReplacesExistingDestination() throws {
        let url = dir.appendingPathComponent("servers.json")
        try Data("cũ".utf8).write(to: url)
        try FileIO.writeAtomic(Data("mới".utf8), to: url, mode: 0o600)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), "mới")
        XCTAssertEqual(try perms(url), 0o600)
        XCTAssertEqual(try entries(), ["servers.json"])
    }

    func testRefusesSymlinkPlantedAtTempPath() throws {
        // Kẻ khác đặt symlink đúng tên tệp tạm trỏ tới một file nhạy cảm: O_EXCL phải từ chối, không ghi qua symlink.
        let victim = dir.appendingPathComponent("victim.txt")
        try Data("giữ nguyên".utf8).write(to: victim)
        let url = dir.appendingPathComponent("id_ecdsa")
        let planted = dir.appendingPathComponent("id_ecdsa.tmp-FIXED")
        try FileManager.default.createSymbolicLink(at: planted, withDestinationURL: victim)

        XCTAssertThrowsError(try FileIO.writeAtomic(Data("SECRET".utf8), to: url, mode: 0o600, makeTempName: { "FIXED" }))

        XCTAssertEqual(try String(contentsOf: victim, encoding: .utf8), "giữ nguyên", "file đích của symlink không bị ghi")
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), "đích không được tạo khi lỗi")
    }

    func testRemovesTempFileWhenRenameFails() throws {
        // Đích là thư mục không rỗng: rename thất bại, tệp tạm phải bị dọn.
        let url = dir.appendingPathComponent("certs")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        try Data("con".utf8).write(to: url.appendingPathComponent("child"))

        XCTAssertThrowsError(try FileIO.writeAtomic(Data("data".utf8), to: url, mode: 0o600))

        XCTAssertEqual(try entries(), ["certs"], "không còn tệp .tmp-")
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.appendingPathComponent("child").path))
    }

    func testTempNameIsUniqueByDefault() throws {
        // Tên tệp tạm mặc định là UUID ngẫu nhiên: hai lần ghi liên tiếp không đụng nhau.
        let url = dir.appendingPathComponent("a")
        for i in 0..<3 {
            try FileIO.writeAtomic(Data("\(i)".utf8), to: url, mode: 0o600)
        }
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), "2")
        XCTAssertEqual(try entries(), ["a"])
    }

    /// R5-05: fd của tệp tạm có FD_CLOEXEC, nên tiến trình con (CLIRunner, ssh) spawn song song không thừa kế nó.
    func testTempFileDescriptorIsCloseOnExec() throws {
        let path = dir.appendingPathComponent("tmp-cloexec").path
        let fd = try FileIO.openNewTemp(path)
        defer { close(fd) }
        let flags = fcntl(fd, F_GETFD)
        XCTAssertNotEqual(flags, -1)
        XCTAssertNotEqual(flags & FD_CLOEXEC, 0, "fd tệp tạm phải có O_CLOEXEC")
        XCTAssertEqual(try perms(URL(fileURLWithPath: path)), 0o600)
    }

    /// Cùng cờ: tên đã tồn tại (kể cả symlink) thì lỗi, không mở đè.
    func testOpenNewTempRefusesExistingName() throws {
        let path = dir.appendingPathComponent("tmp-exists").path
        let fd = try FileIO.openNewTemp(path)
        close(fd)
        XCTAssertThrowsError(try FileIO.openNewTemp(path))
    }
}
