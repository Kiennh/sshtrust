import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

final class StateTests: XCTestCase {
    func testStageResolve() {
        let r = Stage.resolve
        XCTAssertEqual(r(false, "d", [device("d", "active")], nil), .signedOut)
        XCTAssertEqual(r(true, "", [], nil), .needsEnroll)
        XCTAssertEqual(r(true, "d", [device("d", "pending")], nil), .pending(deviceID: "d"))
        XCTAssertEqual(r(true, "d", [device("d", "active")], nil), .ready(deviceID: "d"))
        XCTAssertEqual(r(true, "d", [device("d", "revoked")], nil), .revoked(deviceID: "d"))
        XCTAssertEqual(r(true, "d", [device("other", "active")], nil), .needsEnroll) // thiết bị bị xóa/không thuộc user này
        // Mất mạng: giữ giai đoạn trước, không tụt về pending.
        XCTAssertEqual(r(true, "d", nil, .ready(deviceID: "d")), .ready(deviceID: "d"))
        XCTAssertEqual(r(true, "d", nil, nil), .pending(deviceID: "d"))
    }

    func testTrayStatus() throws {
        let c = try SSHCertificate(authorizedKey: fixtureCert) // hết hạn 01:00:00Z
        let t = Date(timeIntervalSince1970: 1767225600)
        XCTAssertEqual(TrayStatus.compute(stage: .signedOut, certs: [c], now: t), .signedOut)
        XCTAssertEqual(TrayStatus.compute(stage: .needsEnroll, certs: [], now: t), .signedOut)
        XCTAssertEqual(TrayStatus.compute(stage: .pending(deviceID: "d"), certs: [], now: t), .pending)
        XCTAssertEqual(TrayStatus.compute(stage: .ready(deviceID: "d"), certs: [], now: t), .ready)
        XCTAssertEqual(TrayStatus.compute(stage: .ready(deviceID: "d"), certs: [c], now: t.addingTimeInterval(60)), .hasCert)
        XCTAssertEqual(TrayStatus.compute(stage: .ready(deviceID: "d"), certs: [c], now: t.addingTimeInterval(3600 - 300)), .expiring)
        XCTAssertEqual(TrayStatus.compute(stage: .ready(deviceID: "d"), certs: [c], now: t.addingTimeInterval(3601)), .ready) // đã hết
    }

    func testSettings() throws {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        var s = AppSettings.load(d)
        XCTAssertEqual(s.caURL, "http://localhost:8443")
        XCTAssertNoThrow(try s.validate())
        s.caURL = "https://ca.evg.example"; s.deviceID = "d9"
        s.save(d)
        XCTAssertEqual(AppSettings.load(d).caURL, "https://ca.evg.example")
        XCTAssertEqual(AppSettings.load(d).deviceID, "d9")
        s.caURL = "ca.example"; XCTAssertThrowsError(try s.validate())
        s.caURL = "ftp://x"; XCTAssertThrowsError(try s.validate())
        s.caURL = "http://ca.evg.example"; XCTAssertThrowsError(try s.validate(), "http tới máy ngoài bị chặn khi lưu")
    }

    func testCertFilesAndKnownHosts() throws {
        let dir = tempDir(); defer { dir.wipe() }
        let c = try SSHCertificate(authorizedKey: fixtureCert)
        try dir.storeCert(authorizedKey: fixtureCert, cert: c)
        XCTAssertNotNil(dir.readCert(server: "web1", account: "deploy"))
        XCTAssertNotNil(dir.readCert(server: "web1", account: "root"))
        XCTAssertNil(dir.readCert(server: "web1", account: "nobody"))
        XCTAssertEqual(dir.allCerts().count, 2)
        XCTAssertThrowsError(try dir.certPath(server: "../etc", account: "x"))
        XCTAssertThrowsError(try dir.certPath(server: "a", account: "A/b"))
        let b64 = String(fixtureHostCA.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ")[1])
        try dir.writeKnownHosts(hostCA: fixtureHostCA, pattern: fixtureHostPattern)
        XCTAssertEqual(try String(contentsOfFile: dir.knownHostsPath, encoding: .utf8),
                       "@cert-authority \(fixtureHostPattern) ecdsa-sha2-nistp256 \(b64)\n")
        XCTAssertEqual(dir.knownHostsPattern(), fixtureHostPattern)
        // Không có mặc định `*`: mẫu quá rộng hoặc host CA lỗi thì ném lỗi và giữ file cũ.
        XCTAssertThrowsError(try dir.writeKnownHosts(hostCA: fixtureHostCA, pattern: "*"))
        XCTAssertThrowsError(try dir.writeKnownHosts(hostCA: "ecdsa-sha2-nistp256 AAAA", pattern: fixtureHostPattern))
        XCTAssertEqual(dir.knownHostsPattern(), fixtureHostPattern, "lỗi không được ghi đè file cũ")
        try dir.writeKey("KEY")
        let attrs = try FileManager.default.attributesOfItem(atPath: dir.keyPath)
        XCTAssertEqual(attrs[.posixPermissions] as? Int, 0o600)
        dir.wipe()
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.keyPath))
        XCTAssertTrue(dir.allCerts().isEmpty)
    }

    func testServerCache() throws {
        let dir = tempDir(); defer { dir.wipe(); try? FileManager.default.removeItem(at: dir.url) }
        let cache = ServerCache(caURL: "http://a", fetchedAt: fixtureNow, servers: [srv(accounts: [acct("deploy", expires: fixtureNow)])])
        try dir.saveServerCache(cache)
        XCTAssertEqual(dir.loadServerCache(caURL: "http://a")?.servers.first?.name, "web1")
        XCTAssertNil(dir.loadServerCache(caURL: "http://other")) // đổi môi trường: bỏ cache cũ
        XCTAssertTrue(cache.isFresh(now: fixtureNow.addingTimeInterval(599)))
        XCTAssertFalse(cache.isFresh(now: fixtureNow.addingTimeInterval(600)))
    }
}
