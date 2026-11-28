import Foundation
import XCTest
@testable import SSHTrustMacCore

/// `config.json` chung với CLI: app chỉ ghi `ca_url`, `device_id`, `key_protection`; giữ khóa lạ; xóa khóa cũ
/// `issuer`/`client_id`/`host_pattern` (CLI lấy từ CA `/v1/client-config`).
final class ConfigFileTests: XCTestCase {
    private func tempConfig() -> ConfigFile {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cfg-" + UUID().uuidString, isDirectory: true)
        return ConfigFile(dir: dir)
    }

    private func writeRaw(_ f: ConfigFile, _ json: String) throws {
        try FileManager.default.createDirectory(at: f.url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileIO.writeAtomic(Data(json.utf8), to: f.url, mode: 0o600)
    }

    private func readJSON(_ f: ConfigFile) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(contentsOf: f.url)) as! [String: Any]
    }

    // MARK: Ghi

    func testWritesOnlyCAURL() throws {
        let f = tempConfig()
        var s = AppSettings(); s.caURL = "https://ca.example"
        try f.write(s)
        XCTAssertEqual(Set(try readJSON(f).keys), ["ca_url"], "chỉ ca_url, không ghi issuer/client_id/host_pattern")
    }

    func testWriteRemovesRetiredKeysAndKeepsDeviceAndUnknownKeys() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"https://ca.x","issuer":"https://kc/x","client_id":"c1","host_pattern":"*.a","device_id":"dev-7","key_protection":"secure_enclave","extra":{"n":1}}"#)
        let s = f.overlay(AppSettings())
        try f.write(s)
        let j = try readJSON(f)
        XCTAssertNil(j["issuer"]); XCTAssertNil(j["client_id"]); XCTAssertNil(j["host_pattern"], "khóa cũ phải bị xóa")
        XCTAssertEqual(j["ca_url"] as? String, "https://ca.x")
        XCTAssertEqual(j["device_id"] as? String, "dev-7")
        XCTAssertEqual(j["key_protection"] as? String, "secure_enclave")
        XCTAssertEqual((j["extra"] as? [String: Any])?["n"] as? Int, 1, "khóa lạ phải được giữ nguyên")
    }

    func testEmptyDeviceKeysAreRemoved() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"https://ca.x","device_id":"dev-9","key_protection":"software"}"#)
        var s = f.overlay(AppSettings())
        s.deviceID = ""; s.keyProtection = ""
        try f.write(s)
        let j = try readJSON(f)
        XCTAssertNil(j["device_id"]); XCTAssertNil(j["key_protection"])
        XCTAssertEqual(j["ca_url"] as? String, "https://ca.x")
    }

    func testDeviceKeysSurviveRoundTrip() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"https://ca.x","device_id":"dev-9","key_protection":"software","tls_extra":true}"#)
        let s = f.overlay(AppSettings())
        XCTAssertEqual(s.deviceID, "dev-9"); XCTAssertEqual(s.keyProtection, "software")
        try f.write(s)
        let j = try readJSON(f)
        XCTAssertEqual(j["device_id"] as? String, "dev-9")
        XCTAssertEqual(j["key_protection"] as? String, "software")
        XCTAssertEqual(j["tls_extra"] as? Bool, true)
    }

    // MARK: Đọc

    func testOverlayReadsOnlyCAURLAndDeviceKeys() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"https://ca.x","issuer":"https://kc/x","client_id":"c1","host_pattern":"*.a","device_id":"dev-9","key_protection":"software"}"#)
        var base = AppSettings(); base.caURL = "http://stale"; base.deviceName = "Mac của tôi"
        let s = f.overlay(base)
        XCTAssertEqual(s.caURL, "https://ca.x")
        XCTAssertEqual(s.deviceID, "dev-9"); XCTAssertEqual(s.keyProtection, "software")
        XCTAssertEqual(s.deviceName, "Mac của tôi", "tên thiết bị chỉ có ở UserDefaults")
    }

    func testFileWithoutCAURLKeepsBaseCAURL() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"device_id":"dev-9"}"#)
        var base = AppSettings(); base.caURL = "https://base.example"
        XCTAssertEqual(f.overlay(base).caURL, "https://base.example")
    }

    func testMissingFileNormalizesBase() {
        let f = tempConfig()
        var base = AppSettings(); base.caURL = "  https://ca.x  "
        XCTAssertEqual(f.overlay(base).caURL, "https://ca.x")
        XCTAssertFalse(f.exists)
    }
}
