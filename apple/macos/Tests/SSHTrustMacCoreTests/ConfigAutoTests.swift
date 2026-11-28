import Foundation
import XCTest
@testable import SSHTrustMacCore

/// Quy tắc "để trống = tự động từ CA" của `config.json` và ô Cài đặt (issuer / client_id / host_pattern).
final class ConfigAutoTests: XCTestCase {
    private func tempConfig() -> ConfigFile {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cfg-auto-" + UUID().uuidString, isDirectory: true)
        return ConfigFile(dir: dir)
    }

    private func writeRaw(_ f: ConfigFile, _ json: String) throws {
        try FileManager.default.createDirectory(at: f.url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileIO.writeAtomic(Data(json.utf8), to: f.url, mode: 0o600)
    }

    private func readJSON(_ f: ConfigFile) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(contentsOf: f.url)) as! [String: Any]
    }

    // MARK: Ghi config.json

    func testWritesOnlyCAURLWhenAdvancedEmpty() throws {
        let f = tempConfig()
        var s = AppSettings(); s.caURL = "https://ca.example"
        try f.write(s)
        let j = try readJSON(f)
        XCTAssertEqual(Set(j.keys), ["ca_url"], "chỉ ca_url; không ghi issuer/client_id/host_pattern rỗng hay mặc định")
    }

    func testWritesEnteredAdvancedValues() throws {
        let f = tempConfig()
        var s = AppSettings(); s.caURL = "https://ca.example"
        s.issuer = "https://kc.example/realms/r"; s.clientID = "my-client"; s.hostPattern = "*.evg"
        try f.write(s)
        let j = try readJSON(f)
        XCTAssertEqual(j["issuer"] as? String, "https://kc.example/realms/r")
        XCTAssertEqual(j["client_id"] as? String, "my-client")
        XCTAssertEqual(j["host_pattern"] as? String, "*.evg")
    }

    func testEmptyAdvancedRemovesKeysButKeepsOthers() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"https://ca.x","issuer":"https://kc/x","client_id":"c1","host_pattern":"*.a","device_id":"dev-7","key_protection":"secure_enclave","extra":{"n":1}}"#)
        var s = f.overlay(AppSettings())
        s.issuer = ""; s.clientID = ""; s.hostPattern = ""
        try f.write(s)
        let j = try readJSON(f)
        XCTAssertNil(j["issuer"]); XCTAssertNil(j["client_id"]); XCTAssertNil(j["host_pattern"])
        XCTAssertEqual(j["ca_url"] as? String, "https://ca.x")
        XCTAssertEqual(j["device_id"] as? String, "dev-7")
        XCTAssertEqual(j["key_protection"] as? String, "secure_enclave")
        XCTAssertEqual((j["extra"] as? [String: Any])?["n"] as? Int, 1, "khóa lạ phải được giữ nguyên")
    }

    func testDeviceKeysSurviveRoundTripWhenAdvancedEmpty() throws {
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

    // MARK: Mặc định cũ của app

    func testLegacyDefaultsInFileAreTreatedAsAuto() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"http://localhost:8443","issuer":"http://keycloak:8080/realms/evg-dev","client_id":"sshtrust-client","host_pattern":"*"}"#)
        let s = f.overlay(AppSettings())
        XCTAssertEqual(s.clientID, "", "client_id = mặc định cũ hiển thị như ô trống")
        XCTAssertEqual(s.hostPattern, "", "host_pattern = \"*\" hiển thị như ô trống")
        XCTAssertEqual(s.issuer, "http://keycloak:8080/realms/evg-dev", "issuer giữ nguyên: có thể do người dùng nhập")
        try f.write(s)
        let j = try readJSON(f)
        XCTAssertNil(j["client_id"], "Lưu thì xóa client_id mặc định cũ")
        XCTAssertNil(j["host_pattern"], "Lưu thì xóa host_pattern mặc định cũ")
        XCTAssertEqual(j["issuer"] as? String, "http://keycloak:8080/realms/evg-dev")
    }

    func testOtherValuesAreNotLegacy() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"https://ca.x","client_id":"sshtrust-client-2","host_pattern":"*.evg"}"#)
        let s = f.overlay(AppSettings())
        XCTAssertEqual(s.clientID, "sshtrust-client-2"); XCTAssertEqual(s.hostPattern, "*.evg")
    }

    func testLegacyUserDefaultsAreTreatedAsAuto() {
        let d = UserDefaults(suiteName: "legacy-" + UUID().uuidString)!
        d.set("http://keycloak:8080/realms/evg-dev", forKey: "sshtrust.issuer")
        d.set("sshtrust-client", forKey: "sshtrust.clientID")
        d.set("*", forKey: "sshtrust.hostPattern")
        let s = AppSettings.load(d)
        XCTAssertEqual(s.clientID, ""); XCTAssertEqual(s.hostPattern, "")
        XCTAssertEqual(s.issuer, "http://keycloak:8080/realms/evg-dev")
    }

    // MARK: Đọc: file là nguồn sự thật cho ba khóa tự động

    func testMissingKeysInFileIgnoreBaseValues() throws {
        let f = tempConfig()
        try writeRaw(f, #"{"ca_url":"https://ca.x"}"#)
        var base = AppSettings(); base.issuer = "https://stale.example"; base.clientID = "stale"; base.hostPattern = "stale"
        let s = f.overlay(base)
        XCTAssertEqual(s.issuer, ""); XCTAssertEqual(s.clientID, ""); XCTAssertEqual(s.hostPattern, "")
    }

    func testMissingFileNormalizesBase() {
        let f = tempConfig()
        var base = AppSettings(); base.clientID = "sshtrust-client"; base.hostPattern = " * "
        let s = f.overlay(base)
        XCTAssertEqual(s.clientID, "")
        XCTAssertEqual(s.hostPattern, "", "khoảng trắng bị cắt trước; \"*\" sau khi cắt là mặc định cũ nên thành rỗng")
    }

    // MARK: Validation

    func testEmptyAdvancedIsValid() throws {
        var s = AppSettings(); s.caURL = "https://ca.example"
        XCTAssertNoThrow(try s.validate())
        s.issuer = "   "; s.clientID = " "; s.hostPattern = "  "
        XCTAssertNoThrow(try s.validate(), "ô chỉ có khoảng trắng coi như trống")
    }

    func testCAURLStillRequired() {
        var s = AppSettings(); s.caURL = ""
        XCTAssertThrowsError(try s.validate())
    }

    func testIssuerRules() throws {
        var s = AppSettings(); s.caURL = "https://ca.example"
        s.issuer = "https://kc.example/realms/r"; XCTAssertNoThrow(try s.validate())
        s.issuer = "http://localhost:8080/realms/r"; XCTAssertNoThrow(try s.validate())
        s.issuer = "ftp://kc"; XCTAssertThrowsError(try s.validate())
        s.issuer = "kc.example"; XCTAssertThrowsError(try s.validate())
        s.issuer = "https://kc example/realms"; XCTAssertThrowsError(try s.validate())
        s.issuer = "https://kc\u{7}/realms"; XCTAssertThrowsError(try s.validate())
    }

    func testIssuerHTTPRemoteIsOnlyWarned() {
        var s = AppSettings(); s.caURL = "https://ca.example"
        XCTAssertFalse(s.isInsecureRemote)
        s.issuer = "http://kc.example.com/realms/r"
        XCTAssertNoThrow(try s.validate(), "http tới máy ngoài chỉ cảnh báo, không chặn")
        XCTAssertTrue(s.isInsecureRemote)
    }

    func testClientIDRules() throws {
        var s = AppSettings(); s.caURL = "https://ca.example"
        s.clientID = "sshtrust-client"; XCTAssertNoThrow(try s.validate())
        s.clientID = "a.b_c-1"; XCTAssertNoThrow(try s.validate())
        s.clientID = "-bad"; XCTAssertThrowsError(try s.validate())
        s.clientID = "bad id"; XCTAssertThrowsError(try s.validate())
        s.clientID = String(repeating: "a", count: 129); XCTAssertThrowsError(try s.validate())
        s.clientID = String(repeating: "a", count: 128); XCTAssertNoThrow(try s.validate())
    }

    func testHostPatternRules() throws {
        var s = AppSettings(); s.caURL = "https://ca.example"
        s.hostPattern = "*"; XCTAssertNoThrow(try s.validate(), "* tường minh vẫn hợp lệ")
        s.hostPattern = "*.evg,10.0.*"; XCTAssertNoThrow(try s.validate())
        s.hostPattern = "a b"; XCTAssertThrowsError(try s.validate())
        s.hostPattern = "a\nb"; XCTAssertThrowsError(try s.validate())
        s.hostPattern = "a\u{7}"; XCTAssertThrowsError(try s.validate())
        s.hostPattern = "host-é"; XCTAssertThrowsError(try s.validate())
        s.hostPattern = String(repeating: "a", count: 1025); XCTAssertThrowsError(try s.validate())
    }

    func testIssuerURLRequiresExplicitValue() throws {
        var s = AppSettings(); s.caURL = "https://ca.example"
        XCTAssertNil(try s.explicitIssuerURL())
        XCTAssertThrowsError(try s.issuerURL())
        s.issuer = "https://kc.example/realms/r"
        XCTAssertEqual(try s.issuerURL().absoluteString, "https://kc.example/realms/r")
    }

    func testEffectiveHostPatternFallsBackToStar() {
        var s = AppSettings()
        XCTAssertEqual(s.effectiveHostPattern, "*")
        s.hostPattern = "*.evg"
        XCTAssertEqual(s.effectiveHostPattern, "*.evg")
    }
}
