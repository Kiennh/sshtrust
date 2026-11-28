import Foundation
import XCTest
@testable import SSHTrustMacCore

/// Cài đặt của app chỉ còn Địa chỉ CA. Khóa UserDefaults cũ (issuer/clientID/hostPattern) bị bỏ qua và xóa khi lưu.
final class SettingsTests: XCTestCase {
    private func suite() -> UserDefaults { UserDefaults(suiteName: "settings-" + UUID().uuidString)! }

    func testRetiredDefaultsKeysAreIgnoredOnLoad() {
        let d = suite()
        d.set("http://keycloak:8080/realms/evg-dev", forKey: "sshtrust.issuer")
        d.set("sshtrust-client", forKey: "sshtrust.clientID")
        d.set("*", forKey: "sshtrust.hostPattern")
        d.set("https://ca.evg.example", forKey: "sshtrust.caURL")
        let s = AppSettings.load(d)
        XCTAssertEqual(s.caURL, "https://ca.evg.example", "caURL vẫn đọc bình thường")
        var expected = AppSettings(); expected.caURL = "https://ca.evg.example"
        XCTAssertEqual(s, expected, "không còn trường nào lấy từ khóa cũ")
    }

    func testSaveRemovesRetiredDefaultsKeys() {
        let d = suite()
        d.set("http://keycloak:8080/realms/evg-dev", forKey: "sshtrust.issuer")
        d.set("sshtrust-client", forKey: "sshtrust.clientID")
        d.set("*.evg", forKey: "sshtrust.hostPattern")
        var s = AppSettings.load(d)
        s.deviceID = "d9"
        s.save(d)
        XCTAssertNil(d.object(forKey: "sshtrust.issuer"))
        XCTAssertNil(d.object(forKey: "sshtrust.clientID"))
        XCTAssertNil(d.object(forKey: "sshtrust.hostPattern"))
        XCTAssertEqual(AppSettings.load(d).deviceID, "d9")
    }

    func testDefaults() {
        let s = AppSettings.load(suite())
        XCTAssertEqual(s.caURL, "http://localhost:8443")
        XCTAssertNoThrow(try s.validate())
        XCTAssertFalse(s.isInsecureRemote)
    }

    func testCAURLRules() {
        var s = AppSettings(); s.caURL = "https://ca.example"; XCTAssertNoThrow(try s.validate())
        s.caURL = "  https://ca.example  "; XCTAssertNoThrow(try s.validate(), "khoảng trắng được cắt")
        s.caURL = ""; XCTAssertThrowsError(try s.validate())
        s.caURL = "ca.example"; XCTAssertThrowsError(try s.validate())
        s.caURL = "ftp://x"; XCTAssertThrowsError(try s.validate())
        s.caURL = "https://"; XCTAssertThrowsError(try s.validate())
        s.caURL = "https://ca example"; XCTAssertThrowsError(try s.validate())
    }

    func testInsecureRemoteOnlyForCA() {
        var s = AppSettings()
        s.caURL = "http://ca.evg.example"; XCTAssertTrue(s.isInsecureRemote, "http tới máy ngoài chỉ cảnh báo")
        XCTAssertNoThrow(try s.validate(), "cảnh báo, không chặn")
        s.caURL = "https://ca.evg.example"; XCTAssertFalse(s.isInsecureRemote)
        s.caURL = "http://localhost:8443"; XCTAssertFalse(s.isInsecureRemote)
        s.caURL = "http://keycloak:8080"; XCTAssertFalse(s.isInsecureRemote, "host dev keycloak không cảnh báo")
    }

    func testNormalizedTrimsCAURL() {
        var s = AppSettings(); s.caURL = " \nhttps://ca.x \t"
        XCTAssertEqual(s.normalized().caURL, "https://ca.x")
    }
}
