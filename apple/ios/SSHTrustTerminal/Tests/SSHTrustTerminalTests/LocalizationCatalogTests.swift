import XCTest
@testable import SSHTrustTerminal

/// Same catalog checks as the core package, for the terminal package's own catalog.
final class TerminalLocalizationCatalogTests: XCTestCase {
    private static let catalogURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Sources/SSHTrustTerminal/Resources/Localizable.xcstrings")

    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    private func loadStrings() throws -> [String: [String: String]] {
        let data = try Data(contentsOf: Self.catalogURL)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(root["sourceLanguage"] as? String, "vi")
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        var out: [String: [String: String]] = [:]
        for (key, raw) in strings {
            let entry = try XCTUnwrap(raw as? [String: Any], key)
            let locs = try XCTUnwrap(entry["localizations"] as? [String: Any], key)
            var values: [String: String] = [:]
            for (lang, loc) in locs {
                let unit = try XCTUnwrap((loc as? [String: Any])?["stringUnit"] as? [String: Any], "\(key) \(lang)")
                XCTAssertEqual(unit["state"] as? String, "translated", "\(key) \(lang) is not translated")
                values[lang] = try XCTUnwrap(unit["value"] as? String, "\(key) \(lang)")
            }
            out[key] = values
        }
        return out
    }

    private func placeholders(_ s: String) -> [String] {
        let regex = try! NSRegularExpression(pattern: #"%(\d+\$)?(@|l?l?d|lu|f)"#)
        let ns = s as NSString
        return regex.matches(in: s, range: NSRange(location: 0, length: ns.length)).map { ns.substring(with: $0.range) }
    }

    func testEveryKeyHasVietnameseAndEnglishWithMatchingPlaceholders() throws {
        let strings = try loadStrings()
        XCTAssertFalse(strings.isEmpty)
        for (key, values) in strings {
            guard let vi = values["vi"], let en = values["en"] else {
                XCTFail("\(key) lacks vi or en"); continue
            }
            XCTAssertFalse(en.isEmpty, "\(key) has empty en")
            XCTAssertEqual(placeholders(vi), placeholders(en), "placeholder mismatch in \(key)")
        }
    }

    func testNoControlCharactersInValues() throws {
        for (key, values) in try loadStrings() {
            for (lang, value) in values {
                let bad = value.unicodeScalars.contains { ($0.value < 0x20 && $0 != "\n") || $0.value == 0x7f }
                XCTAssertFalse(bad, "control character in \(key) \(lang)")
            }
        }
    }

    func testControlCharactersInArgumentsBecomeSpaces() {
        TerminalLocalization.pinnedLanguage = "en"
        defer { TerminalLocalization.pinnedLanguage = "vi" }
        let msg = TerminalLocalization.text("ios.session.connection_error", "bad\u{7}host\n%@")
        XCTAssertEqual(msg, "Connection error: bad host %@")
    }

    func testEnglishAndVietnameseTranslations() {
        TerminalLocalization.pinnedLanguage = "en"
        XCTAssertEqual(TerminalLocalization.text("ios.session.disconnected"), "Disconnected.")
        XCTAssertEqual(TerminalLocalization.text("ios.session.ended_status", "130"), "The session ended (exit status 130).")
        TerminalLocalization.pinnedLanguage = "vi"
        XCTAssertEqual(TerminalLocalization.text("ios.session.disconnected"), "Đã ngắt kết nối.")
        XCTAssertEqual(TerminalLocalization.text("ios.session.ended_status", "130"), "Phiên đã kết thúc (mã thoát 130).")
    }
}
