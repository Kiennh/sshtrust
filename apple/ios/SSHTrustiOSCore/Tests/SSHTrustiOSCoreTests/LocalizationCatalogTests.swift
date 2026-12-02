import XCTest
import SSHTrustTerminal
@testable import SSHTrustiOSCore

/// Checks the String Catalog as JSON (the source of truth in the repo): every key has a complete
/// `vi` and `en` translation, placeholders match, and no control characters leak into values.
final class LocalizationCatalogTests: XCTestCase {
    private static let catalogURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Sources/SSHTrustiOSCore/Resources/Localizable.xcstrings")

    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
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
        // %@, %lld, %d, %1$@ ... in order of appearance.
        let regex = try! NSRegularExpression(pattern: #"%(\d+\$)?(@|l?l?d|lu|f)"#)
        let ns = s as NSString
        return regex.matches(in: s, range: NSRange(location: 0, length: ns.length)).map { ns.substring(with: $0.range) }
    }

    func testEveryKeyHasVietnameseAndEnglish() throws {
        let strings = try loadStrings()
        XCTAssertFalse(strings.isEmpty)
        for (key, values) in strings {
            XCTAssertNotNil(values["vi"], "\(key) lacks vi")
            XCTAssertNotNil(values["en"], "\(key) lacks en")
            XCTAssertFalse(values["en"]?.isEmpty ?? true, "\(key) has empty en")
        }
    }

    func testPlaceholdersMatchBetweenVietnameseAndEnglish() throws {
        for (key, values) in try loadStrings() {
            guard let vi = values["vi"], let en = values["en"] else { continue }
            XCTAssertEqual(placeholders(vi), placeholders(en), "placeholder mismatch in \(key)")
        }
    }

    func testNoControlCharactersInValues() throws {
        for (key, values) in try loadStrings() {
            for (lang, value) in values {
                // Newline is allowed only inside the multi-line compat warning body.
                let bad = value.unicodeScalars.contains { ($0.value < 0x20 && $0 != "\n") || $0.value == 0x7f }
                XCTAssertFalse(bad, "control character in \(key) \(lang)")
            }
        }
    }

    func testEnglishTranslationIsUsedWhenPinnedToEnglish() {
        IOSCoreLocalization.pinnedLanguage = "en"
        defer { IOSCoreLocalization.pinnedLanguage = "vi" }
        let msg = IOSCoreLocalization.text("ios.host_ca.pinned_first_use", "AB:CD")
        XCTAssertEqual(msg, "Host CA pinned on first use: AB:CD. A different host CA will be refused from now on.")
        XCTAssertFalse(msg.contains("Đã ghim"))
        XCTAssertEqual(IOSCoreLocalization.text("ios.key.software"), "Software key")
    }

    func testVietnameseTranslationIsUsedWhenPinnedToVietnamese() {
        IOSCoreLocalization.pinnedLanguage = "vi"
        XCTAssertEqual(IOSCoreLocalization.text("ios.key.software"), "Khóa phần mềm")
        XCTAssertEqual(IOSCoreLocalization.text("ios.ca.already_listed", "https://ca.example"),
                       "CA https://ca.example đã có trong danh sách.")
    }

    func testControlCharactersInArgumentsBecomeSpaces() {
        IOSCoreLocalization.pinnedLanguage = "en"
        defer { IOSCoreLocalization.pinnedLanguage = "vi" }
        let msg = IOSCoreLocalization.text("ios.ca.already_listed", "https://ca\u{7}.example\n\u{1b}[2J")
        XCTAssertEqual(msg, "CA https://ca .example  [2J is already in the list.")
    }

    func testArgumentsAreNotUsedAsFormat() {
        IOSCoreLocalization.pinnedLanguage = "en"
        defer { IOSCoreLocalization.pinnedLanguage = "vi" }
        // A hostile name containing % must come out verbatim, never be parsed as a format specifier.
        let hostile = "x%@%lld%n"
        let msg = IOSCoreLocalization.text("ios.ca.already_listed", hostile)
        XCTAssertEqual(msg, "CA x%@%lld%n is already in the list.")
    }
}
