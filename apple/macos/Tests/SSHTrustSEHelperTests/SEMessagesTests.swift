import Foundation
import XCTest
@testable import SSHTrustSEHelper

/// The helper's own messages: language rule (same as the CLI's), table completeness, and that every key used in
/// SEHelper.swift is in the table.
final class SEMessagesTests: XCTestCase {
    private static let helperSource = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Sources/SSHTrustSEHelper/SEHelper.swift")

    func testLanguageRuleFollowsCLIOrder() {
        XCTAssertEqual(SEMessages.language(environment: ["SSHTRUST_LANG": "vi"]), "vi")
        XCTAssertEqual(SEMessages.language(environment: ["SSHTRUST_LANG": "en", "LANG": "vi_VN.UTF-8"]), "en")
        XCTAssertEqual(SEMessages.language(environment: ["LC_ALL": "vi_VN.UTF-8", "LANG": "en_US.UTF-8"]), "vi")
        XCTAssertEqual(SEMessages.language(environment: ["LANG": "en_US.UTF-8"]), "en")
        XCTAssertEqual(SEMessages.language(environment: ["LANG": "fr_FR.UTF-8"]), "en")
        XCTAssertEqual(SEMessages.language(environment: ["LC_MESSAGES": "vi-VN"]), "vi")
    }

    func testTextUsesChosenLanguageAndFormatsArguments() {
        let vi = SEMessages.text("se.bad_command", "\"x\"", "CMD", environment: ["SSHTRUST_LANG": "vi"])
        XCTAssertEqual(vi, "Lệnh không hợp lệ: \"x\". CMD")
        let en = SEMessages.text("se.bad_command", "\"x\"", "CMD", environment: ["SSHTRUST_LANG": "en"])
        XCTAssertEqual(en, "Invalid command: \"x\". CMD")
    }

    func testTableHasBothLanguagesWithMatchingPlaceholders() {
        for (key, pair) in SEMessages.table {
            XCTAssertFalse(pair.0.isEmpty, key)
            XCTAssertFalse(pair.1.isEmpty, key)
            XCTAssertEqual(pair.0.components(separatedBy: "%@").count, pair.1.components(separatedBy: "%@").count, key)
            for value in [pair.0, pair.1] {
                XCTAssertFalse(value.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f }, key)
            }
        }
    }

    /// The copied Secure Enclave strings are the Kit catalog's (the helper cannot load that catalog itself).
    func testCopiedKitStringsMatchTheKitCatalog() throws {
        let catalog = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("SSHTrustKit/Sources/SSHTrustKit/Resources/Localizable.xcstrings")
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: catalog)) as? [String: Any])
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        func value(_ key: String, _ lang: String) -> String? {
            let locs = (strings[key] as? [String: Any])?["localizations"] as? [String: Any]
            return ((locs?[lang] as? [String: Any])?["stringUnit"] as? [String: Any])?["value"] as? String
        }
        XCTAssertGreaterThanOrEqual(SEMessages.copiedFromKit.count, 11)
        for key in SEMessages.copiedFromKit {
            let pair = try XCTUnwrap(SEMessages.table[key], "missing from table: \(key)")
            XCTAssertEqual(pair.0, value(key, "vi"), "vi \(key)")
            XCTAssertEqual(pair.1, value(key, "en"), "en \(key)")
        }
    }

    func testEveryKeyUsedBySourceIsInTable() throws {
        let src = try String(contentsOf: Self.helperSource, encoding: .utf8)
        let regex = try NSRegularExpression(pattern: "SEMessages\\.text\\(\\s*\"([^\"]+)\"")
        let ns = src as NSString
        let matches = regex.matches(in: src, range: NSRange(location: 0, length: ns.length))
        XCTAssertGreaterThan(matches.count, 15)
        for m in matches {
            let key = ns.substring(with: m.range(at: 1))
            XCTAssertNotNil(SEMessages.table[key], "missing from table: \(key)")
        }
    }
}
