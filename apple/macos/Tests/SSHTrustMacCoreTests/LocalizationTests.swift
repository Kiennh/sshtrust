import Foundation
import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

/// Catalog checks for the macOS core and the app target, plus translation and CLI-error tests in both languages.
/// Catalogs are read from the source tree so the checks run on the exact files that are compiled.
final class MacLocalizationTests: XCTestCase {
    private static let sources = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Sources")
    private static let coreCatalog = sources.appendingPathComponent("SSHTrustMacCore/Resources/Localizable.xcstrings")
    private static let appCatalog = sources.appendingPathComponent("SSHTrust/Resources/Localizable.xcstrings")

    private struct Entry { let vi: String?; let en: String? }

    private func loadCatalog(_ url: URL) throws -> [String: Entry] {
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        XCTAssertEqual(root["sourceLanguage"] as? String, "vi")
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        var out: [String: Entry] = [:]
        for (key, value) in strings {
            let locs = (value as? [String: Any])?["localizations"] as? [String: Any] ?? [:]
            func unit(_ lang: String) -> String? {
                guard let l = locs[lang] as? [String: Any], let u = l["stringUnit"] as? [String: Any] else { return nil }
                guard u["state"] as? String == "translated" else { return nil }
                return u["value"] as? String
            }
            out[key] = Entry(vi: unit("vi"), en: unit("en"))
        }
        return out
    }

    private static func placeholders(_ s: String) -> [String] {
        let regex = try! NSRegularExpression(pattern: "%(?:%|[-+ 0#]*\\d*(?:\\.\\d+)?(?:lld|ld|d|@|f|s))")
        let ns = s as NSString
        return regex.matches(in: s, range: NSRange(location: 0, length: ns.length))
            .map { ns.substring(with: $0.range) }
            .filter { $0 != "%%" }
    }

    private func assertCatalogComplete(_ catalog: [String: Entry]) {
        for (key, entry) in catalog {
            // With sourceLanguage vi, Xcode may omit the vi unit when the Vietnamese text is the key itself.
            let vi = entry.vi ?? key
            guard let en = entry.en else {
                XCTFail("\(key): missing translated en"); continue
            }
            XCTAssertFalse(en.isEmpty, "\(key): empty en")
            XCTAssertEqual(Self.placeholders(vi).sorted(), Self.placeholders(en).sorted(),
                           "\(key): placeholders differ between vi and en")
            for value in [vi, en] {
                let bad = value.unicodeScalars.contains { ($0.value < 0x20 && $0.value != 0x0a) || $0.value == 0x7f }
                XCTAssertFalse(bad, "\(key): control character in catalog value")
            }
        }
    }

    /// Keys named in `MacLocalization.text("…")` calls under `dir` (Swift sources, not tests).
    private static func keysUsed(in dir: URL) throws -> Set<String> {
        let regex = try NSRegularExpression(pattern: "MacLocalization\\.text\\(\\s*\"([^\"]+)\"")
        var used = Set<String>()
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" }
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            let ns = text as NSString
            for m in regex.matches(in: text, range: NSRange(location: 0, length: ns.length)) {
                used.insert(ns.substring(with: m.range(at: 1)))
            }
        }
        return used
    }

    func testCoreCatalogIsCompleteAndEveryUsedKeyExists() throws {
        let catalog = try loadCatalog(Self.coreCatalog)
        XCTAssertGreaterThan(catalog.count, 100)
        assertCatalogComplete(catalog)
        let used = try Self.keysUsed(in: Self.sources.appendingPathComponent("SSHTrustMacCore"))
        XCTAssertGreaterThan(used.count, 60)
        for key in used.sorted() {
            XCTAssertNotNil(catalog[key], "key used in MacCore but missing from catalog: \(key)")
        }
    }

    func testAppCatalogIsComplete() throws {
        assertCatalogComplete(try loadCatalog(Self.appCatalog))
    }

    /// Keys the app's view code asks for through `MacLocalization.text` must exist in the core catalog.
    func testEveryKeyUsedByAppViewsExistsInCoreCatalog() throws {
        let catalog = try loadCatalog(Self.coreCatalog)
        for key in try Self.keysUsed(in: Self.sources.appendingPathComponent("SSHTrust")) {
            XCTAssertNotNil(catalog[key], "app uses a key missing from the core catalog: \(key)")
        }
    }

    func testTranslationsResolveInBothLanguages() {
        withLang("en") {
            XCTAssertEqual(MacLocalization.text("mac.onb.ready"), "Ready")
            XCTAssertEqual(MacLocalization.text("mac.cli.exit_code", Int32(3)), "sshtrust exited with code 3")
            XCTAssertEqual(MacLocalization.text("mac.agent.socket_create", Int32(13)), "Could not create the socket (errno 13).")
        }
        withLang("vi") {
            XCTAssertEqual(MacLocalization.text("mac.onb.ready"), "Sẵn sàng")
            XCTAssertEqual(MacLocalization.text("mac.cli.exit_code", Int32(3)), "sshtrust kết thúc với mã 3")
        }
    }

    func testSanitizedArgumentsCannotInjectFormatSpecifiers() {
        // A CA or user value containing "%" must be inserted as text, never parsed as a format.
        let hostile = "%@%d%n"
        let s = withLang("en") { MacLocalization.text("mac.connect.no_rights", MacLocalization.clean(hostile)) }
        XCTAssertTrue(s.contains(hostile), s)
    }

    func testUntrustedArgumentsUseTheSharedCleaner() {
        // Cc (ESC, C1 CSI), Cf (bidi override and isolate, zero-width, BOM), U+2028/2029: spaces, as in Go's Clean.
        let hostile = "a\u{1B}b\u{9B}c\u{202E}d\u{2066}e\u{200B}f\u{FEFF}g\u{2028}h\u{2029}i"
        XCTAssertEqual(MacLocalization.clean(hostile), "a b c d e f g h i")
        XCTAssertEqual(MacLocalization.value(hostile), "a b c d e f g h i")
        // Printable text is untouched, including Vietnamese and a no-break space.
        XCTAssertEqual(MacLocalization.clean("Thiết bị\u{00A0}mới"), "Thiết bị\u{00A0}mới")
        // Length limit: 512 unicode scalars.
        XCTAssertEqual(MacLocalization.clean(String(repeating: "x", count: 2000)).unicodeScalars.count, 512)
        let s = withLang("en") { MacLocalization.text("mac.connect.no_rights", MacLocalization.clean("a\u{202E}b")) }
        XCTAssertFalse(s.contains("\u{202E}"), s)
    }

    func testCLIErrorsAreClassifiedInBothLanguagesAndPrefixes() {
        for stderr in ["lỗi: cần đăng nhập", "error: sign-in required", "error: not signed in — run `sshtrust login`",
                       "lỗi: chưa đăng nhập — chạy `sshtrust login`", "error: session expired, run `sshtrust login` again"] {
            let e = CLIBackend.error(from: stderr, code: 1)
            XCTAssertTrue((e as? CAError)?.requiresLogin == true, stderr)
        }
        let other = CLIBackend.error(from: "error: something else failed", code: 1) as? ConnectError
        XCTAssertEqual(other?.message, "something else failed")
        let empty = withLang("en") { CLIBackend.error(from: "", code: 7) as? ConnectError }
        XCTAssertEqual(withLang("en") { empty?.message }, "sshtrust exited with code 7")
    }

    /// Default path (no override): the language comes from the process's AppleLanguages, as in the app.
    /// Run as `swift test --filter testDefaultLanguageFollowsAppleLanguages -- -AppleLanguages "(en)"` (or "(vi)").
    func testDefaultLanguageFollowsAppleLanguages() throws {
        let preferred = UserDefaults.standard.array(forKey: "AppleLanguages")?.first as? String
        guard let expected = preferred, ["vi", "en"].contains(expected) else {
            throw XCTSkip("no -AppleLanguages vi/en launch argument")
        }
        XCTAssertEqual(MacLocalization.languageCode, expected)
        XCTAssertEqual(MacLocalization.text("mac.onb.ready"), expected == "vi" ? "Sẵn sàng" : "Ready")
    }

    @discardableResult
    private func withLang<T>(_ identifier: String, _ body: () throws -> T) rethrows -> T {
        try MacLocalization.$localeOverride.withValue(Locale(identifier: identifier), operation: body)
    }
}
