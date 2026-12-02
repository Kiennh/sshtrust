import Foundation
import XCTest
@testable import SSHTrustKit

/// Runs `body` with the catalog pinned to `identifier` ("vi" or "en"), whatever the machine language is.
func withLocale<T>(_ identifier: String, _ body: () throws -> T) rethrows -> T {
    try SSHTrustLocalization.$localeOverride.withValue(Locale(identifier: identifier), operation: body)
}

/// Catalog and translation checks. The catalog is read from the source tree, so the checks run on exactly the
/// file that is compiled into the package.
final class LocalizationTests: XCTestCase {
    private static let sourceDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Sources/SSHTrustKit")
    private static let catalogURL = sourceDir.appendingPathComponent("Resources/Localizable.xcstrings")

    private struct Entry { let vi: String?; let en: String? }

    private func loadCatalog() throws -> [String: Entry] {
        let data = try Data(contentsOf: Self.catalogURL)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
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

    /// Printf-style specifiers in order, e.g. ["%@", "%d"]. `%%` is not a placeholder.
    private static func placeholders(_ s: String) -> [String] {
        let regex = try! NSRegularExpression(pattern: "%(?:%|[-+ 0#]*\\d*(?:\\.\\d+)?(?:lld|ld|d|@|f|s))")
        let ns = s as NSString
        return regex.matches(in: s, range: NSRange(location: 0, length: ns.length))
            .map { ns.substring(with: $0.range) }
            .filter { $0 != "%%" }
    }

    func testEveryKeyHasTranslatedViAndEnWithMatchingPlaceholders() throws {
        let catalog = try loadCatalog()
        XCTAssertGreaterThan(catalog.count, 100)
        for (key, entry) in catalog {
            let vi = try XCTUnwrap(entry.vi, "\(key): missing vi")
            let en = try XCTUnwrap(entry.en, "\(key): missing en")
            XCTAssertFalse(en.isEmpty, "\(key): empty en")
            XCTAssertEqual(Self.placeholders(vi).sorted(), Self.placeholders(en).sorted(),
                           "\(key): placeholders differ between vi and en")
        }
    }

    func testCatalogValuesHaveNoControlCharactersExceptNewline() throws {
        for (key, entry) in try loadCatalog() {
            for value in [entry.vi, entry.en].compactMap({ $0 }) {
                let bad = value.unicodeScalars.contains { ($0.value < 0x20 && $0.value != 0x0a) || $0.value == 0x7f }
                XCTAssertFalse(bad, "\(key): control character in catalog value")
            }
        }
    }

    /// Every key the Swift sources ask for must exist in the catalog (a missing key would show the raw key).
    func testEveryKeyUsedBySourcesExistsInCatalog() throws {
        let catalog = try loadCatalog()
        let regex = try NSRegularExpression(pattern: "SSHTrustLocalization\\.text\\(\\s*\"([^\"]+)\"")
        let files = try FileManager.default.contentsOfDirectory(at: Self.sourceDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" }
        var used = Set<String>()
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            let ns = text as NSString
            for m in regex.matches(in: text, range: NSRange(location: 0, length: ns.length)) {
                used.insert(ns.substring(with: m.range(at: 1)))
            }
        }
        XCTAssertGreaterThan(used.count, 40)
        for key in used.sorted() {
            XCTAssertNotNil(catalog[key], "key used in source but missing from catalog: \(key)")
        }
    }

    func testCatalogWordingForKnownCodesInBothLanguages() throws {
        let cases: [(String, String)] = [
            ("device_not_active", "The device has not been approved or was revoked"),
            ("device_not_found", "The CA could not find device"),
            ("reauth_required", "This operation requires a more recent sign-in"),
        ]
        for (code, en) in cases {
            let err = CAError.httpCode(method: "GET", path: "/v1/x", status: 409, message: "chẩn đoán", code: code,
                                       params: ["device_id": "d-1", "status": "pending", "retry_after_seconds": "5"])
            XCTAssertTrue(withLocale("en") { err.userMessage }.hasPrefix(en), en)
            XCTAssertNotEqual(withLocale("vi") { err.userMessage }, en)
        }
    }

    func testHTTPGuardMessagesTranslate() {
        XCTAssertTrue(withLocale("vi") { HTTPGuardError.bodyTooLarge(limit: 10).message }.contains("lớn hơn 10 byte"))
        XCTAssertTrue(withLocale("en") { HTTPGuardError.bodyTooLarge(limit: 10).message }.contains("larger than 10 bytes"))
        XCTAssertTrue(withLocale("en") { HTTPGuardError.redirectRefused(status: 307).message }.contains("HTTP redirect (307)"))
        XCTAssertEqual(withLocale("en") { HTTPGuardError.notHTTP.message }, "not an HTTP response")
    }

    func testHumanDurationTranslates() {
        XCTAssertEqual(withLocale("en") { ServerLogic.humanDuration(7 * 3600 + 12 * 60) }, "7 h 12 min")
        XCTAssertEqual(withLocale("vi") { ServerLogic.humanDuration(7 * 3600 + 12 * 60) }, "7 giờ 12 phút")
        XCTAssertEqual(withLocale("en") { ServerLogic.humanDuration(3 * 86400) }, "3 d")
        XCTAssertEqual(withLocale("en") { ServerLogic.humanDuration(0) }, "expired")
    }

    func testFileStorageErrorsTranslate() {
        // `op` is a catalog key: it is localized when the message is shown, not when the error is built.
        let err = FileStorageError.io(op: "storage.op.open_file", errno: 13)
        XCTAssertTrue(withLocale("en") { err.errorDescription ?? "" }.hasPrefix("File read/write error while opening the file"))
        XCTAssertTrue(withLocale("vi") { err.errorDescription ?? "" }.hasPrefix("Lỗi ghi/đọc file khi mở file"))
        let reason = FileStorageError.unsafeDirectory("storage.reason.other_owner")
        XCTAssertEqual(withLocale("en") { reason.errorDescription ?? "" }, "The key storage directory is not safe: the directory belongs to another user.")
        XCTAssertEqual(withLocale("en") { SecureEnclaveError.foreignKey.errorDescription ?? "" }, "the key does not belong to SSHTrustKit")
    }

    /// Default path (no override): the language comes from the process's AppleLanguages, as in the app.
    /// Run as `swift test --filter testDefaultLanguageFollowsAppleLanguages -- -AppleLanguages "(en)"` (or "(vi)").
    func testDefaultLanguageFollowsAppleLanguages() throws {
        let preferred = UserDefaults.standard.array(forKey: "AppleLanguages")?.first as? String
        guard let expected = preferred, ["vi", "en"].contains(expected) else {
            throw XCTSkip("no -AppleLanguages vi/en launch argument")
        }
        XCTAssertEqual(SSHTrustLocalization.languageCode, expected)
        XCTAssertEqual(SSHTrustLocalization.text("error.secure_enclave.unavailable").isEmpty, false)
        XCTAssertEqual(SecureEnclaveError.userCancelled.errorDescription?.hasPrefix(expected == "vi" ? "Bạn đã hủy" : "Biometric authentication was cancelled"), true)
    }

    func testSecureEnclaveErrorTranslates() {
        XCTAssertEqual(withLocale("en") { SecureEnclaveError.userCancelled.errorDescription ?? "" },
                       "Biometric authentication was cancelled, so signing did not complete. Try again with Face ID/Touch ID.")
    }
}
