import Foundation

/// Localized strings shared by the Apple package and its host apps.
///
/// Catalogs are bundled with the package; values received from the CA are only
/// ever interpolation arguments and are sanitized before insertion.
///
/// Language: the app's language (`Bundle.preferredLocalizations`) when it is `vi` or `en`, otherwise `en`
/// (the runtime default in docs/i18n.md). A key missing from `en` falls back to the Vietnamese catalog.
enum SSHTrustLocalization {
    /// Language to use instead of the app's. Only tests set it (through `withValue`); production never does.
    @TaskLocal static var localeOverride: Locale?

    static let supported = ["vi", "en"]

    /// Language code of the catalog used right now: "vi" or "en".
    static var languageCode: String {
        if let code = localeOverride?.language.languageCode?.identifier, supported.contains(code) { return code }
        return Bundle.preferredLocalizations(from: supported).first ?? "en"
    }

    /// Formatting locale for numbers in the chosen language.
    static var locale: Locale { Locale(identifier: languageCode) }

    static func text(_ key: String, _ arguments: CVarArg...) -> String {
        format(key, arguments)
    }

    /// Same as `text` with an array of arguments (for codes whose parameter count comes from the catalog table).
    static func format(_ key: String, _ arguments: [CVarArg]) -> String {
        let template = catalogFormat(key)
        guard !arguments.isEmpty else { return template }
        return String(format: template, locale: locale, arguments: arguments)
    }

    /// Looks `key` up in the `<language>.lproj` of the package bundle; the Vietnamese catalog is the last resort.
    /// Returns the key itself only when no catalog has it (a bug in the caller).
    private static func catalogFormat(_ key: String) -> String {
        for lang in [languageCode, "vi"] {
            guard let path = Bundle.module.path(forResource: lang, ofType: "lproj"),
                  let bundle = Bundle(path: path) else { continue }
            let s = bundle.localizedString(forKey: key, value: key, table: nil)
            if s != key { return s }
        }
        return key
    }

    static func value(_ value: String) -> String {
        value.filter { character in
            character.unicodeScalars.allSatisfy { scalar in
                scalar.value >= 0x20 && scalar.value != 0x7f
            }
        }
    }

    static func parameter(_ params: [String: String], _ key: String, default fallback: String = "") -> String {
        value(params[key] ?? fallback)
    }

    /// Diagnostic text from the CA or the network, shown only as a fallback (old CA without `code`,
    /// or an unknown `code`). Empty when there is nothing to show.
    static func detail(_ message: String) -> String {
        let clean = value(message)
        return clean.isEmpty ? "" : text("error.ca.detail", clean)
    }
}
