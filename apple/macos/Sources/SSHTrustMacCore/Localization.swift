import Foundation

/// Localized strings shared by the macOS app and its helper-facing model.
/// Dynamic values are sanitized before interpolation; catalogs are package resources.
///
/// Language: the app's language when it is `vi` or `en`, otherwise `en` (runtime default, docs/i18n.md).
/// A key missing from `en` falls back to the Vietnamese catalog.
public enum MacLocalization {
    /// Language to use instead of the app's. Only tests set it (through `withValue`).
    @TaskLocal public static var localeOverride: Locale?

    static let supported = ["vi", "en"]

    public static var languageCode: String {
        if let code = localeOverride?.language.languageCode?.identifier, supported.contains(code) { return code }
        return Bundle.preferredLocalizations(from: supported).first ?? "en"
    }

    public static func text(_ key: String, _ arguments: CVarArg...) -> String {
        let format = catalogFormat(key)
        guard !arguments.isEmpty else { return format }
        return String(format: format, locale: Locale(identifier: languageCode), arguments: arguments)
    }

    private static func catalogFormat(_ key: String) -> String {
        for lang in [languageCode, "vi"] {
            guard let path = Bundle.module.path(forResource: lang, ofType: "lproj"),
                  let bundle = Bundle(path: path) else { continue }
            let s = bundle.localizedString(forKey: key, value: key, table: nil)
            if s != key { return s }
        }
        return key
    }

    public static func value(_ value: String) -> String {
        value.filter { character in
            character.unicodeScalars.allSatisfy { scalar in
                scalar.value >= 0x20 && scalar.value != 0x7f
            }
        }
    }

    public static func clean(_ value: String) -> String { self.value(value) }
}
