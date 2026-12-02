import Foundation

/// Localized strings shared by the Apple package and its host apps.
///
/// Catalogs are bundled with the package; values received from the CA are only
/// ever interpolation arguments and are sanitized before insertion.
enum SSHTrustLocalization {
    static func text(_ key: String, _ arguments: CVarArg...) -> String {
        let format = String(localized: String.LocalizationValue(key), bundle: .module)
        guard !arguments.isEmpty else { return format }
        return String(format: format, locale: Locale.current, arguments: arguments)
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

    static func detail(_ message: String) -> String {
        let clean = value(message)
        return clean.isEmpty ? "" : text("error.ca.detail", clean)
    }
}
