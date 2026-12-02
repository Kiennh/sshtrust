import Foundation

/// Localized strings shared by the macOS app and its helper-facing model.
/// Dynamic values are sanitized before interpolation; catalogs are package resources.
public enum MacLocalization {
    public static func text(_ key: String, _ arguments: CVarArg...) -> String {
        let format = String(localized: String.LocalizationValue(key), bundle: .module)
        guard !arguments.isEmpty else { return format }
        return String(format: format, locale: Locale.current, arguments: arguments)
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
