import Foundation

/// Localized strings owned by the iOS core package. Values from the network must be
/// sanitized before interpolation; catalog resources are embedded in the package.
public enum IOSCoreLocalization {
    public static func text(_ key: String, _ arguments: CVarArg...) -> String {
        let format = String(localized: String.LocalizationValue(key), bundle: .module)
        guard !arguments.isEmpty else { return format }
        return String(format: format, locale: Locale.current, arguments: arguments)
    }

    public static func clean(_ value: String) -> String {
        value.filter { scalar in
            scalar.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value != 0x7f }
        }
    }
}
