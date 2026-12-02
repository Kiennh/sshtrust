import Foundation
import SSHTrustKit

/// Kiểm tra dữ liệu server do CA trả về (cùng quy tắc `ValidServer` của Go / SSHCommand của app macOS).
/// Dữ liệu này chỉ được tin cho việc "được truy cập gì", không tin cho nội dung hiển thị hay xuất ra.
public enum Validation {
    public struct ValidationError: Error, Equatable, LocalizedError {
        public let message: String
        public var errorDescription: String? { message }
    }

    /// Chứng chỉ phải còn ít nhất chừng này mới được dùng lại (khớp `MinCertLife` của Go).
    public static let minCertLife: TimeInterval = 180

    /// Ký tự điều khiển và khoảng trắng đặc biệt thành dấu cách, để hiển thị an toàn.
    public static func clean(_ s: String) -> String {
        String(s.unicodeScalars.map { u -> Character in
            let ctl = u.properties.generalCategory == .control
            return (ctl || u == "\u{00A0}" || u == "\u{2028}" || u == "\u{2029}") ? " " : Character(u)
        })
    }

    private static func matches(_ pattern: String, _ v: String) -> Bool {
        v.range(of: pattern, options: .regularExpression) != nil
    }

    public static func isValidServerName(_ s: String) -> Bool { matches("^[a-z0-9][a-z0-9.-]{0,62}\\z", s) }
    public static func isValidAccount(_ s: String) -> Bool { matches("^[a-z_][a-z0-9_-]{0,31}\\z", s) }
    public static func isSafeHostname(_ s: String) -> Bool { matches("^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}\\z", s) }

    public static func validate(_ s: MyServer) throws {
        if !isValidServerName(s.name) { throw ValidationError(message: IOSCoreLocalization.text("ios.validation.server_name", String(describing: clean(s.name)))) }
        if !isSafeHostname(s.hostname) { throw ValidationError(message: IOSCoreLocalization.text("ios.validation.hostname", String(describing: clean(s.name)), String(describing: clean(s.hostname)))) }
        // address (API 0.14.0): nơi nối TCP. "" = nối tới hostname. Không hợp lệ thì ẩn server, không nối tới đâu cả.
        if !s.address.isEmpty && !ServerLogic.isSafeAddress(s.address) {
            throw ValidationError(message: IOSCoreLocalization.text("ios.validation.address", String(describing: clean(s.name)), String(describing: clean(s.address))))
        }
        if !(1...65535).contains(s.port) { throw ValidationError(message: IOSCoreLocalization.text("ios.validation.port", String(describing: clean(s.name)), String(describing: s.port))) }
        for a in s.accounts where !isValidAccount(a.account) {
            throw ValidationError(message: IOSCoreLocalization.text("ios.validation.account", String(describing: clean(s.name)), String(describing: clean(a.account))))
        }
    }

    public static func principal(server: String, account: String) -> String { server + ":" + account }
}
