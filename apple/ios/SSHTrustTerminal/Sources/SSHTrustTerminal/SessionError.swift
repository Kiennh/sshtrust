import Foundation
import SSHTrustKit

/// Lỗi kiểm tra host key. Mọi trường hợp đều là TỪ CHỐI: không có đường "bỏ qua".
public enum HostKeyError: Error, Equatable, LocalizedError {
    /// Máy chủ trình khóa trần, không kèm chứng chỉ host.
    case notCertified
    case patternNotSet
    case hostNotCovered(host: String, pattern: String)
    case untrustedCA
    case wrongKind
    case principalMismatch(host: String)
    case expired
    case notYetValid
    case noExpiry
    case criticalOptions
    case badSignature

    public var errorDescription: String? {
        switch self {
        case .notCertified:
            return TerminalLocalization.text("ios.host.bare_key")
        case .patternNotSet:
            return TerminalLocalization.text("ios.host.no_pattern")
        case .hostNotCovered(let h, let p):
            return TerminalLocalization.text("ios.host.pattern_mismatch", String(describing: h), String(describing: p))
        case .untrustedCA:
            return TerminalLocalization.text("ios.host.unknown_ca")
        case .wrongKind:
            return TerminalLocalization.text("ios.host.not_host_cert")
        case .principalMismatch(let h):
            return TerminalLocalization.text("ios.host.principal_mismatch", String(describing: h))
        case .expired:
            return TerminalLocalization.text("ios.host.expired")
        case .notYetValid:
            return TerminalLocalization.text("ios.host.not_yet_valid")
        case .noExpiry:
            return TerminalLocalization.text("ios.host.no_validity")
        case .criticalOptions:
            return TerminalLocalization.text("ios.host.critical_option")
        case .badSignature:
            return TerminalLocalization.text("ios.host.bad_signature")
        }
    }
}

/// Vì sao một phiên kết thúc. `userMessage` là tiếng Việt, hiển thị trực tiếp.
public enum SessionFailure: Error, Equatable, LocalizedError {
    case config(String)
    case hostKey(HostKeyError)
    /// Máy chủ không có chứng chỉ host P-256 (client chỉ thương lượng thuật toán chứng chỉ).
    case noHostCertificate
    case connectFailed(String)
    case timeout
    /// Máy chủ từ chối chứng chỉ người dùng.
    case authenticationRejected
    case noPublicKeyAuth
    case userCancelled
    case biometry(String)
    case shellRefused
    /// Máy chủ ngoài: chưa có host key đã ghim. Fail-closed: UI phải cho người dùng đối chiếu dấu vân tay rồi ghim và kết nối lại.
    case hostKeyUnknown(HostKeyInfo)
    /// Máy chủ ngoài: host key KHÁC bản đã ghim (có thể bị nghe lén/giả mạo, hoặc máy vừa cài lại).
    case hostKeyChanged(pinned: String, presented: HostKeyInfo)
    case noPasswordAuth
    case remote(String)
    case unexpected(String)

    public var errorDescription: String? {
        switch self {
        case .config(let m): return m
        case .hostKey(let e): return e.errorDescription
        case .noHostCertificate:
            return TerminalLocalization.text("ios.host.no_p256")
        case .connectFailed(let m): return TerminalLocalization.text("ios.session.connect_failed", String(describing: m))
        case .timeout: return TerminalLocalization.text("ios.session.timeout")
        case .authenticationRejected:
            return TerminalLocalization.text("ios.session.cert_rejected")
        case .noPublicKeyAuth:
            return TerminalLocalization.text("ios.session.no_publickey")
        case .userCancelled:
            return TerminalLocalization.text("ios.session.biometric_cancelled")
        case .biometry(let m): return m
        case .shellRefused: return TerminalLocalization.text("ios.session.no_shell")
        case .hostKeyUnknown(let i):
            return TerminalLocalization.text("ios.host.untrusted_key", String(describing: i.algorithm), String(describing: i.fingerprint))
        case .hostKeyChanged(let pinned, let i):
            return TerminalLocalization.text("ios.host.key_changed", String(describing: pinned), String(describing: i.fingerprint))
        case .noPasswordAuth:
            return TerminalLocalization.text("ios.session.password_not_allowed")
        case .remote(let m): return m
        case .unexpected(let m): return TerminalLocalization.text("ios.session.connection_error", String(describing: m))
        }
    }
}

/// Kết thúc phiên.
public enum SessionClose: Equatable, Sendable {
    case userRequested
    /// Máy chủ đóng kênh (gõ `exit`, mất mạng...). `exitStatus` có nếu shell báo.
    case remoteClosed(exitStatus: Int?)
    case failed(SessionFailure)

    public var message: String {
        switch self {
        case .userRequested: return TerminalLocalization.text("ios.session.disconnected")
        case .remoteClosed(let s):
            if let s, s != 0 { return TerminalLocalization.text("ios.session.ended_status", String(describing: s)) }
            return TerminalLocalization.text("ios.session.ended")
        case .failed(let f): return f.errorDescription ?? TerminalLocalization.text("ios.session.error_generic")
        }
    }
}

extension SessionFailure: @unchecked Sendable {}
