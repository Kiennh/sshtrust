import Foundation

/// Error returned while calling the CA.
///
/// The CA's stable `code` selects the translated message and `params` fill its placeholders (values are
/// untrusted and sanitized here). The Vietnamese `error` text is a diagnostic, shown only as a fallback: for a CA
/// that sends no `code`, or for a code this client does not know. Routing never looks inside the message text.
public enum CAError: Error, Equatable {
    /// Kept for source compatibility with callers that construct CA errors locally.
    case http(method: String, path: String, status: Int, message: String)
    /// CA response with its stable error code and interpolation parameters.
    case httpCode(method: String, path: String, status: Int, message: String, code: String?, params: [String: String])
    case network(String)
    case invalidResponse(String)
    case loginRequired(String)

    /// True when the client has a translation for this server code (`CAErrorCatalog`, generated from the
    /// `ErrorCodes` of API 0.17.0). Unknown codes show `error.ca.unknown_code` instead.
    static func hasTranslation(code: String) -> Bool {
        translated(code: code, path: "", status: 500, params: [:], suffix: "") != nil
    }

    public var code: String {
        switch self {
        case .network: return "network"
        case .invalidResponse: return "invalid_response"
        case .loginRequired: return "login_required"
        case .http(_, _, let status, _):
            return Self.fallbackCode(status: status)
        case .httpCode(_, _, let status, _, let serverCode, _):
            if let serverCode, !serverCode.isEmpty { return serverCode }
            return Self.fallbackCode(status: status)
        }
    }

    private static func fallbackCode(status: Int) -> String {
        switch status {
        case 401: return "login_required"
        case 403: return "forbidden"
        case 404: return "not_found"
        case 409: return "conflict"
        case 400: return "bad_request"
        case 500...: return "server_error"
        default: return "http_\(status)"
        }
    }

    /// 401 or an expired session requires signing in again (`reauth_required` is a fresh-login request for
    /// administrator operations and is not a reason to sign out).
    public var requiresLogin: Bool {
        let c = code
        return c == "login_required" || c == "unauthorized"
    }

    public var userMessage: String {
        switch self {
        case .network(let message):
            return SSHTrustLocalization.text("error.ca.network", SSHTrustLocalization.value(message))
        case .invalidResponse(let message):
            return SSHTrustLocalization.text("error.ca.invalid_response", SSHTrustLocalization.value(message))
        case .loginRequired(let message):
            return SSHTrustLocalization.text("error.ca.login_required", SSHTrustLocalization.detail(message))
        case .http(_, let path, let status, let message):
            return localizedHTTP(path: path, status: status, message: message, serverCode: nil, params: [:])
        case .httpCode(_, let path, let status, let message, let serverCode, let params):
            return localizedHTTP(path: path, status: status, message: message, serverCode: serverCode, params: params)
        }
    }

    private func localizedHTTP(path: String, status: Int, message: String, serverCode: String?, params: [String: String]) -> String {
        if let serverCode, !serverCode.isEmpty {
            // The CA named the error: the code decides. The Vietnamese `message` is not shown next to a translation.
            if let text = Self.translated(code: serverCode, path: path, status: status, params: params, suffix: "") {
                return text
            }
            return SSHTrustLocalization.text("error.ca.unknown_code",
                                             SSHTrustLocalization.value(serverCode), SSHTrustLocalization.detail(message))
        }
        // Old CA without `code`: classify by HTTP status and keep its message as diagnostics.
        let fallback = Self.fallbackCode(status: status)
        return Self.translated(code: fallback, path: path, status: status, params: [:],
                               suffix: SSHTrustLocalization.detail(message))
            ?? SSHTrustLocalization.text("error.ca.http", Int32(status), SSHTrustLocalization.detail(message))
    }

    /// Translated text for one code, or nil when the client has no translation for it.
    /// `suffix` is the diagnostic appended to the message (empty for server codes); parameters are sanitized.
    private static func translated(code: String, path: String, status: Int, params: [String: String], suffix: String) -> String? {
        // Codes whose wording depends on the endpoint or on the HTTP status.
        switch code {
        case "forbidden":
            return SSHTrustLocalization.text(path.hasPrefix("/v1/admin") ? "error.ca.forbidden_admin" : "error.ca.forbidden", suffix)
        case "conflict":
            return SSHTrustLocalization.text(path.hasPrefix("/v1/ssh/sign") ? "error.ca.conflict_sign" : "error.ca.conflict", suffix)
        case "internal", "bad_gateway", "server_error":
            return SSHTrustLocalization.text("error.ca.server_error", Int32(status), suffix)
        case "network":
            return SSHTrustLocalization.text("error.ca.network", SSHTrustLocalization.parameter(params, "message", default: ""))
        default:
            break
        }
        if let entry = CAErrorCatalog.entries[code] {
            let arguments: [CVarArg] = entry.params.map { SSHTrustLocalization.parameter(params, $0) } + [suffix]
            return SSHTrustLocalization.format(entry.key, arguments)
        }
        if code.hasPrefix("http_") {
            return SSHTrustLocalization.text("error.ca.http", Int32(status), suffix)
        }
        return nil
    }
}

extension CAError: LocalizedError {
    public var errorDescription: String? { userMessage }
}
