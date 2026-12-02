import Foundation

/// Error returned while calling the CA. The server `code` is stable and is
/// used for localization; the diagnostic `error` remains a fallback only.
public enum CAError: Error, Equatable {
    /// Kept for source compatibility with callers that construct CA errors locally.
    case http(method: String, path: String, status: Int, message: String)
    /// CA response with its stable error code and interpolation parameters.
    case httpCode(method: String, path: String, status: Int, message: String, code: String?, params: [String: String])
    case network(String)
    case invalidResponse(String)
    case loginRequired(String)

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

    /// 401 or an expired session requires signing in again.
    public var requiresLogin: Bool { code == "login_required" }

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
        let detail = SSHTrustLocalization.detail(message)
        let resolvedCode = (serverCode?.isEmpty == false) ? serverCode! : Self.fallbackCode(status: status)
        switch resolvedCode {
        case "login_required":
            return SSHTrustLocalization.text("error.ca.login_required", detail)
        case "device_not_active":
            return SSHTrustLocalization.text("error.ca.device_not_active", detail)
        case "unknown_device":
            return SSHTrustLocalization.text("error.ca.unknown_device", detail)
        case "step_up_required":
            return SSHTrustLocalization.text("error.ca.step_up_required", detail)
        case "attestation_required":
            return SSHTrustLocalization.text("error.ca.attestation_required", detail)
        case "device_other_user":
            return SSHTrustLocalization.text("error.ca.device_other_user", detail)
        case "no_principals":
            return SSHTrustLocalization.text("error.ca.no_principals", detail)
        case "bad_proof":
            return SSHTrustLocalization.text("error.ca.bad_proof", detail)
        case "forbidden":
            return SSHTrustLocalization.text(path.hasPrefix("/v1/admin") ? "error.ca.forbidden_admin" : "error.ca.forbidden", detail)
        case "conflict":
            return SSHTrustLocalization.text(path.hasPrefix("/v1/ssh/sign") ? "error.ca.conflict_sign" : "error.ca.conflict", detail)
        case "not_found":
            return SSHTrustLocalization.text("error.ca.not_found", detail)
        case "bad_request":
            return SSHTrustLocalization.text("error.ca.bad_request", detail)
        case "server_error":
            return SSHTrustLocalization.text("error.ca.server_error", status, detail)
        case "network":
            return SSHTrustLocalization.text("error.ca.network", SSHTrustLocalization.parameter(params, "message", default: message))
        default:
            if resolvedCode.hasPrefix("http_") {
                return SSHTrustLocalization.text("error.ca.http", status, detail)
            }
            return SSHTrustLocalization.text("error.ca.unknown_code", SSHTrustLocalization.value(resolvedCode), detail)
        }
    }
}

extension CAError: LocalizedError {
    public var errorDescription: String? { userMessage }
}
