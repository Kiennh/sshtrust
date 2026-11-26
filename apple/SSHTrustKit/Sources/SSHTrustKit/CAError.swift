import Foundation

/// Lỗi khi gọi CA. `code` bằng tiếng Anh (ổn định, cho logic); `userMessage` bằng tiếng Việt.
public enum CAError: Error, Equatable {
    case network(String)
    case http(method: String, path: String, status: Int, message: String)
    case invalidResponse(String)
    case loginRequired(String)

    public var code: String {
        switch self {
        case .network: return "network"
        case .invalidResponse: return "invalid_response"
        case .loginRequired: return "login_required"
        case .http(_, _, let status, let message):
            let m = message.lowercased()
            switch status {
            case 401: return "login_required"
            case 403:
                if m.contains("device is not active") { return "device_not_active" }
                if m.contains("unknown device") { return "unknown_device" }
                if m.contains("step-up") { return "step_up_required" }
                if m.contains("attestation") { return "attestation_required" }
                if m.contains("another user") { return "device_other_user" }
                if m.contains("no ssh principals") || m.contains("no principals") { return "no_principals" }
                if m.contains("proof") { return "bad_proof" }
                return "forbidden"
            case 404: return "not_found"
            case 409: return "conflict"
            case 400: return "bad_request"
            case 500...: return "server_error"
            default: return "http_\(status)"
            }
        }
    }

    /// 401 hoặc phiên hết hạn: cần đăng nhập lại.
    public var requiresLogin: Bool { code == "login_required" }

    /// Thông điệp tiếng Việt cho người dùng, kèm bước tiếp theo. Thông điệp gốc của CA luôn được giữ.
    public var userMessage: String {
        switch self {
        case .network(let m):
            return "không kết nối được CA: \(m)\n  gợi ý: kiểm tra mạng/VPN và địa chỉ CA"
        case .invalidResponse(let m):
            return "CA trả về dữ liệu không hợp lệ: \(m)"
        case .loginRequired(let m):
            return m
        case .http(_, let path, let status, let message):
            let detail = message.isEmpty ? "" : " (CA: \(message))"
            switch code {
            case "login_required":
                return "CA không chấp nhận phiên đăng nhập (hết hạn hoặc không hợp lệ)\(detail)\n  bước tiếp: đăng nhập lại rồi thử lại"
            case "device_not_active":
                return "thiết bị chưa được duyệt hoặc đã bị thu hồi\(detail)\n  bước tiếp: chờ quản trị viên duyệt, hoặc đăng ký lại thiết bị nếu đã bị thu hồi"
            case "unknown_device":
                return "CA không biết thiết bị này\(detail)\n  bước tiếp: đăng ký thiết bị (enroll)"
            case "step_up_required":
                return "server này cần xác thực nhiều lớp (MFA)\(detail)\n  bước tiếp: đăng nhập lại và hoàn tất bước MFA"
            case "attestation_required":
                return "CA yêu cầu thiết bị có chứng thực phần cứng\(detail)"
            case "device_other_user":
                return "thiết bị thuộc người dùng khác\(detail)"
            case "no_principals":
                return "không có quyền phù hợp để cấp chứng chỉ\(detail)\n  nguyên nhân thường gặp: chưa được cấp quyền hoặc đã hết hạn; server prod không cấp cho thiết bị khóa phần mềm"
            case "bad_proof":
                return "CA từ chối bằng chứng sở hữu khóa của thiết bị\(detail)\n  gợi ý: kiểm tra đồng hồ máy (lệch tối đa ±2 phút)"
            case "forbidden":
                if path.hasPrefix("/v1/admin") { return "cần quyền quản trị\(detail)" }
                return "CA từ chối yêu cầu\(detail)"
            case "conflict":
                if path.hasPrefix("/v1/ssh/sign") {
                    return "quyền truy cập vừa thay đổi trong lúc cấp chứng chỉ\(detail)\n  bước tiếp: thử lại"
                }
                return "xung đột dữ liệu\(detail)"
            case "not_found": return "không tìm thấy\(detail)"
            case "bad_request": return "yêu cầu không hợp lệ\(detail)"
            case "server_error":
                return "CA đang gặp lỗi (HTTP \(status))\(detail)\n  bước tiếp: thử lại sau, báo quản trị viên nếu lỗi kéo dài"
            default: return "HTTP \(status)\(detail)"
            }
        }
    }
}

extension CAError: LocalizedError {
    public var errorDescription: String? { userMessage }
}
