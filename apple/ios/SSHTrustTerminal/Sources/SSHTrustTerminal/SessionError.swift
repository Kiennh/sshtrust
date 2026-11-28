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
            return "Máy chủ chỉ trình khóa trần, không có chứng chỉ host do CA của SSHTrust ký. Đã từ chối kết nối để tránh máy giả mạo."
        case .patternNotSet:
            return "Chưa đặt mẫu host CA hợp lệ trong Cài đặt (không chấp nhận mẫu trống hoặc chỉ gồm ký tự đại diện) nên chưa thể xác minh máy chủ. Đã từ chối kết nối."
        case .hostNotCovered(let h, let p):
            return "Máy chủ \(h) không thuộc mẫu host CA \"\(p)\" trong Cài đặt nên không được tin bằng host CA này. Đã từ chối kết nối."
        case .untrustedCA:
            return "Chứng chỉ host của máy chủ do một CA lạ ký (không phải host CA đã ghim của SSHTrust). Có thể đây là máy giả mạo. Đã từ chối kết nối."
        case .wrongKind:
            return "Chứng chỉ máy chủ trình ra không phải chứng chỉ loại host. Đã từ chối kết nối."
        case .principalMismatch(let h):
            return "Chứng chỉ host không được cấp cho tên máy \(h) (principal không khớp). Đã từ chối kết nối."
        case .expired:
            return "Chứng chỉ host của máy chủ đã hết hạn. Báo quản trị viên gia hạn chứng chỉ host. Đã từ chối kết nối."
        case .notYetValid:
            return "Chứng chỉ host của máy chủ chưa có hiệu lực (kiểm tra đồng hồ của iPhone và của máy chủ). Đã từ chối kết nối."
        case .noExpiry:
            return "Chứng chỉ host không có thời hạn nên không được chấp nhận. Đã từ chối kết nối."
        case .criticalOptions:
            return "Chứng chỉ host chứa tùy chọn critical mà app không hỗ trợ. Đã từ chối kết nối."
        case .badSignature:
            return "Chữ ký CA trên chứng chỉ host không hợp lệ. Đã từ chối kết nối."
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
            return "Máy chủ không có chứng chỉ host P-256 (không thương lượng được thuật toán host key kiểu chứng chỉ). SSHTrust chỉ kết nối tới máy có chứng chỉ host do host CA ký. Đã từ chối kết nối."
        case .connectFailed(let m): return "Không kết nối được tới máy chủ: \(m)"
        case .timeout: return "Hết thời gian chờ máy chủ phản hồi (kết nối, bắt tay SSH, xác minh host hoặc xác thực). Kiểm tra mạng rồi thử lại."
        case .authenticationRejected:
            return "Máy chủ từ chối chứng chỉ của bạn. Chứng chỉ có thể đã hết hạn, quyền vừa bị thu hồi, hoặc máy chủ chưa tin user CA của SSHTrust. Hãy quay lại, xin chứng chỉ mới rồi thử lại."
        case .noPublicKeyAuth:
            return "Máy chủ không cho phép đăng nhập bằng khóa công khai (publickey) nên không thể xác thực bằng chứng chỉ."
        case .userCancelled:
            return "Bạn đã hủy xác thực sinh trắc học nên chưa đăng nhập được. Bấm Kết nối lại và xác thực bằng Face ID/Touch ID."
        case .biometry(let m): return m
        case .shellRefused: return "Máy chủ không mở được shell tương tác (từ chối pty hoặc shell)."
        case .hostKeyUnknown(let i):
            return "Chưa tin máy chủ này: host key \(i.algorithm) \(i.fingerprint) chưa được ghim. Đối chiếu dấu vân tay rồi xác nhận để kết nối."
        case .hostKeyChanged(let pinned, let i):
            return "CẢNH BÁO: host key của máy chủ đã ĐỔI (đã ghim \(pinned), nay là \(i.fingerprint)). Có thể máy bị giả mạo hoặc vừa cài lại. Đã từ chối kết nối. Chỉ xóa ghim khi quản trị viên máy chủ xác nhận."
        case .noPasswordAuth:
            return "Máy chủ không cho phép đăng nhập bằng mật khẩu (có thể chỉ nhận khóa hoặc keyboard-interactive). Đổi sang đăng nhập bằng khóa SSH."
        case .remote(let m): return m
        case .unexpected(let m): return "Lỗi kết nối: \(m)"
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
        case .userRequested: return "Đã ngắt kết nối."
        case .remoteClosed(let s):
            if let s, s != 0 { return "Phiên đã kết thúc (mã thoát \(s))." }
            return "Phiên đã kết thúc."
        case .failed(let f): return f.errorDescription ?? "Lỗi kết nối."
        }
    }
}

extension SessionFailure: @unchecked Sendable {}
