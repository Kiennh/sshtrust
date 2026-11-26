import Foundation
import SSHTrustKit

/// Chứng chỉ đã cấp, giữ trong bộ nhớ (không ghi đĩa) để hiển thị và xuất.
public struct HeldCert: Equatable, Sendable {
    public let server: String
    public let account: String
    public let principal: String
    public let authorizedKey: String
    public let cert: SSHCertificate
    public let hostCA: String?

    public var fileStem: String { "sshtrust_\(server)_\(account)" }
}

/// Bộ ba để dùng với app SSH khác (Termius...): khóa riêng, chứng chỉ, known_hosts.
public struct CompatBundle: Equatable, Sendable {
    public let privateKeyPEM: String
    public let certificate: String
    public let knownHosts: String?
    public let stem: String

    /// Dòng `@cert-authority <pattern> <host CA>`; nil nếu CA không có host CA hoặc dữ liệu không an toàn.
    public static func knownHostsLine(hostCA: String?, pattern: String) -> String? {
        guard let ca = hostCA?.trimmingCharacters(in: .whitespacesAndNewlines), !ca.isEmpty,
              !ca.contains("\n"), !ca.contains("\r"),
              !pattern.isEmpty, !pattern.contains(where: { $0.isWhitespace }) else { return nil }
        return "@cert-authority \(pattern) \(ca)"
    }

    public static func make(held: HeldCert, pem: String, hostPattern: String) -> CompatBundle {
        CompatBundle(privateKeyPEM: pem, certificate: held.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines),
                     knownHosts: knownHostsLine(hostCA: held.hostCA, pattern: hostPattern), stem: held.fileStem)
    }
}

public enum CompatWarning {
    public static let secureEnclaveTitle = "Chế độ tương thích không dùng được với Secure Enclave"
    public static let secureEnclaveBody = "Khóa nằm trong Secure Enclave nên không xuất được sang app SSH khác (Termius...). Dùng SSH từ app này cần terminal nhúng (chưa có). Muốn dùng chế độ tương thích: tắt \"Ưu tiên Secure Enclave\", chọn \"Quên thiết bị\" rồi đăng ký lại bằng khóa phần mềm."

    public static let title = "Rủi ro khi xuất khóa phần mềm"
    public static let body = """
    Khóa riêng này là khóa PHẦN MỀM (không nằm trong Secure Enclave). Khi xuất, bất kỳ ai/ứng dụng nào \
    đọc được bản sao (bảng nhớ tạm, tệp chia sẻ, ứng dụng nhận) đều dùng được khóa cho tới khi chứng chỉ hết hạn.

    - Chỉ dán vào ứng dụng SSH bạn tin cậy, rồi xóa bản sao sau khi dùng.
    - CA giới hạn thời hạn ngắn (tối đa 1 giờ) và không cấp server prod cho khóa phần mềm.
    - Không gửi qua tin nhắn, email hay dịch vụ đồng bộ.
    """
}
