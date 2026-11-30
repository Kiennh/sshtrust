import Foundation
import SSHTrustKit

/// Mọi thứ lớp terminal (`SSHTrustTerminal`) cần để mở một phiên SSH, đã qua các quyết định tin cậy ở phía app:
/// chứng chỉ người dùng đúng principal `<server>:<account>`, host CA đã ghim (TOFU hoặc cấp sẵn) và mẫu host.
/// Chỉ ở bộ nhớ; không chứa token.
public struct TerminalTarget: Sendable {
    public let serverName: String
    /// Định danh của máy (hostname): host certificate, known_hosts và host_pattern được kiểm theo tên này, KHÔNG theo `address`.
    public let host: String
    /// Nơi nối TCP (API 0.14.0, `MyServer.address`). "" = nối tới `host`.
    public let address: String
    public let port: Int
    /// Tên đăng nhập trên máy chủ = account.
    public let account: String
    public let principal: String
    public let certificateLine: String
    public let signingKey: any SigningKey
    public let hostCA: SSHPublicKey
    public let hostCAFingerprint: String
    public let hostPattern: String
    /// Có khi host CA vừa được ghim lần đầu (để báo người dùng).
    public let firstUseNote: String?

    public init(serverName: String, host: String, address: String = "", port: Int, account: String, principal: String,
                certificateLine: String, signingKey: any SigningKey, hostCA: SSHPublicKey, hostPattern: String,
                firstUseNote: String? = nil) {
        self.serverName = serverName; self.host = host; self.address = address; self.port = port
        self.account = account; self.principal = principal
        self.certificateLine = certificateLine; self.signingKey = signingKey; self.hostCA = hostCA
        self.hostCAFingerprint = hostCA.fingerprint; self.hostPattern = hostPattern; self.firstUseNote = firstUseNote
    }
}

/// Quyết định có tin host CA do CA trả về để xác minh máy chủ trong terminal nhúng hay không. Cùng cơ chế ghim với
/// `KnownHostsDecision` (known_hosts) nhưng thông điệp riêng cho terminal.
public enum TerminalHostTrust {
    public struct Trusted: Equatable, Sendable {
        public let key: SSHPublicKey
        public let firstUse: Bool
    }

    /// Từ chối khi: mẫu host trống/quá rộng, host CA thiếu/không hợp lệ, fingerprint khác bản đã ghim hoặc bản cấp sẵn.
    /// Lần đầu (không có ghim/cấp sẵn): ghi fingerprint (TOFU).
    public static func evaluate(hostCA: String?, pattern: String, caURL: String, managedFingerprint: String?,
                                pins: HostCAPinStore) -> Result<Trusted, ConnectError> {
        guard HostPattern.isAcceptable(pattern) else {
            return .failure(ConnectError(message: pattern.isEmpty
                ? "CA không cung cấp mẫu host (host_pattern) nên chưa xác minh được máy chủ; không kết nối."
                : HostPattern.rejectionMessage))
        }
        guard let raw = hostCA?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return .failure(ConnectError(message: "CA không trả host CA nên không xác minh được máy chủ."))
        }
        guard let key = HostCA.parse(raw) else {
            return .failure(ConnectError(message: "Host CA do CA trả về không phải một khóa công khai ssh hợp lệ; không kết nối."))
        }
        let fp = key.fingerprint
        if let want = managedFingerprint {
            guard want == fp else {
                return .failure(ConnectError(message: "Host CA (\(fp)) KHÁC fingerprint cấp sẵn của tổ chức (\(want)). Không kết nối; báo quản trị viên."))
            }
            return .success(Trusted(key: key, firstUse: false))
        }
        if let pinned = pins.pin(forCA: caURL) {
            guard pinned == fp else {
                return .failure(ConnectError(message: "CẢNH BÁO: host CA của \(caURL) đã ĐỔI (đã ghim \(pinned), nay là \(fp)). Không kết nối. Chỉ dùng \"Xóa ghim host CA\" trong Cài đặt nếu quản trị viên xác nhận đã đổi CA."))
            }
            return .success(Trusted(key: key, firstUse: false))
        }
        pins.setPin(fp, forCA: caURL)
        return .success(Trusted(key: key, firstUse: true))
    }
}

public enum TerminalText {
    public static let secureEnclaveTitle = "Dùng SSH với khóa Secure Enclave"
    public static let secureEnclaveBody = "Khóa nằm trong Secure Enclave nên không xuất được sang app SSH khác (Termius...). Hãy dùng terminal nhúng của SSHTrust: bấm \"Kết nối\", xác thực Face ID/Touch ID, app ký trực tiếp bằng khóa trong chip và mở phiên SSH ngay trong app."
    public static let needsHostPattern = "CA không cung cấp mẫu host (host_pattern), nên app không xác minh được chứng chỉ host của máy chủ và không kết nối. Nhờ quản trị viên bật host_allow trên CA, rồi đăng nhập lại để lấy cấu hình mới."
}
