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
                ? IOSCoreLocalization.text("ios.terminal.no_host_pattern")
                : HostPattern.rejectionMessage))
        }
        guard let raw = hostCA?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return .failure(ConnectError(message: IOSCoreLocalization.text("ios.terminal.no_host_ca")))
        }
        guard let key = HostCA.parse(raw) else {
            return .failure(ConnectError(message: IOSCoreLocalization.text("ios.terminal.invalid_host_ca")))
        }
        let fp = key.fingerprint
        if let want = managedFingerprint {
            guard want == fp else {
                return .failure(ConnectError(message: IOSCoreLocalization.text("ios.terminal.host_ca_mismatch_managed", String(describing: fp), String(describing: want))))
            }
            return .success(Trusted(key: key, firstUse: false))
        }
        if let pinned = pins.pin(forCA: caURL) {
            guard pinned == fp else {
                return .failure(ConnectError(message: IOSCoreLocalization.text("ios.terminal.host_ca_changed", String(describing: caURL), String(describing: pinned), String(describing: fp))))
            }
            return .success(Trusted(key: key, firstUse: false))
        }
        pins.setPin(fp, forCA: caURL)
        return .success(Trusted(key: key, firstUse: true))
    }
}

public enum TerminalText {
    public static let secureEnclaveTitle = IOSCoreLocalization.text("ios.terminal.se_title")
    public static let secureEnclaveBody = IOSCoreLocalization.text("ios.terminal.se_body")
    public static let needsHostPattern = IOSCoreLocalization.text("ios.terminal.no_host_pattern_admin")
}
