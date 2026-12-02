import Foundation
import NIOCore
import NIOSSH

/// Host key mà máy chủ ngoài đã trình: thuật toán + dấu vân tay SHA256. Dùng để người dùng đối chiếu rồi ghim.
public struct HostKeyInfo: Equatable, Sendable {
    public let algorithm: String
    public let fingerprint: String
    public init(algorithm: String, fingerprint: String) { self.algorithm = algorithm; self.fingerprint = fingerprint }

    /// Từ khóa công khai NIOSSH; nil nếu khóa là chứng chỉ (client máy chủ ngoài không thương lượng chứng chỉ).
    static func from(_ key: NIOSSHPublicKey) -> HostKeyInfo? {
        let line = String(openSSHPublicKey: key)
        let f = line.split(whereSeparator: { $0 == " " })
        guard f.count == 2, let fp = SSHFingerprint.sha256(ofPublicKeyLine: line) else { return nil }
        return HostKeyInfo(algorithm: String(f[0]), fingerprint: fp)
    }
}

/// Xác minh host key kiểu known_hosts cho máy chủ ngoài (không có host CA): chỉ chấp nhận khi dấu vân tay KHỚP bản đã ghim.
/// Chưa ghim hoặc khác bản ghim là từ chối (khác nhau ở loại lỗi để UI hỏi người dùng hay cảnh báo). Không có đường bỏ qua.
public enum ExternalHostKeyVerifier {
    public static func evaluate(_ key: NIOSSHPublicKey, pinned: String?) -> Result<HostKeyInfo, SessionFailure> {
        guard NIOSSHCertifiedPublicKey(key) == nil, let info = HostKeyInfo.from(key) else {
            return .failure(.hostKeyUnknown(HostKeyInfo(algorithm: TerminalLocalization.text("ios.common.unknown"), fingerprint: TerminalLocalization.text("ios.common.unreadable"))))
        }
        guard let pinned, !pinned.isEmpty else { return .failure(.hostKeyUnknown(info)) }
        guard pinned == info.fingerprint else { return .failure(.hostKeyChanged(pinned: pinned, presented: info)) }
        return .success(info)
    }
}

final class ExternalHostKeyDelegate: NIOSSHClientServerAuthenticationDelegate, @unchecked Sendable {
    private let pinned: String?
    private let onResult: @Sendable (Result<HostKeyInfo, SessionFailure>) -> Void

    init(pinned: String?, onResult: @escaping @Sendable (Result<HostKeyInfo, SessionFailure>) -> Void) {
        self.pinned = pinned; self.onResult = onResult
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        let r = ExternalHostKeyVerifier.evaluate(hostKey, pinned: pinned)
        onResult(r)
        switch r {
        case .success: validationCompletePromise.succeed(())
        case .failure(let e): validationCompletePromise.fail(e)
        }
    }
}
