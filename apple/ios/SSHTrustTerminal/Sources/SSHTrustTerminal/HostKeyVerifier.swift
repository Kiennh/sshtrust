import CryptoKit
import Foundation
import NIOCore
import NIOSSH
import SSHTrustKit

/// Xác minh host key FAIL-CLOSED: chỉ chấp nhận khi máy chủ trình CHỨNG CHỈ HOST (không phải khóa trần) mà
///  1. hostname đang kết nối thuộc mẫu host CA (`host_pattern`, cụ thể, không phải `*` trần),
///  2. do đúng host CA đã ghim ký (so khóa CA và kiểm chữ ký bằng mật mã),
///  3. loại `host`, còn hạn (có hạn, đã có hiệu lực), không có critical option,
///  4. principals chứa đúng hostname (so sánh nguyên văn, không phân biệt hoa thường; KHÔNG coi principals rỗng là
///     "mọi host" như thư viện).
/// Mọi trường hợp khác là từ chối với lỗi tiếng Việt rõ nguyên nhân. Không có chế độ nới lỏng.
public struct HostKeyVerifier: Sendable {
    public let hostname: String
    public let hostPattern: String
    private let hostCA: NIOSSHPublicKey
    private let hostCAKey: SSHPublicKey

    public init(hostname: String, hostPattern: String, hostCA: SSHPublicKey) throws {
        let line = hostCA.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let key = try? NIOSSHPublicKey(openSSHPublicKey: line) else {
            throw SessionFailure.config(TerminalLocalization.text("ios.verifier.host_ca_invalid"))
        }
        self.hostname = hostname
        self.hostPattern = hostPattern
        self.hostCA = key
        self.hostCAKey = hostCA
    }

    public func verify(_ hostKey: NIOSSHPublicKey, now: Date = Date()) -> Result<Void, HostKeyError> {
        // Thứ tự: điều kiện không cần mật mã (mẫu, khóa trần, CA), rồi CHỮ KÝ CA, rồi mới diễn giải các trường.
        // Chữ ký sai luôn được báo là lỗi chữ ký, dù chứng chỉ còn hết hạn hay sai tên.
        guard HostPatternMatcher.isAcceptable(hostPattern) else { return .failure(.patternNotSet) }
        guard HostPatternMatcher.matches(hostname: hostname, pattern: hostPattern) else {
            return .failure(.hostNotCovered(host: hostname, pattern: hostPattern))
        }
        guard let cert = NIOSSHCertifiedPublicKey(hostKey) else { return .failure(.notCertified) }
        guard cert.signatureKey == hostCA else { return .failure(.untrustedCA) }
        guard signatureValid(hostKey) else { return .failure(.badSignature) }

        // Thư viện đổi thời gian bằng time_t(UInt64) và sẽ trap nếu vượt Int64; chặn trước khi gọi.
        guard cert.validBefore != UInt64.max else { return .failure(.noExpiry) }
        guard cert.validAfter <= UInt64(Int64.max), cert.validBefore <= UInt64(Int64.max) else { return .failure(.noExpiry) }
        if let semantic = Self.checkFields(cert, hostname: hostname, now: now) { return .failure(semantic) }

        // Lớp kiểm thứ hai của thư viện (khóa CA trong danh sách cho phép + chữ ký + loại): phải đồng ý, nếu không là từ chối.
        do {
            // Thư viện so principal phân biệt hoa thường; ta so không phân biệt (ASCII) ở checkFields, nên đưa đúng chuỗi trong chứng chỉ.
            let principal = cert.validPrincipals.first(where: { ASCIICase.equalIgnoringCase($0, hostname) }) ?? hostname
            _ = try cert.validate(principal: principal, type: .host, allowedAuthoritySigningKeys: [hostCA])
        } catch { return .failure(.badSignature) }
        return .success(())
    }

    /// Kiểm chữ ký CA trên chứng chỉ bằng CryptoKit, độc lập với `validate` của thư viện (để tách lỗi chữ ký khỏi lỗi trường).
    /// Dữ liệu được ký là toàn bộ blob chứng chỉ trước trường chữ ký cuối (PROTOCOL.certkeys); blob dựng lại từ khóa đã parse
    /// bằng đúng bộ ghi của thư viện (cùng cách thư viện tự dựng dữ liệu để kiểm).
    func signatureValid(_ hostKey: NIOSSHPublicKey) -> Bool {
        let line = String(openSSHPublicKey: hostKey)
        let parts = line.split(separator: " ")
        guard parts.count == 2, let blob = Data(base64Encoded: String(parts[1])) else { return false }
        do {
            var r = SSHReader(blob)
            _ = try r.string()          // type
            _ = try r.string()          // nonce
            _ = try r.string(); _ = try r.string() // curve, Q
            _ = try r.uint64(); _ = try r.uint32() // serial, type
            _ = try r.string(); _ = try r.string() // key id, principals
            _ = try r.uint64(); _ = try r.uint64() // valid after/before
            _ = try r.string(); _ = try r.string(); _ = try r.string() // critical, extensions, reserved
            let sigKey = try r.string()
            let signedLen = r.offset
            let sig = try r.string()
            guard r.isAtEnd, sigKey == hostCAKey.blob else { return false }
            let raw = try PoP.rawRS(fromSSHSignature: sig)
            let ecdsa = try P256.Signing.ECDSASignature(rawRepresentation: raw)
            return hostCAKey.cryptoKitKey.isValidSignature(ecdsa, for: blob.prefix(signedLen))
        } catch { return false }
    }

    /// Các điều kiện trên trường chứng chỉ (độc lập với chữ ký), thời gian tiêm được để test.
    static func checkFields(_ cert: NIOSSHCertifiedPublicKey, hostname: String, now: Date) -> HostKeyError? {
        guard cert.type == .host else { return .wrongKind }
        guard cert.validPrincipals.contains(where: { ASCIICase.equalIgnoringCase($0, hostname) }) else { return .principalMismatch(host: hostname) }
        let t = now.timeIntervalSince1970
        guard t >= Double(cert.validAfter) else { return .notYetValid }
        guard t < Double(cert.validBefore) else { return .expired }
        guard cert.criticalOptions.isEmpty else { return .criticalOptions }
        return nil
    }
}

/// Cầu nối giữa `HostKeyVerifier` và NIOSSH. Kết quả từ chối được báo cho `onReject` (để phiên ghi nhận nguyên nhân).
final class HostKeyDelegate: NIOSSHClientServerAuthenticationDelegate, @unchecked Sendable {
    private let verifier: HostKeyVerifier
    private let onResult: @Sendable (Result<Void, HostKeyError>) -> Void

    init(verifier: HostKeyVerifier, onResult: @escaping @Sendable (Result<Void, HostKeyError>) -> Void) {
        self.verifier = verifier; self.onResult = onResult
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        let r = verifier.verify(hostKey)
        onResult(r)
        switch r {
        case .success: validationCompletePromise.succeed(())
        case .failure(let e): validationCompletePromise.fail(e)
        }
    }
}
