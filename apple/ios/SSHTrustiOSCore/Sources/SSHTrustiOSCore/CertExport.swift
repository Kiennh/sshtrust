import Foundation
import SSHTrustKit

/// Chứng chỉ đã cấp, giữ trong bộ nhớ (không ghi đĩa) để hiển thị.
public struct HeldCert: Equatable, Sendable {
    public let server: String
    public let account: String
    public let principal: String
    public let authorizedKey: String
    public let cert: SSHCertificate
    public let hostCA: String?

    public var fileStem: String { "sshtrust_\(server)_\(account)" }
}

/// Khóa user TẠM + chứng chỉ cho đúng khóa đó, sinh riêng cho một lần xuất. Chỉ ở bộ nhớ.
public struct ExportedKey: Sendable {
    public let privateKeyPEM: String
    public let publicKey: SSHPublicKey
    public let issued: IssuedCert
    public init(privateKeyPEM: String, publicKey: SSHPublicKey, issued: IssuedCert) {
        self.privateKeyPEM = privateKeyPEM; self.publicKey = publicKey; self.issued = issued
    }
}

/// Sinh khóa user tạm rồi xin CA chứng nhận nó. Khóa thiết bị (trong KeyStore) ký PoP gắn với khóa tạm.
/// Khóa tạm KHÔNG đi qua Keychain và KHÔNG phải `id_ecdsa` của thiết bị.
public enum EphemeralExport {
    public static func issue(ca: CAClient, token: String, keyStore: any KeyStore, deviceID: String, principal: String) async throws -> ExportedKey {
        guard keyStore.protection == .software else {
            throw ConnectError(message: CompatWarning.secureEnclaveBody)
        }
        let eph = SoftwareSigningKey.ephemeral()
        guard let pem = try eph.exportOpenSSHPrivateKey(comment: "sshtrust-export") else {
            throw ConnectError(message: "Không tạo được khóa tạm.")
        }
        let r = try await ca.sign(token: token, keyStore: keyStore, deviceID: deviceID, userKey: eph, principals: [principal])
        return ExportedKey(privateKeyPEM: pem, publicKey: eph.publicKey,
                           issued: IssuedCert(authorizedKey: r.response.certificate, cert: r.certificate, hostCA: r.response.hostCA))
    }
}

/// Phân tích host CA như đúng một khóa công khai ssh (L6): một dòng, `ecdsa-sha2-nistp256 <base64>` [comment],
/// không ký tự điều khiển, base64 chuẩn tắc, blob parse được. Dòng đầu ra luôn được dựng lại từ khóa đã parse.
public enum HostCA {
    public static func parse(_ raw: String?) -> SSHPublicKey? {
        guard let t = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
        for u in t.unicodeScalars where u.properties.generalCategory == .control && u != "\t" { return nil }
        let fields = t.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard fields.count >= 2, fields[0] == SSHPublicKey.keyType, let key = try? SSHPublicKey(authorizedKey: fields[0] + " " + fields[1]),
              key.blob.base64EncodedString() == fields[1] else { return nil }
        return key
    }

    /// `type base64` (không comment, không xuống dòng).
    public static func canonicalLine(_ key: SSHPublicKey) -> String { "\(SSHPublicKey.keyType) \(key.blob.base64EncodedString())" }
}

/// Ghim host CA theo từng CA (TOFU).
public struct HostCAPinStore: @unchecked Sendable {
    private let defaults: UserDefaults
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    private func key(_ caURL: String) -> String {
        var s = caURL.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while s.hasSuffix("/") { s.removeLast() }
        return "sshtrust.hostCAPin." + s
    }
    public func pin(forCA ca: String) -> String? { defaults.string(forKey: key(ca)) }
    public func setPin(_ fp: String, forCA ca: String) { defaults.set(fp, forKey: key(ca)) }
    public func clear(forCA ca: String) { defaults.removeObject(forKey: key(ca)) }
}

/// Kết quả đánh giá known_hosts: dòng an toàn để xuất, hoặc lý do từ chối.
public enum KnownHostsDecision: Equatable, Sendable {
    case allow(line: String, fingerprint: String, firstUse: Bool)
    case refuse(String)

    public var line: String? { if case .allow(let l, _, _) = self { return l }; return nil }
    public var refusal: String? { if case .refuse(let m) = self { return m }; return nil }

    /// Từ chối khi: mẫu trống/quá rộng, host CA không hợp lệ, fingerprint khác bản đã ghim hoặc bản cấp sẵn.
    /// Lần đầu (không có ghim/cấp sẵn): ghi fingerprint lại (TOFU).
    public static func evaluate(hostCA: String?, pattern: String, caURL: String, managedFingerprint: String?,
                                pins: HostCAPinStore) -> KnownHostsDecision {
        guard HostPattern.isAcceptable(pattern) else {
            return .refuse("Chưa xuất known_hosts: \(pattern.isEmpty ? "CA không cung cấp mẫu host (host_pattern)." : HostPattern.rejectionMessage)")
        }
        guard let ca = hostCA?.trimmingCharacters(in: .whitespacesAndNewlines), !ca.isEmpty else {
            return .refuse("Chưa xuất known_hosts: CA không trả host CA.")
        }
        guard let key = HostCA.parse(ca) else {
            return .refuse("Chưa xuất known_hosts: host CA do CA trả về không phải một khóa công khai ssh hợp lệ.")
        }
        let fp = key.fingerprint
        if let want = managedFingerprint {
            guard want == fp else {
                return .refuse("Host CA (\(fp)) KHÁC fingerprint cấp sẵn của tổ chức (\(want)). Không xuất known_hosts; báo quản trị viên.")
            }
            return .allow(line: "@cert-authority \(pattern) \(HostCA.canonicalLine(key))", fingerprint: fp, firstUse: false)
        }
        if let pinned = pins.pin(forCA: caURL) {
            guard pinned == fp else {
                return .refuse("CẢNH BÁO: host CA của \(caURL) đã ĐỔI (đã ghim \(pinned), nay là \(fp)). Không xuất known_hosts. Chỉ dùng \"Xóa ghim host CA\" trong Cài đặt nếu quản trị viên xác nhận đã đổi CA.")
            }
            return .allow(line: "@cert-authority \(pattern) \(HostCA.canonicalLine(key))", fingerprint: fp, firstUse: false)
        }
        pins.setPin(fp, forCA: caURL)
        return .allow(line: "@cert-authority \(pattern) \(HostCA.canonicalLine(key))", fingerprint: fp, firstUse: true)
    }
}

/// Bộ ba để dùng với app SSH khác (Termius...): khóa tạm, chứng chỉ, known_hosts.
public struct CompatBundle: Equatable, Sendable {
    public let privateKeyPEM: String
    public let certificate: String
    public let knownHosts: String?
    /// Lý do không có known_hosts (nil nếu có).
    public let knownHostsIssue: String?
    public let stem: String

    /// Dòng `@cert-authority <pattern> <host CA>`; nil nếu mẫu không hợp lệ hoặc host CA không phải khóa ssh hợp lệ.
    /// Không ghim: dùng trực tiếp chỉ để test; luồng thật đi qua `KnownHostsDecision.evaluate`.
    public static func knownHostsLine(hostCA: String?, pattern: String) -> String? {
        guard HostPattern.isAcceptable(pattern), let key = HostCA.parse(hostCA) else { return nil }
        return "@cert-authority \(pattern) \(HostCA.canonicalLine(key))"
    }
}

public enum CompatWarning {
    public static let secureEnclaveTitle = "Chế độ tương thích không dùng được với Secure Enclave (dùng terminal nhúng)"
    public static let secureEnclaveBody = "Khóa nằm trong Secure Enclave nên không xuất được sang app SSH khác (Termius...). Hãy dùng terminal nhúng của SSHTrust (nút \"Kết nối\" ở màn chứng chỉ). Muốn dùng chế độ tương thích: chọn \"Quên thiết bị\", tắt \"Ưu tiên Secure Enclave\" rồi đăng ký lại bằng khóa phần mềm."

    public static let title = "Rủi ro khi xuất khóa tạm"
    public static let body = """
    Mỗi lần xuất, app sinh một khóa TẠM riêng (không phải khóa của thiết bị này), xin CA chứng nhận khóa đó và \
    chỉ giữ nó trong bộ nhớ của màn hình này, không lưu vào Keychain. Khóa tạm chỉ hợp lệ tới khi chứng chỉ \
    đi kèm hết hạn (CA giới hạn tối đa 1 giờ).

    Nhưng trong thời hạn đó, bất kỳ ai/ứng dụng nào có cả khóa riêng lẫn chứng chỉ (bảng nhớ tạm, ứng dụng nhận) \
    đều SSH được tới đúng server:account này, vì không còn lớp bảo vệ phần cứng.

    - Chỉ dán vào ứng dụng SSH bạn tin cậy, rồi xóa bản sao sau khi dùng.
    - Khóa riêng chỉ có nút Sao chép (chỉ trên máy này, tự xóa sau 60 giây); không có chia sẻ.
    - CA không cấp server prod cho khóa phần mềm.
    """
}
