import CryptoKit
import Foundation
import NIOSSH
import SSHTrustKit

/// Loại khóa riêng người dùng dùng cho máy chủ ngoài (không phải khóa của thiết bị do CA chứng nhận).
public enum ExternalKeyType: String, Codable, CaseIterable, Identifiable, Sendable {
    case ed25519
    case p256
    case p384
    case p521

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .ed25519: return "Ed25519"
        case .p256: return "ECDSA P-256"
        case .p384: return "ECDSA P-384"
        case .p521: return "ECDSA P-521"
        }
    }
}

public enum ExternalKeyError: Error, Equatable, LocalizedError {
    case notOpenSSHFormat
    /// Khóa được mã hóa bằng passphrase.
    case encrypted
    case unsupportedType(String)
    case malformed(String)

    public var errorDescription: String? {
        switch self {
        case .notOpenSSHFormat:
            return "Không phải khóa riêng định dạng OpenSSH (-----BEGIN OPENSSH PRIVATE KEY-----). Khóa PEM kiểu cũ (RSA/EC PRIVATE KEY) chưa hỗ trợ; chuyển bằng: ssh-keygen -p -m RFC4716 -f <khóa> hoặc tạo khóa Ed25519 mới trong app."
        case .encrypted:
            return "Khóa có passphrase (mã hóa) chưa được hỗ trợ. Tạo khóa mới trong app, hoặc bỏ passphrase bằng: ssh-keygen -p -N \"\" -f <khóa> (trên bản sao của khóa)."
        case .unsupportedType(let t):
            return "Loại khóa \(t) chưa được hỗ trợ. Dùng Ed25519 hoặc ECDSA (P-256/P-384/P-521); khóa RSA chưa hỗ trợ."
        case .malformed(let m):
            return "Khóa riêng không hợp lệ: \(m)."
        }
    }
}

/// Khóa riêng của người dùng (phần mềm, CryptoKit). Chỉ ở bộ nhớ khi đang dùng; lưu trữ bền ở Keychain qua
/// `StoredKey` (do app quản lý). Không có `description` chứa dữ liệu khóa.
public enum ExternalPrivateKey: @unchecked Sendable {
    case ed25519(Curve25519.Signing.PrivateKey)
    case p256(P256.Signing.PrivateKey)
    case p384(P384.Signing.PrivateKey)
    case p521(P521.Signing.PrivateKey)

    public static func generate(_ type: ExternalKeyType) -> ExternalPrivateKey {
        switch type {
        case .ed25519: return .ed25519(Curve25519.Signing.PrivateKey())
        case .p256: return .p256(P256.Signing.PrivateKey())
        case .p384: return .p384(P384.Signing.PrivateKey())
        case .p521: return .p521(P521.Signing.PrivateKey())
        }
    }

    public var type: ExternalKeyType {
        switch self {
        case .ed25519: return .ed25519
        case .p256: return .p256
        case .p384: return .p384
        case .p521: return .p521
        }
    }

    /// Dạng NIOSSH để ký đăng nhập.
    var nio: NIOSSHPrivateKey {
        switch self {
        case .ed25519(let k): return NIOSSHPrivateKey(ed25519Key: k)
        case .p256(let k): return NIOSSHPrivateKey(p256Key: k)
        case .p384(let k): return NIOSSHPrivateKey(p384Key: k)
        case .p521(let k): return NIOSSHPrivateKey(p521Key: k)
        }
    }

    /// Dòng authorized_keys công khai, không comment: `ssh-ed25519 AAAA...`.
    public var publicKeyLine: String { String(openSSHPublicKey: nio.publicKey) }

    /// `SHA256:<base64 không đệm>` như `ssh-keygen -l`.
    public var fingerprint: String { SSHFingerprint.sha256(ofPublicKeyLine: publicKeyLine) ?? "" }

    /// Byte thô của khóa riêng (scalar 32/32/48/66 byte, Ed25519: seed 32 byte) để lưu Keychain. Cẩn thận khi dùng.
    public var rawRepresentation: Data {
        switch self {
        case .ed25519(let k): return k.rawRepresentation
        case .p256(let k): return k.rawRepresentation
        case .p384(let k): return k.rawRepresentation
        case .p521(let k): return k.rawRepresentation
        }
    }

    public init(type: ExternalKeyType, raw: Data) throws {
        do {
            switch type {
            case .ed25519: self = .ed25519(try Curve25519.Signing.PrivateKey(rawRepresentation: raw))
            case .p256: self = .p256(try P256.Signing.PrivateKey(rawRepresentation: raw))
            case .p384: self = .p384(try P384.Signing.PrivateKey(rawRepresentation: raw))
            case .p521: self = .p521(try P521.Signing.PrivateKey(rawRepresentation: raw))
            }
        } catch { throw ExternalKeyError.malformed("dữ liệu khóa hỏng") }
    }

    /// Đọc khóa riêng OpenSSH không mã hóa (`openssh-key-v1`).
    public static func parseOpenSSH(_ text: String) throws -> ExternalPrivateKey {
        try OpenSSHKeyParser.parse(text)
    }
}

/// Dấu vân tay khóa công khai.
public enum SSHFingerprint {
    /// `SHA256:...` của blob trong một dòng `<type> <base64> [comment]`.
    public static func sha256(ofPublicKeyLine line: String) -> String? {
        let f = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard f.count >= 2, let blob = Data(base64Encoded: String(f[1])) else { return nil }
        return sha256(ofBlob: blob)
    }

    public static func sha256(ofBlob blob: Data) -> String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }
}

/// Phân tích `-----BEGIN OPENSSH PRIVATE KEY-----` (PROTOCOL.key), chỉ khóa không mã hóa:
/// ssh-ed25519, ecdsa-sha2-nistp256/384/521. Kiểm tra: một khóa, hai số kiểm tra khớp, khóa công khai khớp khóa riêng.
enum OpenSSHKeyParser {
    static let begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
    static let end = "-----END OPENSSH PRIVATE KEY-----"
    static let magic = Array("openssh-key-v1\0".utf8)
    static let maxSize = 16 * 1024

    static func parse(_ text: String) throws -> ExternalPrivateKey {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix(begin), t.hasSuffix(end) else { throw ExternalKeyError.notOpenSSHFormat }
        let b64 = t.dropFirst(begin.count).dropLast(end.count).filter { !$0.isWhitespace }
        guard b64.count <= maxSize * 2, let blob = Data(base64Encoded: String(b64)), blob.count <= maxSize else {
            throw ExternalKeyError.malformed("base64 sai hoặc quá lớn")
        }
        var r = SSHReader(blob)
        do {
            guard blob.count > magic.count, Array(blob.prefix(magic.count)) == magic else { throw ExternalKeyError.notOpenSSHFormat }
            r = SSHReader(blob.dropFirst(magic.count))
            let cipher = try r.utf8String()
            let kdf = try r.utf8String()
            _ = try r.string() // kdf options
            guard cipher == "none", kdf == "none" else { throw ExternalKeyError.encrypted }
            let count = try r.uint32()
            guard count == 1 else { throw ExternalKeyError.malformed("chứa \(count) khóa; chỉ nhận đúng một khóa") }
            let pubBlob = try r.string()
            let privSection = try r.string()
            guard r.isAtEnd else { throw ExternalKeyError.malformed("dữ liệu thừa") }

            var p = SSHReader(privSection)
            let c1 = try p.uint32(), c2 = try p.uint32()
            guard c1 == c2 else { throw ExternalKeyError.malformed("số kiểm tra không khớp (khóa hỏng hoặc có passphrase)") }
            let type = try p.utf8String()
            let key: ExternalPrivateKey
            switch type {
            case "ssh-ed25519":
                let pub = try p.string()
                let priv = try p.string() // seed(32) || pub(32)
                guard priv.count == 64, priv.suffix(32) == pub else { throw ExternalKeyError.malformed("Ed25519 không khớp") }
                key = try ExternalPrivateKey(type: .ed25519, raw: Data(priv.prefix(32)))
            case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
                let curve = try p.utf8String()
                let q = try p.string()
                let d = try p.mpintBytes()
                let (kt, size): (ExternalKeyType, Int) = type.hasSuffix("256") ? (.p256, 32) : type.hasSuffix("384") ? (.p384, 48) : (.p521, 66)
                guard curve == "nistp\(size == 32 ? 256 : size == 48 ? 384 : 521)" else { throw ExternalKeyError.malformed("đường cong không khớp") }
                guard d.count <= size else { throw ExternalKeyError.malformed("scalar quá dài") }
                let padded = Data(repeating: 0, count: size - d.count) + d
                key = try ExternalPrivateKey(type: kt, raw: padded)
                _ = q
            default:
                throw ExternalKeyError.unsupportedType(type)
            }
            // Khóa công khai khai báo phải đúng là khóa suy ra từ khóa riêng.
            guard SSHFingerprint.sha256(ofPublicKeyLine: key.publicKeyLine) == SSHFingerprint.sha256(ofBlob: pubBlob) else {
                throw ExternalKeyError.malformed("khóa công khai không khớp khóa riêng")
            }
            return key
        } catch let e as ExternalKeyError { throw e }
        catch { throw ExternalKeyError.malformed("cấu trúc sai") }
    }
}

extension SSHReader {
    /// Đọc `mpint` (SSH) thành byte không dấu, bỏ số 0 đứng đầu.
    mutating func mpintBytes() throws -> Data {
        var d = try string()
        while d.first == 0 { d = d.dropFirst() }
        return Data(d)
    }
}
