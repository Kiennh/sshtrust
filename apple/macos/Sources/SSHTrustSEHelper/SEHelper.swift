import Foundation
import SSHTrustKit

/// Lõi của binary phụ `sshtrust-se` (CLI Go gọi qua stdin/stdout, không qua shell). Tách khỏi `main.swift`
/// để test được. Giao thức cố định (docs/vi/dev/keys.md mục 2.1):
///
///     sshtrust-se available                              exit 0 nếu có Secure Enclave, ngược lại 1
///     sshtrust-se pubkey --dir D --role device|user      in một dòng authorized_keys, tạo khóa nếu chưa có
///                                                        (hai role dùng CÙNG một khóa `device_se`: in cùng public key)
///     sshtrust-se sign   --dir D --role device|user      stdin = thông điệp thô (<= 1 MiB, không rỗng);
///                                                        stdout = base64(r||s, 64 byte) + "\n"
///                                                        (chỉ ký thông điệp thuộc miền của role, xem `Domain`)
///     sshtrust-se delete --dir D                         xóa cả hai khóa
///
/// Lỗi: stdout rỗng, thông điệp tiếng Việt ở stderr. Mã thoát: 2 = người dùng hủy xác thực, 3 = không có
/// Secure Enclave hoặc thiếu sinh trắc học, 1 = lỗi khác. Không tham số nào chạy lệnh hay mở đường dẫn
/// ngoài `--dir`; không bao giờ in dữ liệu nhạy cảm (chỉ khóa công khai và chữ ký).
public enum SEHelper {
    public static let maxInput = 1 << 20

    /// Miền thông điệp được ký theo role, để một tiến trình lạ không dùng helper làm "máy ký tùy ý".
    /// Hai role dùng cùng một khóa (`device_se`, vì CA chỉ ưu đãi phần cứng cho chứng chỉ trên chính khóa thiết bị),
    /// nên miền thông điệp là thứ duy nhất phân biệt chúng và hai miền không giao nhau:
    /// - device: chỉ `EnrollMessage` / `SignMessage` (tiền tố của `internal/api/types.go`).
    /// - user: chỉ yêu cầu userauth `publickey` cho một chứng chỉ ecdsa-sha2-nistp256 của chính khóa này
    ///   (cùng hàm kiểm `UserAuthRequest` với ssh-agent của app).
    /// Ngoài miền thì từ chối trước khi chạm vào Secure Enclave.
    public enum Domain: Equatable {
        case enroll, certificate, userAuth(certificatePoint: Data)

        /// Lời giải thích hiện trong hộp xác thực.
        public var reason: String {
            switch self {
            case .enroll: return SEMessages.text("se.reason.enroll")
            case .certificate: return SEMessages.text("se.reason.certificate")
            case .userAuth: return SEMessages.text("se.reason.user_auth")
            }
        }

        public static func classify(_ message: Data, role: Role) -> Domain? {
            switch role {
            case .device:
                if message.starts(with: Data("\(PoP.enrollPrefix)\n".utf8)) { return .enroll }
                if message.starts(with: Data("\(PoP.signPrefix)\n".utf8)) { return .certificate }
                return nil
            case .user:
                guard let p = UserAuthRequest.parse(message), p.algorithm == UserAuthRequest.certAlgorithm,
                      let cert = try? SSHCertificate(blob: p.blob), cert.kind == .user, cert.keyType == p.algorithm,
                      let point = cert.ecdsaPoint else { return nil }
                return .userAuth(certificatePoint: point)
            }
        }
    }

    public struct Result: Equatable, Sendable {
        public var exit: Int32
        public var stdout: Data
        public var stderr: String
        static func ok(_ s: String = "") -> Result { Result(exit: 0, stdout: Data(s.utf8), stderr: "") }
        static func fail(_ code: Int32, _ msg: String) -> Result { Result(exit: code, stdout: Data(), stderr: msg + "\n") }
    }

    public enum ExitCode {
        public static let other: Int32 = 1
        public static let cancelled: Int32 = 2
        public static let noSecureEnclave: Int32 = 3
    }

    struct Command {
        enum Kind { case available, pubkey, sign, delete }
        var kind: Kind
        var dir: URL?
        var role: Role?
    }

    public enum Role: String { case device, user }

    static var usage: String { SEMessages.text("se.usage") }

    /// Phân tích tham số chặt: không tham số lạ, không lặp, `--dir` phải là đường dẫn tuyệt đối.
    struct UsageError: Error { let message: String }

    static func parse(_ args: [String]) -> Swift.Result<Command, UsageError> {
        guard let sub = args.first else { return .failure(UsageError(message: usage)) }
        let kind: Command.Kind
        var need: Set<String>
        switch sub {
        case "available": kind = .available; need = []
        case "pubkey": kind = .pubkey; need = ["--dir", "--role"]
        case "sign": kind = .sign; need = ["--dir", "--role"]
        case "delete": kind = .delete; need = ["--dir"]
        default: return .failure(UsageError(message: SEMessages.text("se.bad_command", sub.debugDescription, usage)))
        }
        var cmd = Command(kind: kind, dir: nil, role: nil)
        var i = 1
        var seen = Set<String>()
        while i < args.count {
            let flag = args[i]
            guard need.contains(flag), !seen.contains(flag), i + 1 < args.count else {
                return .failure(UsageError(message: SEMessages.text("se.bad_flag", flag.debugDescription, usage)))
            }
            let v = args[i + 1]
            seen.insert(flag)
            switch flag {
            case "--dir":
                guard v.hasPrefix("/"), !v.contains("\0"), v.utf8.count < 1024 else {
                    return .failure(UsageError(message: SEMessages.text("se.dir_absolute")))
                }
                cmd.dir = URL(fileURLWithPath: v, isDirectory: true).standardizedFileURL
            default:
                guard let r = Role(rawValue: v) else { return .failure(UsageError(message: SEMessages.text("se.role"))) }
                cmd.role = r
            }
            i += 2
        }
        if seen != need { return .failure(UsageError(message: SEMessages.text("se.missing_arg", usage))) }
        return .success(cmd)
    }

    static func exitCode(for e: SecureEnclaveError) -> Int32 {
        switch e {
        case .userCancelled: return ExitCode.cancelled
        case .unavailable, .biometryUnavailable, .creationFailed: return ExitCode.noSecureEnclave
        default: return ExitCode.other
        }
    }

    /// Chính sách điều kiện ký cho khóa MỚI. Bản release: luôn là `.macOSDefault()`. Bản DEBUG cho phép
    /// `SSHTRUST_SE_POLICY=none` để test tự động không cần chạm cảm biến; mã này không được biên dịch vào release.
    public static func accessPolicy(environment: [String: String]) -> SecureEnclaveAccessPolicy {
        #if DEBUG
        if environment["SSHTRUST_SE_POLICY"] == "none" { return .none }
        #endif
        return .macOSDefault()
    }

    /// - Parameters:
    ///   - readInput: đọc stdin, trả tối đa `maxInput + 1` byte (để phát hiện quá giới hạn).
    ///   - makeStore: dựng kho khóa từ thư mục `--dir` và lời giải thích cho hộp xác thực (chỉ khi ký).
    public static func run(args: [String],
                           secureEnclaveAvailable: Bool,
                           readInput: () throws -> Data,
                           makeStore: (URL, SecureEnclaveKeyStore.AuthenticationReasons) -> any KeyStore) async -> Result {
        let cmd: Command
        switch parse(args) {
        case .failure(let m): return .fail(ExitCode.other, m.message)
        case .success(let c): cmd = c
        }
        if cmd.kind == .available {
            return secureEnclaveAvailable ? .ok() : .fail(ExitCode.other, message(for: .unavailable))
        }
        var reasons = SecureEnclaveKeyStore.AuthenticationReasons()
        var domain: Domain?
        var signMessage = Data()
        if cmd.kind == .sign {
            // Đọc và kiểm miền TRƯỚC khi dựng kho khóa: thông điệp ngoài miền không bao giờ tới Secure Enclave.
            do { signMessage = try readInput() } catch { return .fail(ExitCode.other, SEMessages.text("se.stdin_unreadable")) }
            guard !signMessage.isEmpty else { return .fail(ExitCode.other, SEMessages.text("se.stdin_empty")) }
            guard signMessage.count <= maxInput else { return .fail(ExitCode.other, SEMessages.text("se.stdin_too_large")) }
            guard let d = Domain.classify(signMessage, role: cmd.role!) else {
                return .fail(ExitCode.other, cmd.role == .device
                    ? SEMessages.text("se.refuse_device")
                    : SEMessages.text("se.refuse_user"))
            }
            domain = d
            if cmd.role == .device { reasons.device = d.reason } else { reasons.user = d.reason }
        }
        let store = makeStore(cmd.dir!, reasons)
        do {
            switch cmd.kind {
            case .available: return .ok()
            case .delete:
                try store.deleteAll()
                return .ok()
            case .pubkey:
                let key = cmd.role == .device ? try store.deviceKey() : try store.userKey()
                return .ok(key.publicKey.authorizedKey)
            case .sign:
                let key = cmd.role == .device ? try store.deviceKey() : try store.userKey()
                if case .userAuth(let point)? = domain, point != key.publicKey.x963 {
                    return .fail(ExitCode.other, SEMessages.text("se.cert_not_device_key"))
                }
                let rs = try await key.sign(signMessage)
                guard rs.count == 64 else { return .fail(ExitCode.other, SEMessages.text("se.signature_length")) }
                return .ok(rs.base64EncodedString() + "\n")
            }
        } catch let e as SecureEnclaveError {
            return .fail(exitCode(for: e), message(for: e))
        } catch let e as FileStorageError {
            return .fail(ExitCode.other, message(for: e))
        } catch {
            // Không in `error` thô: có thể chứa đường dẫn hoặc chi tiết nội bộ.
            return .fail(ExitCode.other, SEMessages.text("se.error_unknown"))
        }
    }

    /// Text for a Secure Enclave error, from the helper's own table (see SEMessages): no Kit catalog is loaded.
    /// Detail text comes from the OS and is cleaned like every untrusted value.
    static func message(for e: SecureEnclaveError) -> String {
        switch e {
        case .unavailable: return SEMessages.text("error.secure_enclave.unavailable")
        case .userCancelled: return SEMessages.text("error.secure_enclave.user_cancelled")
        case .authenticationFailed: return SEMessages.text("error.secure_enclave.authentication_failed")
        case .biometryUnavailable: return SEMessages.text("error.secure_enclave.biometry_unavailable")
        case .missingEntitlement: return SEMessages.text("error.secure_enclave.missing_entitlement")
        case .keyInvalidated: return SEMessages.text("error.secure_enclave.key_invalidated")
        case .creationFailed(let d): return SEMessages.text("error.secure_enclave.creation_failed", SafeText.clean(d))
        case .keychain(let status): return SEMessages.text("error.secure_enclave.keychain", status)
        case .storage(let d): return SEMessages.text("error.secure_enclave.storage", SafeText.clean(d))
        case .other(let d): return SEMessages.text("error.secure_enclave.other", SafeText.clean(d))
        case .foreignKey: return SEMessages.text("se.foreign_key")
        }
    }

    /// Text for a storage error. The errno is shown, the file path and the operation name are not (they are
    /// diagnostics of the local file layout).
    static func message(for e: FileStorageError) -> String {
        switch e {
        case .io(_, let errno): return SEMessages.text("se.error_storage_io", errno)
        case .invalidAccount, .unsafeDirectory: return SEMessages.text("se.error_storage")
        }
    }

    /// Đọc stdin tới `maxInput + 1` byte rồi dừng.
    public static func readStandardInput() throws -> Data {
        var out = Data()
        let h = FileHandle.standardInput
        while out.count <= maxInput {
            guard let chunk = try h.read(upToCount: min(65536, maxInput + 1 - out.count)), !chunk.isEmpty else { break }
            out.append(chunk)
        }
        return out
    }
}
