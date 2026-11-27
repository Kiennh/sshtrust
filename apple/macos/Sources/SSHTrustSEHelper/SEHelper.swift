import Foundation
import SSHTrustKit

/// Lõi của binary phụ `sshtrust-se` (CLI Go gọi qua stdin/stdout, không qua shell). Tách khỏi `main.swift`
/// để test được. Giao thức cố định (docs/keys.md mục 2.1):
///
///     sshtrust-se available                              exit 0 nếu có Secure Enclave, ngược lại 1
///     sshtrust-se pubkey --dir D --role device|user      in một dòng authorized_keys, tạo khóa nếu chưa có
///     sshtrust-se sign   --dir D --role device|user      stdin = thông điệp thô (<= 1 MiB, không rỗng);
///                                                        stdout = base64(r||s, 64 byte) + "\n"
///     sshtrust-se delete --dir D                         xóa cả hai khóa
///
/// Lỗi: stdout rỗng, thông điệp tiếng Việt ở stderr. Mã thoát: 2 = người dùng hủy xác thực, 3 = không có
/// Secure Enclave hoặc thiếu sinh trắc học, 1 = lỗi khác. Không tham số nào chạy lệnh hay mở đường dẫn
/// ngoài `--dir`; không bao giờ in dữ liệu nhạy cảm (chỉ khóa công khai và chữ ký).
public enum SEHelper {
    public static let maxInput = 1 << 20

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

    static let usage = "Cách dùng: sshtrust-se available | pubkey --dir D --role device|user | sign --dir D --role device|user | delete --dir D"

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
        default: return .failure(UsageError(message: "Lệnh không hợp lệ: \(sub.debugDescription). \(usage)"))
        }
        var cmd = Command(kind: kind, dir: nil, role: nil)
        var i = 1
        var seen = Set<String>()
        while i < args.count {
            let flag = args[i]
            guard need.contains(flag), !seen.contains(flag), i + 1 < args.count else {
                return .failure(UsageError(message: "Tham số không hợp lệ hoặc thiếu giá trị: \(flag.debugDescription). \(usage)"))
            }
            let v = args[i + 1]
            seen.insert(flag)
            switch flag {
            case "--dir":
                guard v.hasPrefix("/"), !v.contains("\0"), v.utf8.count < 1024 else {
                    return .failure(UsageError(message: "--dir phải là đường dẫn tuyệt đối."))
                }
                cmd.dir = URL(fileURLWithPath: v, isDirectory: true).standardizedFileURL
            default:
                guard let r = Role(rawValue: v) else { return .failure(UsageError(message: "--role phải là device hoặc user.")) }
                cmd.role = r
            }
            i += 2
        }
        if seen != need { return .failure(UsageError(message: "Thiếu tham số bắt buộc. \(usage)")) }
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
    ///   - makeStore: dựng kho khóa từ thư mục `--dir`.
    public static func run(args: [String],
                           secureEnclaveAvailable: Bool,
                           readInput: () throws -> Data,
                           makeStore: (URL) -> any KeyStore) async -> Result {
        let cmd: Command
        switch parse(args) {
        case .failure(let m): return .fail(ExitCode.other, m.message)
        case .success(let c): cmd = c
        }
        if cmd.kind == .available {
            return secureEnclaveAvailable ? .ok() : .fail(ExitCode.other, SecureEnclaveError.unavailable.errorDescription ?? "")
        }
        let store = makeStore(cmd.dir!)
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
                let msg = try readInput()
                guard !msg.isEmpty else { return .fail(ExitCode.other, "Thông điệp cần ký (stdin) đang rỗng.") }
                guard msg.count <= maxInput else { return .fail(ExitCode.other, "Thông điệp cần ký quá lớn (tối đa 1 MiB).") }
                let key = cmd.role == .device ? try store.deviceKey() : try store.userKey()
                let rs = try await key.sign(msg)
                guard rs.count == 64 else { return .fail(ExitCode.other, "Chữ ký có độ dài bất thường.") }
                return .ok(rs.base64EncodedString() + "\n")
            }
        } catch let e as SecureEnclaveError {
            return .fail(exitCode(for: e), e.errorDescription ?? "Lỗi Secure Enclave.")
        } catch let e as FileStorageError {
            return .fail(ExitCode.other, e.errorDescription ?? "Lỗi lưu khóa.")
        } catch {
            // Không in `error` thô: có thể chứa đường dẫn hoặc chi tiết nội bộ.
            return .fail(ExitCode.other, "Lỗi không xác định khi thao tác với khóa.")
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
