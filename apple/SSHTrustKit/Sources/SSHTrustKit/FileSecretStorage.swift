import Darwin
import Foundation

/// Errors of `FileSecretStorage`. Messages are localized and never contain stored data.
public enum FileStorageError: Error, LocalizedError, Equatable {
    case invalidAccount(String)
    case unsafeDirectory(String)
    case io(op: String, errno: Int32)

    public var errorDescription: String? {
        switch self {
        case .invalidAccount(let a):
            return SSHTrustLocalization.text("storage.invalid_account", SSHTrustLocalization.value(a.debugDescription))
        case .unsafeDirectory(let why):
            return SSHTrustLocalization.text("storage.unsafe_directory", SSHTrustLocalization.value(why))
        case .io(let op, let e):
            return SSHTrustLocalization.text("storage.io", SSHTrustLocalization.value(op), Int32(e), SSHTrustLocalization.value(String(cString: strerror(e))))
        }
    }
}

/// Lưu mỗi mục thành một file trong một thư mục riêng (0700), file 0600, ghi nguyên tử (file tạm cùng
/// thư mục rồi `rename`). `account` là tên file; `service` bị bỏ qua vì thư mục đã là phạm vi.
///
/// Dùng cho blob Secure Enclave trên macOS: blob là dữ liệu mờ chỉ dùng được trên đúng chip này, nhưng vẫn
/// giữ quyền chặt. Không dùng Keychain vì chữ ký ad-hoc đổi mỗi lần build nên Keychain hỏi lại quyền và
/// mất blob là mất khóa (xem docs/vi/dev/keys.md mục 2.1).
public struct FileSecretStorage: SecretStorage {
    public let directory: URL

    public init(directory: URL) { self.directory = directory }

    /// `account` phải là một tên file đơn: không rỗng, không `/`, không NUL, không chứa `..`, không bắt đầu
    /// bằng `.` (tránh file ẩn và trùng với file tạm).
    static func validate(account: String) throws {
        guard !account.isEmpty, account.utf8.count <= 128,
              !account.contains("/"), !account.contains("\0"), !account.contains(".."),
              !account.hasPrefix(".") else {
            throw FileStorageError.invalidAccount(account)
        }
    }

    private func path(_ account: String) throws -> String {
        try Self.validate(account: account)
        return directory.appendingPathComponent(account, isDirectory: false).path
    }

    /// Tạo thư mục 0700 nếu chưa có; nếu đã có thì phải là thư mục thật (không phải symlink) của đúng user,
    /// và được siết về 0700.
    private func ensureDirectory() throws {
        let p = directory.path
        var st = stat()
        if lstat(p, &st) != 0 {
            guard errno == ENOENT else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.check_directory"), errno: errno) }
            do {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
            } catch { throw FileStorageError.unsafeDirectory(SSHTrustLocalization.text("storage.reason.create_failed")) }
            guard lstat(p, &st) == 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.check_directory"), errno: errno) }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw FileStorageError.unsafeDirectory(SSHTrustLocalization.text("storage.reason.not_directory"))
        }
        guard st.st_uid == getuid() else { throw FileStorageError.unsafeDirectory(SSHTrustLocalization.text("storage.reason.other_owner")) }
        if (st.st_mode & 0o777) != 0o700 {
            guard chmod(p, 0o700) == 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.tighten_directory"), errno: errno) }
        }
    }

    public func read(service: String, account: String) throws -> Data? {
        let p = try path(account)
        let fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.open_file"), errno: errno)
        }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.read_attributes"), errno: errno) }
        guard (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= 1 << 20 else {
            throw FileStorageError.unsafeDirectory(SSHTrustLocalization.text("storage.reason.not_regular"))
        }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = buf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n < 0 {
                if errno == EINTR { continue }
                throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.read_file"), errno: errno)
            }
            if n == 0 { break }
            out.append(contentsOf: buf[0..<n])
        }
        return out
    }

    public func write(_ data: Data, service: String, account: String) throws {
        let final = try path(account)
        try ensureDirectory()
        let tmp = directory.appendingPathComponent(".tmp-" + UUID().uuidString).path
        // O_EXCL: không ghi đè hay đi theo symlink đặt sẵn.
        let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.create_temp"), errno: errno) }
        var ok = false
        defer { if !ok { unlink(tmp) } }
        do {
            try data.withUnsafeBytes { raw in
                var off = 0
                while off < raw.count {
                    let n = Darwin.write(fd, raw.baseAddress! + off, raw.count - off)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw FileStorageError.io(op: "ghi file", errno: errno)
                    }
                    off += n
                }
            }
            guard fchmod(fd, 0o600) == 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.set_permissions"), errno: errno) }
            guard fsync(fd) == 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.sync_file"), errno: errno) }
        } catch { close(fd); throw error }
        guard close(fd) == 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.close_file"), errno: errno) }
        guard rename(tmp, final) == 0 else { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.rename_file"), errno: errno) }
        ok = true
    }

    public func delete(service: String, account: String) throws {
        let p = try path(account)
        if unlink(p) != 0 && errno != ENOENT { throw FileStorageError.io(op: SSHTrustLocalization.text("storage.op.delete_file"), errno: errno) }
    }
}
