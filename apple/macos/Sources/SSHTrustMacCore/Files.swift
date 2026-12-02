import CryptoKit
import Foundation
import SSHTrustKit

/// Ghi file nguyên tử (tệp tạm cùng thư mục rồi rename), quyền được đặt rõ ràng.
///
/// Không dùng `FileManager.createFile(attributes:)`: nó tạo file theo umask (644) rồi mới chmod, nên với khóa riêng
/// (0600) có một khoảnh khắc file đọc được bởi người khác (đã đo được). Ở đây tệp tạm được tạo bằng `open(2)`
/// với mode 0600, `O_EXCL|O_NOFOLLOW` (không ghi đè và không theo symlink), rồi mới `fchmod` theo `mode` và ghi nội dung.
public enum FileIO {
    public static func writeAtomic(_ data: Data, to url: URL, mode: Int16) throws {
        try writeAtomic(data, to: url, mode: mode, makeTempName: { UUID().uuidString })
    }

    /// `makeTempName` chỉ để test (ép tên tệp tạm để kiểm tra symlink); sản xuất luôn dùng UUID ngẫu nhiên.
    static func writeAtomic(_ data: Data, to url: URL, mode: Int16, makeTempName: () -> String) throws {
        let fm = FileManager.default
        let dir = url.deletingLastPathComponent()
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let tmp = dir.appendingPathComponent(url.lastPathComponent + ".tmp-" + makeTempName()).path
        let fd = try openNewTemp(tmp)
        do {
            // fchmod không chịu umask; đặt mode trước khi ghi nội dung.
            if fchmod(fd, mode_t(mode & 0o777)) != 0 { throw posixError(errno) }
            try writeAll(fd, data)
            if fsync(fd) != 0 { throw posixError(errno) }
        } catch {
            close(fd)
            unlink(tmp)
            throw error
        }
        if close(fd) != 0 {
            let e = errno
            unlink(tmp)
            throw posixError(e)
        }
        // rename(2) thay thế đích nguyên tử, không theo symlink ở đích.
        if rename(tmp, url.path) != 0 {
            let e = errno
            unlink(tmp)
            throw posixError(e)
        }
        fsyncDirectory(dir)
    }

    /// Tạo tệp tạm mới (0600). `O_CLOEXEC` (R5-05): fd không được thừa kế sang tiến trình con (CLIRunner, ssh)
    /// chạy song song; `O_EXCL|O_NOFOLLOW`: lỗi nếu tên đã tồn tại (kể cả symlink), không ghi qua file lạ.
    static func openNewTemp(_ path: String) throws -> Int32 {
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw posixError(errno) }
        return fd
    }

    private static func writeAll(_ fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let n = write(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw posixError(errno)
                }
                offset += n
            }
        }
    }

    /// Bền vững hóa mục rename trên đĩa; lỗi bỏ qua (rename đã thành công).
    private static func fsyncDirectory(_ dir: URL) {
        let fd = open(dir.path, O_RDONLY)
        guard fd >= 0 else { return }
        fsync(fd)
        close(fd)
    }

    private static func posixError(_ code: Int32) -> Error {
        POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
    }
}

/// Thư mục trạng thái của app: khóa ssh, chứng chỉ theo server, known_hosts, cache.
/// `~/Library/Application Support/SSHTrust` (0700).
public struct StateDir: Sendable {
    public let url: URL
    /// true khi thư mục là `~/.sshtrust` dùng chung với CLI: khóa do CLI quản lý nên `wipe` không được xóa.
    public let sharedWithCLI: Bool
    public init(url: URL, sharedWithCLI: Bool = false) { self.url = url; self.sharedWithCLI = sharedWithCLI }

    public static func standard() -> StateDir {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return StateDir(url: base.appendingPathComponent("SSHTrust", isDirectory: true))
    }

    /// Mã ổn định của thư mục (SHA-256 của đường dẫn, 8 byte đầu, hex). Dùng để đặt tên mục Keychain riêng cho từng CA:
    /// hai profile không bao giờ dùng chung token hay khóa phần mềm.
    public var scopeID: String {
        SHA256.hash(data: Data(url.standardizedFileURL.path.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    public var keyPath: String { url.appendingPathComponent("id_ecdsa").path }
    /// Thư mục (0700) chứa blob khóa Secure Enclave (`device_se`, vừa là khóa thiết bị vừa là khóa SSH; `id_se` chỉ còn ở bản cũ
    /// và bị xóa khi "Quên thiết bị"). Chỉ có blob mờ, dùng được trên đúng chip này.
    public var seKeysDir: URL { url.appendingPathComponent("se-keys", isDirectory: true) }
    /// Socket của ssh-agent do app phục vụ.
    public var agentSocketPath: String { runDir.appendingPathComponent("agent.sock").path }
    public var knownHostsPath: String { url.appendingPathComponent("known_hosts").path }
    var cacheURL: URL { url.appendingPathComponent("servers.json") }
    var runDir: URL { url.appendingPathComponent("run", isDirectory: true) }

    /// `certs/<server>__<account>-cert.pub`. Tên server không chứa "__" hay '/', nên không thoát khỏi thư mục;
    /// hàm ném lỗi nếu tên không hợp lệ.
    public func certPath(server: String, account: String) throws -> String {
        guard SSHCommand.isValidServerName(server), SSHCommand.isValidAccount(account) else {
            throw SSHCommand.ValidationError(message: MacLocalization.text("mac.files.bad_name"))
        }
        return url.appendingPathComponent("certs/\(server)__\(account)-cert.pub").path
    }

    public func readCert(server: String, account: String) -> SSHCertificate? {
        guard let p = try? certPath(server: server, account: account),
              let s = try? String(contentsOfFile: p, encoding: .utf8) else { return nil }
        return try? SSHCertificate(authorizedKey: s)
    }

    /// Ghi chứng chỉ cho mọi principal dạng `<server>:<account>` hợp lệ mà nó mang (như StoreServerCerts của Go).
    public func storeCert(authorizedKey line: String, cert: SSHCertificate) throws {
        for p in cert.principals {
            let parts = p.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, let path = try? certPath(server: String(parts[0]), account: String(parts[1])) else { continue }
            try FileIO.writeAtomic(Data(line.utf8), to: URL(fileURLWithPath: path), mode: 0o644)
        }
    }

    /// Ghi `@cert-authority <pattern> <host CA>`. Không có mặc định: mẫu và host CA phải hợp lệ (`KnownHostsLine.make`),
    /// nếu không thì ném lỗi và GIỮ file cũ (không ghi `*` thay thế).
    public func writeKnownHosts(hostCA: String?, pattern: String) throws {
        let line = try KnownHostsLine.make(pattern: pattern, hostCA: hostCA)
        do {
            try FileIO.writeAtomic(Data((line + "\n").utf8), to: URL(fileURLWithPath: knownHostsPath), mode: 0o644)
        } catch {
            throw ConnectError(message: MacLocalization.text("mac.files.known_hosts_write", error.localizedDescription))
        }
    }

    /// Mẫu của dòng `@cert-authority` hiện có trong known_hosts; nil nếu không có file hoặc dòng không đúng dạng.
    public func knownHostsPattern() -> String? {
        guard let s = try? String(contentsOfFile: knownHostsPath, encoding: .utf8),
              let first = s.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: true).first else { return nil }
        let f = first.split(separator: " ")
        guard f.count >= 3, f[0] == "@cert-authority" else { return nil }
        return String(f[1])
    }

    public var hasKnownHosts: Bool { FileManager.default.fileExists(atPath: knownHostsPath) }

    /// Ghi khóa riêng OpenSSH (0600) cho `ssh -o IdentityFile`. Khóa gốc nằm trong Keychain.
    public func writeKey(_ pem: String) throws {
        try FileIO.writeAtomic(Data(pem.utf8), to: URL(fileURLWithPath: keyPath), mode: 0o600)
    }

    /// Ghi script Terminal (0700) vào `run/`.
    public func writeScript(_ content: String) throws -> URL {
        let u = runDir.appendingPathComponent("connect-\(UUID().uuidString).command")
        try FileIO.writeAtomic(Data(content.utf8), to: u, mode: 0o700)
        return u
    }

    /// Xóa khóa, chứng chỉ, known_hosts, cache và script (đăng xuất).
    public func wipe() {
        let fm = FileManager.default
        for n in (sharedWithCLI ? [] : ["id_ecdsa"]) + ["known_hosts", "servers.json", "certs", "run"] {
            try? fm.removeItem(at: url.appendingPathComponent(n))
        }
    }

    /// Xóa script mồ côi (Terminal không mở được).
    public func purgeOldScripts(olderThan age: TimeInterval = 3600) {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(at: runDir, includingPropertiesForKeys: [.contentModificationDateKey]) else { return }
        for u in items where u.lastPathComponent.hasPrefix("connect-") && u.pathExtension == "command" {
            let d = (try? u.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
            if Date().timeIntervalSince(d) > age { try? fm.removeItem(at: u) }
        }
    }
}

/// Cache danh sách server (như servers.json của CLI Go): xem được ngay khi mở menu, làm mới nền.
public struct ServerCache: Codable, Equatable, Sendable {
    public var caURL: String
    public var fetchedAt: Date
    public var servers: [MyServer]

    /// Hạn tươi của cache, khớp `CacheTTL` của Go.
    public static let ttl: TimeInterval = 600

    public func isFresh(now: Date = Date(), ttl: TimeInterval = ServerCache.ttl) -> Bool {
        fetchedAt <= now.addingTimeInterval(60) && now.timeIntervalSince(fetchedAt) < ttl
    }
}

public extension StateDir {
    /// Cache của CA khác bị coi như không có (đổi môi trường không hiện server cũ).
    func loadServerCache(caURL: String) -> ServerCache? {
        guard let d = try? Data(contentsOf: cacheURL),
              let c = try? APICoding.makeDecoder().decode(ServerCache.self, from: d) else { return nil }
        if !caURL.isEmpty, !c.caURL.isEmpty, c.caURL != caURL { return nil }
        return c
    }

    func saveServerCache(_ c: ServerCache) throws {
        try FileIO.writeAtomic(try APICoding.makeEncoder().encode(c), to: cacheURL, mode: 0o600)
    }
}
