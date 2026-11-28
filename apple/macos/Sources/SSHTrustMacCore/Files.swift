import Foundation
import SSHTrustKit

/// Ghi file nguyên tử (tệp tạm cùng thư mục rồi rename), quyền được đặt rõ ràng.
public enum FileIO {
    public static func writeAtomic(_ data: Data, to url: URL, mode: Int16) throws {
        let fm = FileManager.default
        let dir = url.deletingLastPathComponent()
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let tmp = dir.appendingPathComponent(url.lastPathComponent + ".tmp-" + UUID().uuidString)
        guard fm.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: Int(mode)]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        do {
            if fm.fileExists(atPath: url.path) { _ = try fm.replaceItemAt(url, withItemAt: tmp) }
            else { try fm.moveItem(at: tmp, to: url) }
        } catch {
            try? fm.removeItem(at: tmp)
            throw error
        }
    }
}

/// Thư mục trạng thái của app: khóa ssh, chứng chỉ theo server, known_hosts, cache.
/// `~/Library/Application Support/SSHTrust` (0700).
public struct StateDir: Sendable {
    public let url: URL
    /// true khi thư mục là `~/.sshtrust` dùng chung với CLI: khóa do CLI quản lý nên `wipe` không được xóa.
    public let sharedWithCLI: Bool
    public init(url: URL, sharedWithCLI: Bool = false) { self.url = url; self.sharedWithCLI = sharedWithCLI }

    /// `~/.sshtrust` (hoặc `SSHTRUST_HOME`), cùng thư mục với CLI Go.
    public static func cliShared() -> StateDir { StateDir(url: CLILocator.stateDirectory(), sharedWithCLI: true) }

    public static func standard() -> StateDir {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return StateDir(url: base.appendingPathComponent("SSHTrust", isDirectory: true))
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
            throw SSHCommand.ValidationError(message: "tên server/account không hợp lệ")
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
            throw ConnectError(message: "Không ghi được known_hosts: \(error.localizedDescription)")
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
