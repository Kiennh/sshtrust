import Foundation
import SSHTrustKit
#if canImport(AppKit)
import AppKit
#endif

public protocol TerminalLauncher: Sendable {
    /// Mở file `.command` trong Terminal.app.
    func open(script: URL) async throws
}

#if canImport(AppKit)
public struct TerminalAppLauncher: TerminalLauncher {
    public init() {}
    public func open(script: URL) async throws {
        guard let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") else {
            throw SSHCommand.ValidationError(message: "không tìm thấy Terminal.app")
        }
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.activates = true
        _ = try await NSWorkspace.shared.open([script], withApplicationAt: app, configuration: cfg)
    }
}
#endif

/// Lỗi khi chuẩn bị kết nối (thông điệp tiếng Việt).
public struct ConnectError: Error, LocalizedError, Equatable {
    public let message: String
    public init(message: String) { self.message = message }
    public var errorDescription: String? { message }
}

/// Kết quả chuẩn bị: lệnh ssh và việc có phải xin chứng chỉ mới không.
public struct ConnectPlan: Equatable, Sendable {
    public let principal: String
    public let args: [String]
    public let issuedNewCert: Bool
    public let certExpiry: Date?
}

/// Luồng "bấm server:account -> có chứng chỉ -> mở Terminal chạy ssh", bám `connect`/`ensureCert` của CLI Go:
/// dùng lại chứng chỉ còn >= 3 phút cho đúng khóa + principal, nếu không thì xin CA đúng principal
/// `<server>:<account>`.
///
/// Khóa phần mềm: khóa riêng được ghi (0600) vào thư mục trạng thái và truyền bằng `IdentityFile` với
/// `IdentitiesOnly=yes`; không dùng ssh-agent/ssh-add.
/// Khóa Secure Enclave: không xuất khóa riêng, không ghi `id_ecdsa`. Chứng chỉ được đăng ký vào ssh-agent của
/// app (`SSHAgentServer`), ssh trỏ vào socket đó bằng `IdentityAgent` và chọn danh tính bằng chính file chứng chỉ.
public struct Connector: Sendable {
    public let backend: Backend
    public let dir: StateDir
    public let hostPattern: String
    public let now: @Sendable () -> Date
    /// Agent của app; chỉ cần với khóa Secure Enclave.
    public let agent: AgentService?

    /// `hostPattern`: mẫu host CA công bố (`host_pattern` của `/v1/client-config`). Không có mặc định `*`:
    /// mẫu rỗng hoặc quá rộng thì `prepare` từ chối trước khi gọi CA.
    public init(backend: Backend, dir: StateDir, hostPattern: String, agent: AgentService? = nil,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.backend = backend; self.dir = dir; self.hostPattern = hostPattern; self.agent = agent; self.now = now
    }

    /// Chọn account: yêu cầu tường minh, hoặc account duy nhất. Nhiều account mà chưa chọn thì UI phải hỏi.
    public func resolveAccount(server: MyServer, want: String) throws -> MyAccount {
        do {
            return try ServerLogic.pickAccount(server, want: want, now: now())
        } catch ServerLogic.PickError.noAccess(let s) {
            throw ConnectError(message: "Bạn không còn quyền nào trên \(SSHCommand.clean(s)) (grant đã hết hạn?). Hãy làm mới danh sách server.")
        } catch ServerLogic.PickError.noSuchAccount(let s, let a, let avail) {
            throw ConnectError(message: "Bạn không có quyền dùng account \(SSHCommand.clean(a)) trên \(SSHCommand.clean(s)) (có: \(SSHCommand.clean(avail.joined(separator: ", ")))).")
        } catch ServerLogic.PickError.needAccountChoice {
            throw ConnectError(message: "Server có nhiều account, hãy chọn một account.")
        }
    }

    public func prepare(server: MyServer, account want: String, deviceID: String) async throws -> ConnectPlan {
        do { try SSHCommand.validate(server) } catch {
            throw ConnectError(message: "CA trả dữ liệu server không an toàn, từ chối kết nối: \(error.localizedDescription)")
        }
        // Trước mọi lời gọi mạng: không có mẫu host đủ cụ thể thì không xác minh được host key, không kết nối.
        guard HostPatternRules.isAcceptable(hostPattern) else {
            throw ConnectError(message: HostPatternRules.refusal(for: hostPattern))
        }
        let acc = try resolveAccount(server: server, want: want)
        let principal = SSHCommand.principal(server: server.name, account: acc.account)
        let certPath = try dir.certPath(server: server.name, account: acc.account)
        let pub = try backend.userPublicKey()

        var issued = false
        var cert = dir.readCert(server: server.name, account: acc.account)
        // Dùng lại chứng chỉ chỉ khi known_hosts đã ghi đúng mẫu hiện tại (file cũ ghi `*` thì xin lại và ghi đè).
        let reusable = cert?.covers(key: pub, principal: principal, now: now(), minLeft: SSHCommand.minCertLife) == true
            && dir.knownHostsPattern() == hostPattern
        if !reusable {
            guard !deviceID.isEmpty else { throw ConnectError(message: "Thiết bị chưa đăng ký.") }
            let r = try await backend.sign(deviceID: deviceID, principal: principal)
            guard r.cert.principals.contains(principal) else {
                throw ConnectError(message: "CA không cấp principal \(principal) (chỉ cấp: \(SSHCommand.clean(r.cert.principals.joined(separator: ", ")))). Quyền có thể vừa thay đổi, hoặc server prod không cấp cho khóa phần mềm.")
            }
            // Ghi known_hosts TRƯỚC khi lưu chứng chỉ: host CA lỗi thì không để lại chứng chỉ dùng được.
            try dir.writeKnownHosts(hostCA: r.hostCA, pattern: hostPattern)
            do {
                try dir.storeCert(authorizedKey: r.authorizedKey, cert: r.cert)
            } catch {
                throw ConnectError(message: "Không lưu được chứng chỉ: \(error.localizedDescription)")
            }
            cert = r.cert
            issued = true
        }

        let knownHosts = dir.hasKnownHosts ? dir.knownHostsPath : nil
        if backend.keyProtection == .secureEnclave {
            // Khóa trong chip: không xuất PEM. Đăng ký chứng chỉ vào agent rồi để ssh hỏi agent (hộp Touch ID hiện lúc ký).
            guard let agent else {
                throw ConnectError(message: "Khóa Secure Enclave cần ssh-agent của app nhưng agent chưa sẵn sàng. Khởi động lại app.")
            }
            guard let cert else { throw ConnectError(message: "Không có chứng chỉ để nạp vào agent.") }
            do {
                try agent.ensureRunning()
                try agent.register(certificate: cert)
            } catch {
                throw ConnectError(message: "Không chuẩn bị được ssh-agent cho khóa Secure Enclave: \(error.localizedDescription)")
            }
            let args = try SSHCommand.args(.init(server: server, account: acc.account, keyPath: dir.keyPath, certPath: certPath,
                                                 knownHosts: knownHosts, agentSocket: agent.socketPath))
            return ConnectPlan(principal: principal, args: args, issuedNewCert: issued, certExpiry: cert.expiry)
        }

        guard let pem = try backend.userKeyPEM() else {
            throw ConnectError(message: "Khóa nằm trong phần cứng nhưng không có ssh-agent để ký.")
        }
        try dir.writeKey(pem)
        let args = try SSHCommand.args(.init(server: server, account: acc.account, keyPath: dir.keyPath, certPath: certPath,
                                             knownHosts: knownHosts))
        return ConnectPlan(principal: principal, args: args, issuedNewCert: issued, certExpiry: cert?.expiry)
    }

    /// Chuẩn bị rồi mở Terminal.
    public func connect(server: MyServer, account: String, deviceID: String, launcher: TerminalLauncher) async throws -> ConnectPlan {
        let plan = try await prepare(server: server, account: account, deviceID: deviceID)
        dir.purgeOldScripts()
        let script = try dir.writeScript(SSHCommand.terminalScript(args: plan.args, title: "\(plan.principal) — SSHTrust"))
        do { try await launcher.open(script: script) } catch {
            try? FileManager.default.removeItem(at: script)
            throw ConnectError(message: "Không mở được Terminal: \(error.localizedDescription)")
        }
        return plan
    }
}
