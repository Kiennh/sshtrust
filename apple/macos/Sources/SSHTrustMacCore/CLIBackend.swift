import Foundation
import SSHTrustKit

/// Backend "nhẹ" của MỘT CA: mọi việc (đăng nhập, khóa, enroll, chứng chỉ, kết nối) do CLI `sshtrust` của Go làm, app
/// chỉ là giao diện. Mỗi lệnh gửi kèm `--ca <profile>`, nên token, khóa, thiết bị và chứng chỉ của CA này không lẫn
/// với CA khác. App và CLI dùng chung `~/.sshtrust` và Keychain/Secure Enclave của CLI, nên là MỘT thiết bị ở mỗi CA.
public final class CLIBackend: Backend, @unchecked Sendable {
    private let runner: CLIRunner
    /// Tên profile của CA (`--ca`). Luôn có: app không gọi CLI mà không chỉ rõ CA.
    public let profile: String
    private let preferSecureEnclave: Bool
    private let lock = NSLock()
    private var _protection: KeyProtection
    private var _resolvedIssuer: String?
    private var _resolvedClientID: String?
    private var _deviceID: String?

    /// `profile`: tên profile trong profiles.json. `config`: ghi `config.json` của profile nếu chưa có (để CLI biết CA),
    /// không đè file đã có.
    public init(profile: String, settings: AppSettings, runner: CLIRunner, config: ConfigFile? = nil) {
        self.profile = profile
        self.runner = runner
        self.preferSecureEnclave = settings.preferSecureEnclave
        self._protection = KeyProtection(rawValue: settings.keyProtection) ?? .software
        if let config, !config.exists { try? config.write(settings) }
    }

    public var keyProtection: KeyProtection { lock.lock(); defer { lock.unlock() }; return _protection }
    public var resolvedIssuer: String? { lock.lock(); defer { lock.unlock() }; return _resolvedIssuer }
    public var resolvedClientID: String? { lock.lock(); defer { lock.unlock() }; return _resolvedClientID }
    private func setResolved(issuer: String?, clientID: String?) {
        lock.lock(); defer { lock.unlock() }
        _resolvedIssuer = issuer; _resolvedClientID = clientID
    }
    /// `device_id` của CA này theo CLI (rỗng nếu chưa đăng ký), từ lần `status` gần nhất.
    public var enrolledDeviceID: String? { lock.lock(); defer { lock.unlock() }; return _deviceID }
    private func setDeviceID(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        _deviceID = id
    }
    private func setProtection(_ raw: String) {
        lock.lock(); defer { lock.unlock() }
        _protection = KeyProtection(rawValue: raw) ?? .software
    }

    // MARK: Chạy CLI

    /// Chạy một lệnh của CA này: `sshtrust <lệnh> ... --ca <profile>`. CLI chỉ nhận `--ca` SAU lệnh con
    /// (`sshtrust --ca x status` bị từ chối với mã 2).
    private func run(_ args: [String], env: [String: String] = [:], timeout: TimeInterval = 60) async throws -> Data {
        let full = args + ["--ca", profile]
        let r = try await runner.run(full, env: env, timeout: timeout)
        guard r.code == 0 else { throw Self.error(for: full, r) }
        return r.out
    }

    /// Mã thoát của CLI khi lệnh cần `sshtrust login` (Go: `exitLoginRequired` trong cmd/sshtrust/main.go).
    static let exitLoginRequired: Int32 = 77
    /// `error_code` của dòng JSON mà CLI in ra stdout cho lệnh `--json` khi cần đăng nhập.
    static let errorCodeLoginRequired = "login_required"

    /// Đổi kết quả lỗi của một lần chạy CLI thành lỗi của app. Chỉ `loginRequired(args:_:)` mới đưa UI về màn đăng nhập;
    /// mọi lỗi khác (kể cả stderr có chữ "sshtrust login") là `ConnectError`, không đăng xuất.
    static func error(for args: [String], _ r: CLIResult) -> Error {
        var m = r.err.trimmingCharacters(in: .whitespacesAndNewlines)
        if let prefix = ["lỗi:", "error:"].first(where: { m.hasPrefix($0) }) { m = String(m.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces) }
        if m.isEmpty { m = MacLocalization.text("mac.cli.exit_code", r.code) }
        if loginRequired(args: args, r) { return CAError.loginRequired(m) }
        return ConnectError(message: m)
    }

    /// Lệnh cần đăng nhập khi CLI thoát 77 (không tìm chữ trong stderr: nội dung từ CA hoặc mạng có thể chứa bất kỳ chữ nào).
    /// - `ssh` không bao giờ là đăng nhập: lệnh từ xa có thể thoát 77 và CLI nối thẳng mã đó ra ngoài.
    /// - Lệnh có `--json`: CLI luôn in dòng `error_code` ra stdout cùng lúc với mã 77; thiếu dòng đó thì không tin mã.
    /// - Lệnh khác: mã 77 của chính CLI (không có lệnh nào khác của app chạy được ra 77).
    static func loginRequired(args: [String], _ r: CLIResult) -> Bool {
        guard r.code == exitLoginRequired else { return false }
        if args.first == "ssh" { return false }
        if args.contains("--json") { return jsonSaysLoginRequired(r.out) }
        return true
    }

    /// Có dòng JSON nào trong stdout mang `error_code` = `login_required` không.
    static func jsonSaysLoginRequired(_ out: Data) -> Bool {
        String(decoding: out, as: UTF8.self).split(whereSeparator: \.isNewline).contains { line in
            guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return false }
            return obj["error_code"] as? String == errorCodeLoginRequired
        }
    }

    private struct Status: Decodable {
        var loggedIn: Bool
        var keyProtection: String?
        /// Thiết bị đã đăng ký của CA này (rỗng nếu chưa).
        var deviceID: String?
        /// Issuer đã resolve (lấy từ CA); rỗng nếu chưa lấy được.
        var issuer: String?
        /// client_id đã resolve (lấy từ CA). CLI có thể chưa in khóa này: khi vắng thì nil.
        var clientID: String?
        var devices: [DeviceResponse]
        enum CodingKeys: String, CodingKey {
            case loggedIn = "logged_in", keyProtection = "key_protection", deviceID = "device_id", issuer, clientID = "client_id", devices
        }
    }

    private func status() async throws -> Status {
        let d = try await run(["status", "--json"])
        do {
            let s = try APICoding.makeDecoder().decode(Status.self, from: d)
            if let k = s.keyProtection, !k.isEmpty { setProtection(k) }
            setDeviceID(s.deviceID ?? "")
            setResolved(issuer: s.issuer.flatMap { $0.isEmpty ? nil : $0 },
                        clientID: s.clientID.flatMap { $0.isEmpty ? nil : $0 })
            return s
        } catch { throw ConnectError(message: MacLocalization.text("mac.cli.status_unreadable", error.localizedDescription)) }
    }

    // MARK: Backend

    public func hasSession() async -> Bool { ((try? await status())?.loggedIn) ?? false }

    public func login() async throws { _ = try await run(["login"], timeout: 300) }
    public func logout() async throws { _ = try await run(["logout"], timeout: 60) }

    public func enroll(name: String) async throws -> DeviceResponse {
        var env: [String: String] = [:]
        if !preferSecureEnclave { env["SSHTRUST_KEY_PROTECTION"] = "software" }
        let d = try await run(["enroll", "--name", name, "--json"], env: env, timeout: 120)
        let dev = try APICoding.makeDecoder().decode(DeviceResponse.self, from: d)
        setProtection(dev.keyProtection)
        return dev
    }

    public func devices() async throws -> [DeviceResponse] {
        let s = try await status()
        // status --json không bao giờ hỏi đăng nhập: chưa đăng nhập thì báo để UI về màn đăng nhập.
        guard s.loggedIn else { throw CAError.loginRequired("") }
        return s.devices
    }

    public func servers(deviceID: String) async throws -> ServerListing {
        let d = try await run(["servers", "--json", "--refresh"], timeout: 60)
        return ServerListing(servers: try APICoding.makeDecoder().decode([MyServer].self, from: d))
    }

    /// Hết lần gọi CLI: `log --json` không phân trang theo cursor.
    public func audit(_ q: AuditQuery) async throws -> AuditPage {
        let d = try await run(["log", "--json", "--limit", String(min(max(q.limit > 0 ? q.limit : 50, 1), 500))])
        return try APICoding.makeDecoder().decode(AuditPage.self, from: d)
    }

    /// `unenroll --yes`: CLI thu hồi ở CA trước rồi xóa khóa/chứng chỉ/device_id; CA lỗi thì giữ khóa.
    public func revokeDevice(id: String) async throws { _ = try await run(["unenroll", "--yes"]) }
    /// Chỉ xóa cục bộ (không liên hệ CA).
    public func deleteKeys() throws { try blocking { _ = try await self.run(["unenroll", "--yes", "--local"]) } }

    public func sign(deviceID: String, principal: String) async throws -> IssuedCert {
        throw ConnectError(message: MacLocalization.text("mac.backend.cert_managed"))
    }
    public func userPublicKey() throws -> SSHPublicKey { throw ConnectError(message: MacLocalization.text("mac.backend.key_managed")) }
    public func userKeyPEM() throws -> String? { throw ConnectError(message: MacLocalization.text("mac.backend.key_managed")) }
    public func userSigningKey() throws -> any UserSigningKey { throw ConnectError(message: MacLocalization.text("mac.backend.key_managed")) }

    public func sshInvocation(server: String, account: String) -> [String]? {
        guard SSHCommand.isValidServerName(server), SSHCommand.isValidAccount(account) else { return nil }
        return [runner.executable, "ssh", "\(account)@\(server)", "--ca", profile]
    }

    /// `deleteKeys` của protocol là đồng bộ; chạy tác vụ async và chờ.
    private func blocking(_ f: @escaping @Sendable () async throws -> Void) throws {
        let sem = DispatchSemaphore(value: 0)
        let box = ErrBox()
        Task.detached { do { try await f() } catch { box.error = error }; sem.signal() }
        sem.wait()
        if let e = box.error { throw e }
    }
    private final class ErrBox: @unchecked Sendable { var error: Error? }
}
