import Foundation
import SSHTrustKit

public struct Banner: Equatable, Sendable {
    public enum Kind: Sendable { case info, error }
    public var text: String
    public var kind: Kind
}

/// View-model của toàn app (menu bar + cửa sổ chính). Không phụ thuộc SwiftUI nên test được.
@MainActor
public final class AppModel: ObservableObject {
    @Published public var settings: AppSettings
    @Published public private(set) var stage: Stage = .signedOut
    @Published public private(set) var servers: [MyServer] = []
    @Published public private(set) var lastFetch: Date?
    @Published public var query = ""
    @Published public private(set) var devices: [DeviceResponse] = []
    @Published public private(set) var auditEvents: [AuditEvent] = []
    @Published public private(set) var auditNextCursor: String?
    @Published public private(set) var banner: Banner?
    /// Mô tả thao tác đang chạy (hiện spinner); nil = rảnh.
    @Published public private(set) var busy: String?
    @Published public private(set) var tray: TrayStatus = .signedOut
    @Published public private(set) var certs: [SSHCertificate] = []
    /// Issuer và client_id mà CLI đang dùng (lấy từ CA); chỉ hiển thị, không nhập tay. nil nếu chưa biết.
    @Published public private(set) var resolvedIssuer: String?
    @Published public private(set) var resolvedClientID: String?

    private let makeBackend: (AppSettings) throws -> Backend
    private let dir: StateDir
    private let launcher: TerminalLauncher
    private let settingsIO: SettingsIO
    private let now: @Sendable () -> Date
    private let agent: AgentService?
    /// KRL của Host CA cho kết nối trực tiếp; mặc định `.unavailable` nên Connector từ chối (xem `HostRevocation`).
    private let revocation: HostRevocation
    /// Nguồn `host_pattern` của CA (mặc định: `GET /v1/client-config`). Test thay bằng hằng số.
    private let hostPatternSource: @Sendable (AppSettings) async throws -> String
    private var backend: Backend?
    private var loop: Task<Void, Never>?

    /// `agent`: ssh-agent của app cho khóa Secure Enclave (nil = không có, ví dụ trong test).
    /// `hostPattern`: nil = lấy từ CA (`CADiscovery`).
    public init(makeBackend: @escaping (AppSettings) throws -> Backend, dir: StateDir, launcher: TerminalLauncher,
                agent: AgentService? = nil, defaults: UserDefaults = .standard, settingsIO: SettingsIO? = nil,
                hostPattern: (@Sendable (AppSettings) async throws -> String)? = nil,
                revocation: HostRevocation = .unavailable,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.makeBackend = makeBackend; self.dir = dir; self.launcher = launcher; self.agent = agent
        self.revocation = revocation
        self.hostPatternSource = hostPattern ?? { s in try await CADiscovery.hostPattern(caBaseURL: try s.caBaseURL()) }
        let io = settingsIO ?? .defaults(defaults)
        self.settingsIO = io; self.now = now
        self.settings = io.load()
    }

    deinit { loop?.cancel() }

    // MARK: Khởi động

    public func start(runLoop: Bool = true) async {
        if let c = dir.loadServerCache(caURL: settings.caURL) { servers = c.servers; lastFetch = c.fetchedAt }
        // Cấu hình không hợp lệ (ví dụ http tới máy ngoài trong config.json cũ) không được dùng để tạo backend.
        do { try settings.validate(); installBackend(try makeBackend(settings)) } catch {
            backend = nil; fail(error); return
        }
        await refreshStatus()
        if stage.isReady { await refreshServers(force: false) }
        if runLoop { startLoop() }
    }

    /// Đặt backend mới và nối khóa của nó vào agent. Agent chỉ mở socket khi khóa là Secure Enclave
    /// (khóa phần mềm dùng `IdentityFile`, không cần agent).
    private func installBackend(_ b: Backend) {
        backend = b
        guard let agent else { return }
        agent.setKeyProvider { try b.userSigningKey() }
        // Không để lỗi mở socket chặn cả app: Connector báo lỗi rõ khi thật sự cần agent.
        if b.keyProtection == .secureEnclave { try? agent.ensureRunning() } else { agent.stop() }
    }

    /// Loại khóa đang dùng.
    public var keyProtection: KeyProtection { backend?.keyProtection ?? KeyStatus(settings: settings).protection }
    /// Cờ `attested` của thiết bị này theo CA (từ danh sách thiết bị); nil khi chưa biết.
    public var currentDeviceAttested: Bool? { devices.first(where: { $0.id == settings.deviceID })?.attested }
    /// Sự thật về loại khóa (đã/sẽ dùng) cho UI.
    public var keyStatus: KeyStatus { KeyStatus(settings: settings) }

    private func startLoop() {
        loop?.cancel()
        loop = Task { [weak self] in
            while !Task.isCancelled {
                let pending = self?.stage.isPending ?? false
                try? await Task.sleep(nanoseconds: pending ? 5_000_000_000 : 60_000_000_000)
                if Task.isCancelled { return }
                await self?.tick()
            }
        }
    }

    /// Một nhịp nền: poll trạng thái duyệt, làm mới server khi cache cũ, cập nhật icon.
    public func tick() async {
        switch stage {
        case .pending: await refreshStatus()
        case .ready:
            if lastFetch.map({ now().timeIntervalSince($0) >= ServerCache.ttl }) ?? true { await refreshServers(force: true, quiet: true) }
        default: break
        }
        recomputeTray()
    }

    // MARK: Trạng thái

    public func recomputeTray() {
        certs = dir.allCerts()
        tray = TrayStatus.compute(stage: stage, certs: certs, now: now())
    }

    public func refreshStatus() async {
        guard let b = backend else { return }
        let signedIn = await b.hasSession()
        resolvedIssuer = b.resolvedIssuer
        resolvedClientID = b.resolvedClientID
        guard signedIn else { setStage(.signedOut); return }
        do {
            let list = try await b.devices()
            devices = list
            setStage(Stage.resolve(signedIn: true, deviceID: settings.deviceID, devices: list, previous: stage))
        } catch {
            if isLoginRequired(error) { await sessionExpired(error); return }
            // Mất mạng: giữ giai đoạn cũ, chỉ báo lỗi.
            setStage(Stage.resolve(signedIn: true, deviceID: settings.deviceID, devices: nil, previous: stage))
            fail(error)
        }
    }

    private func setStage(_ s: Stage) {
        stage = s
        recomputeTray()
    }

    // MARK: Onboarding

    public func signIn() async {
        guard let b = backend else { return fail(ConnectError(message: "Cấu hình chưa hợp lệ, mở Cài đặt để sửa.")) }
        busy = "Đang đăng nhập qua trình duyệt…"
        defer { busy = nil }
        do {
            try await b.login()
            banner = nil
            await refreshStatus()
            if stage.isReady { await refreshServers(force: true) }
        } catch let e as OIDCError where e == .cancelled {
            info("Đã hủy đăng nhập.")
        } catch {
            fail(error)
        }
    }

    public var defaultDeviceName: String { settings.deviceName.isEmpty ? HostInfo.defaultDeviceName() : settings.deviceName }

    public func enroll(name: String) async {
        guard let b = backend else { return }
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !n.isEmpty, n.count <= 100 else { return fail(ConnectError(message: "Tên thiết bị không được để trống (tối đa 100 ký tự).")) }
        busy = "Đang đăng ký thiết bị…"
        defer { busy = nil }
        do {
            let d = try await b.enroll(name: n)
            settings.deviceID = d.id
            settings.deviceName = n
            settings.keyProtection = b.keyProtection.rawValue
            settingsIO.save(settings)
            banner = nil
            await refreshStatus()
            if stage.isPending { info("Đã đăng ký. Chờ admin duyệt thiết bị; app tự kiểm tra lại mỗi vài giây.") }
        } catch {
            if isLoginRequired(error) { await sessionExpired(error) } else { fail(error) }
        }
    }

    // MARK: Server

    public func refreshServers(force: Bool, quiet: Bool = false) async {
        guard let b = backend, stage.isReady else { return }
        if !force, let f = lastFetch, now().timeIntervalSince(f) < ServerCache.ttl { return }
        if !quiet { busy = "Đang tải danh sách server…" }
        defer { if !quiet { busy = nil } }
        do {
            let r = try await b.servers(deviceID: settings.deviceID)
            let list = r.servers
            servers = list
            lastFetch = now()
            try? dir.saveServerCache(ServerCache(caURL: settings.caURL, fetchedAt: now(), servers: list))
            if r.deviceUnrecognized && !quiet { info(ServerListing.unrecognizedWarning(deviceID: settings.deviceID)) }
        } catch {
            if isLoginRequired(error) { await sessionExpired(error) } else if !quiet { fail(error) }
        }
    }

    /// Server hợp lệ (qua `SSHCommand.validate`) khớp ô tìm kiếm.
    public var visibleServers: [MyServer] {
        ServerLogic.filterServers(servers.filter { (try? SSHCommand.validate($0)) != nil }, query: query)
    }

    /// Số server bị loại vì dữ liệu CA không an toàn.
    public var rejectedServerCount: Int { servers.filter { (try? SSHCommand.validate($0)) == nil }.count }

    public func usableAccounts(_ s: MyServer) -> [MyAccount] { ServerLogic.usableAccounts(s, now: now()) }
    public func needsMFA(_ s: MyServer) -> Bool { ServerLogic.needsMFA(s, now: now()) }

    public func connect(server: MyServer, account: String) async {
        guard let b = backend else { return }
        guard stage.isReady else { return fail(ConnectError(message: "Thiết bị chưa sẵn sàng: \(stage.title).")) }
        busy = "Đang chuẩn bị kết nối \(SSHCommand.clean(server.name))…"
        defer { busy = nil }
        if let argv = b.sshInvocation(server: server.name, account: account) {
            do {
                dir.purgeOldScripts()
                let script = try dir.writeScript(SSHCommand.terminalScript(command: argv, title: "\(server.name):\(account) — SSHTrust"))
                do { try await launcher.open(script: script) } catch {
                    try? FileManager.default.removeItem(at: script)
                    throw ConnectError(message: "Không mở được Terminal: \(error.localizedDescription)")
                }
                banner = nil
            } catch { fail(error) }
            return
        }
        do {
            let c = Connector(backend: b, dir: dir, hostPattern: try await hostPatternSource(settings), agent: agent, revocation: revocation, now: now)
            let plan = try await c.connect(server: server, account: account, deviceID: settings.deviceID, launcher: launcher)
            banner = nil
            if plan.issuedNewCert { recomputeTray() }
        } catch {
            if isLoginRequired(error) { await sessionExpired(error) }
            else if let e = error as? CAError, e.code == "step_up_required", server.accounts.contains(where: { $0.sensitive }) {
                fail(error, extra: " Đăng xuất rồi đăng nhập lại và hoàn tất MFA trong trình duyệt.")
            } else { fail(error) }
        }
    }

    /// Xin chứng chỉ nếu cần rồi trả về lệnh ssh đầy đủ (đã trích dẫn nháy đơn) để dán vào terminal khác.
    /// Trả nil và hiện banner lỗi nếu không chuẩn bị được. Không mở Terminal.
    public func sshCommandLine(server: MyServer, account: String) async -> String? {
        guard let b = backend else { return nil }
        guard stage.isReady else { fail(ConnectError(message: "Thiết bị chưa sẵn sàng: \(stage.title).")); return nil }
        busy = "Đang chuẩn bị lệnh ssh cho \(SSHCommand.clean(server.name))…"
        defer { busy = nil }
        if let argv = b.sshInvocation(server: server.name, account: account) {
            banner = nil
            return argv.map(SSHCommand.shellQuote).joined(separator: " ")
        }
        do {
            let c = Connector(backend: b, dir: dir, hostPattern: try await hostPatternSource(settings), agent: agent, revocation: revocation, now: now)
            let plan = try await c.prepare(server: server, account: account, deviceID: settings.deviceID)
            banner = nil
            if plan.issuedNewCert { recomputeTray() }
            return SSHCommand.displayCommand(args: plan.args)
        } catch {
            if isLoginRequired(error) { await sessionExpired(error) }
            else if let e = error as? CAError, e.code == "step_up_required", server.accounts.contains(where: { $0.sensitive }) {
                fail(error, extra: " Đăng xuất rồi đăng nhập lại và hoàn tất MFA trong trình duyệt.")
            } else { fail(error) }
            return nil
        }
    }

    // MARK: Nhật ký, thiết bị

    public func loadAudit(more: Bool = false) async {
        guard let b = backend, stage != .signedOut else { return }
        var q = AuditQuery(); q.limit = 50
        if more { guard let c = auditNextCursor else { return }; q.cursor = c }
        busy = "Đang tải nhật ký…"
        defer { busy = nil }
        do {
            let p = try await b.audit(q)
            auditEvents = more ? auditEvents + p.events : p.events
            auditNextCursor = p.nextCursor
        } catch {
            if isLoginRequired(error) { await sessionExpired(error) } else { fail(error) }
        }
    }

    // MARK: Đăng xuất

    /// Xóa token, cache, chứng chỉ, known_hosts, socket agent và khóa ghi ra đĩa. Khóa trong Keychain/Secure Enclave và id thiết bị
    /// được giữ nguyên để đăng nhập lại dùng lại thiết bị đã duyệt (xem `forgetDevice`).
    public func signOut() async {
        loop?.cancel()
        try? await backend?.logout()
        agent?.stop() // dọn socket và danh tính; ensureRunning dựng lại khi cần
        dir.wipe()
        servers = []; lastFetch = nil; devices = []; auditEvents = []; auditNextCursor = nil; query = ""
        banner = nil
        setStage(.signedOut)
        startLoop()
    }

    /// Quên thiết bị: xóa khóa trong Keychain và id đã lưu; lần sau phải enroll lại và chờ duyệt.
    public func forgetDevice() async {
        await signOut()
        do { try backend?.deleteKeys() } catch { fail(error); return }
        settings.deviceID = ""; settings.deviceName = ""; settings.keyProtection = ""
        settingsIO.save(settings)
        if let nb = try? makeBackend(settings) { installBackend(nb) } // chọn lại loại khóa theo cài đặt hiện tại
        info("Đã xóa khóa và thông tin thiết bị trên máy này.")
    }

    /// Có gì để hủy: đã ghi thiết bị hoặc loại khóa trên máy.
    public var canUnenroll: Bool { !settings.deviceID.isEmpty || !settings.keyProtection.isEmpty }

    /// Hủy đăng ký (giống `sshtrust unenroll`): thu hồi thiết bị ở CA TRƯỚC rồi mới xóa khóa trên máy.
    /// CA lỗi (mạng, hết phiên) thì giữ nguyên khóa để thử lại; thiết bị đã không còn ở CA (404) coi như đã thu hồi.
    /// `localOnly`: chỉ xóa cục bộ (dùng khi không đăng nhập được hoặc CA báo xung đột do khóa/thiết bị cũ).
    public func unenroll(localOnly: Bool = false) async {
        if !localOnly, !settings.deviceID.isEmpty, let b = backend {
            busy = "Đang thu hồi thiết bị ở CA…"
            defer { busy = nil }
            do { try await b.revokeDevice(id: settings.deviceID) } catch {
                if let c = error as? CAError, c.code == "not_found" {
                    // Đã không còn trên CA: tiếp tục xóa cục bộ.
                } else if isLoginRequired(error) {
                    await sessionExpired(error)
                    banner = Banner(text: "Chưa đăng nhập nên chưa thu hồi được thiết bị ở CA (khóa trên máy được giữ nguyên). Đăng nhập rồi thử lại, hoặc chọn \"Chỉ xóa trên máy\".", kind: .error)
                    return
                } else {
                    fail(error, extra: "\n  khóa trên máy được giữ nguyên; thử lại hoặc chọn \"Chỉ xóa trên máy\"")
                    return
                }
            }
        }
        let revoked = !localOnly && !settings.deviceID.isEmpty
        await forgetDevice()
        guard banner?.kind != .error else { return } // forgetDevice báo lỗi xóa khóa
        info(revoked
             ? "Đã hủy đăng ký: thiết bị đã thu hồi ở CA, khóa trên máy đã xóa. Đăng nhập rồi đăng ký lại."
             : "Đã xóa khóa và thông tin thiết bị trên máy này (chưa thu hồi ở CA).")
    }

    // MARK: Cài đặt

    /// Lưu cấu hình mới (đã kiểm tra). Đổi địa chỉ CA = đổi môi trường: đăng xuất và xóa thiết bị cục bộ
    /// (token, thiết bị và Keycloak của CA cũ không còn dùng được; issuer/client_id do CLI lấy lại từ CA mới).
    public func apply(settings new: AppSettings) async throws {
        let n = new.normalized()
        try n.validate()
        let changedEnv = n.caURL != settings.caURL
        var s = n
        if changedEnv { s.deviceID = ""; s.deviceName = "" }
        // Loại khóa đã ghi chỉ đổi khi enroll/quên thiết bị, không đổi qua màn Cài đặt.
        s.keyProtection = changedEnv ? "" : settings.keyProtection
        if changedEnv { await signOut() }
        settings = s
        settingsIO.save(settings)
        installBackend(try makeBackend(settings))
        await refreshStatus()
    }

    // MARK: Lỗi

    func isLoginRequired(_ e: Error) -> Bool {
        if let c = e as? CAError { return c.requiresLogin }
        if let o = e as? OIDCError, case .loginRequired = o { return true }
        return false
    }

    private func sessionExpired(_ e: Error) async {
        setStage(.signedOut)
        fail(e, extra: nil)
    }

    public static func message(for e: Error) -> String {
        switch e {
        case let c as CAError: return c.userMessage
        case let o as OIDCError: return o.userMessage
        case let l as LocalizedError: return l.errorDescription ?? "\(e)"
        default: return e.localizedDescription
        }
    }

    private func fail(_ e: Error, extra: String? = nil) { banner = Banner(text: Self.message(for: e) + (extra ?? ""), kind: .error) }
    private func info(_ t: String) { banner = Banner(text: t, kind: .info) }
    public func dismissBanner() { banner = nil }
}
