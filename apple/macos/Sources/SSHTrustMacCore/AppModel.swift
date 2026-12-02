import Foundation
import SSHTrustKit

public struct Banner: Equatable, Sendable {
    public enum Kind: Sendable { case info, error }
    public var text: String
    public var kind: Kind
}

/// Trạng thái riêng của một CA trong bộ nhớ app: backend (CLI với `--ca`), thư mục trạng thái, cấu hình, thiết bị,
/// server đã tải và agent của CA đó. Không publish; `AppModel` publish phần cần hiển thị.
@MainActor
final class ProfileRuntime {
    let profile: CAProfile
    let dir: StateDir
    let backend: Backend
    var settings: AppSettings
    var devices: [DeviceResponse] = []
    var servers: [MyServer] = []
    var fetchedAt: Date?
    var agent: AgentService?

    init(profile: CAProfile, dir: StateDir, backend: Backend, settings: AppSettings) {
        self.profile = profile; self.dir = dir; self.backend = backend; self.settings = settings
    }
}

/// View-model của toàn app (menu bar + cửa sổ chính). Không phụ thuộc SwiftUI nên test được.
///
/// Nhiều CA: mỗi CA là một profile với backend, thư mục, token, khóa và cache riêng. Danh sách server gộp từ mọi CA
/// đang sẵn sàng (mỗi server mang tên CA). Lệnh ghi (đăng nhập, đăng ký, hủy, đăng xuất) và các thao tác cấp chứng chỉ
/// luôn nhắm đúng một CA: CA đang chọn (`selectedProfile`) hoặc CA của server.
@MainActor
public final class AppModel: ObservableObject {
    /// Cấu hình của CA đang chọn (địa chỉ, thiết bị, loại khóa) cộng tùy chọn chung của app.
    @Published public private(set) var settings: AppSettings
    @Published public private(set) var profiles: [CAProfile] = []
    /// Mặc định ghi trong profiles.json (nil nếu chưa đặt).
    @Published public private(set) var defaultProfile: String?
    /// CA mà màn Trạng thái, đăng nhập, đăng ký và nhật ký thao tác.
    @Published public private(set) var selectedProfile: String?
    /// Giai đoạn của từng CA.
    @Published public private(set) var stages: [String: Stage] = [:]
    /// Server gộp của mọi CA đang sẵn sàng (CA không sẵn sàng thì ẩn).
    @Published public private(set) var servers: [ServerEntry] = []
    @Published public private(set) var lastFetch: Date?
    @Published public var query = ""
    /// Thiết bị của CA đang chọn.
    @Published public private(set) var devices: [DeviceResponse] = []
    @Published public private(set) var auditEvents: [AuditEvent] = []
    @Published public private(set) var auditNextCursor: String?
    @Published public private(set) var banner: Banner?
    /// Mô tả thao tác đang chạy (hiện spinner); nil = rảnh.
    @Published public private(set) var busy: String?
    @Published public private(set) var tray: TrayStatus = .signedOut
    @Published public private(set) var certs: [SSHCertificate] = []
    /// Issuer và client_id mà CLI đang dùng cho CA đang chọn (lấy từ CA); chỉ hiển thị. nil nếu chưa biết.
    @Published public private(set) var resolvedIssuer: String?
    @Published public private(set) var resolvedClientID: String?

    /// Giai đoạn của CA đang chọn.
    public var stage: Stage { selectedProfile.flatMap { stages[$0] } ?? .signedOut }
    /// Có CA nào sẵn sàng (khi đó danh sách server hiện ra).
    public var hasReadyProfile: Bool { stages.values.contains { $0.isReady } }

    private let home: URL
    private let cli: ProfileCommands?
    private let makeBackendFor: (CAProfile, AppSettings) throws -> Backend
    private let makeAgent: (@Sendable (StateDir) -> AgentService)?
    private let launcher: TerminalLauncher
    private let defaults: UserDefaults
    /// KRL của Host CA cho kết nối trực tiếp; mặc định `.unavailable` nên Connector từ chối (xem `HostRevocation`).
    private let revocation: HostRevocation
    /// Nguồn `host_pattern` của CA (mặc định: `GET /v1/client-config`). Test thay bằng hằng số.
    private let hostPatternSource: @Sendable (CAProfile) async throws -> String
    private let now: @Sendable () -> Date
    private var runtimes: [String: ProfileRuntime] = [:]
    private var loop: Task<Void, Never>?

    /// `home`: thư mục trạng thái dùng chung với CLI (`~/.sshtrust`). `cli`: lệnh `sshtrust ca ...` (thêm, xóa, mặc định,
    /// và di trú khi chưa có profiles.json); nil = không quản lý được profile từ app (chỉ đọc profiles.json).
    /// `makeBackend`: backend của một CA, dựng từ profile và cấu hình của CA đó.
    /// `makeAgent`: ssh-agent riêng cho thư mục của mỗi CA (nil = không có agent, ví dụ trong test).
    /// `hostPattern`: nil = lấy từ CA (`CADiscovery`).
    public init(makeBackend: @escaping (CAProfile, AppSettings) throws -> Backend, home: URL, cli: CLIRunner? = nil,
                launcher: TerminalLauncher, makeAgent: (@Sendable (StateDir) -> AgentService)? = nil,
                defaults: UserDefaults = .standard,
                hostPattern: (@Sendable (CAProfile) async throws -> String)? = nil,
                revocation: HostRevocation = .unavailable,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.makeBackendFor = makeBackend
        self.home = home
        self.cli = cli.map { ProfileCommands(runner: $0) }
        self.launcher = launcher
        self.makeAgent = makeAgent
        self.defaults = defaults
        self.revocation = revocation
        self.hostPatternSource = hostPattern ?? { p in
            var s = AppSettings(); s.caURL = p.caURL
            return try await CADiscovery.hostPattern(caBaseURL: try s.caBaseURL())
        }
        self.now = now
        self.settings = AppSettings.load(defaults)
    }

    deinit { loop?.cancel() }

    // MARK: Khởi động và profile

    public func start(runLoop: Bool = true) async {
        await reloadProfiles()
        await refreshStatus()
        if hasReadyProfile { await refreshServers(force: false) }
        if runLoop { startLoop() }
    }

    /// Đọc profiles.json (khi chưa có thì nhờ CLI tạo hoặc di trú trạng thái cũ), giữ CA đang chọn nếu còn, rồi dựng
    /// lại backend của mọi CA. Không gọi mạng.
    public func reloadProfiles() async {
        var file: ProfileFile?
        do {
            file = try ProfileLayout.load(home: home)
            if file == nil, let cli {
                _ = try await cli.list()
                file = try ProfileLayout.load(home: home)
            }
        } catch {
            fail(error)
        }
        profiles = file?.profiles ?? []
        defaultProfile = file?.defaultName
        if selectedProfile == nil || !profiles.contains(where: { $0.name == selectedProfile }) {
            selectedProfile = ProfileLayout.resolveDefault(file) ?? profiles.first?.name
        }
        buildRuntimes()
    }

    /// Dựng backend, thư mục, cấu hình, agent và cache cho mọi CA trong `profiles`.
    private func buildRuntimes() {
        for rt in runtimes.values { rt.agent?.stop() }
        var next: [String: ProfileRuntime] = [:]
        for p in profiles {
            let dir = ProfileLayout.stateDir(home: home, profile: p.name)
            let s = loadSettings(p, dir: dir)
            do {
                let rt = ProfileRuntime(profile: p, dir: dir, backend: try makeBackendFor(p, s), settings: s)
                if let c = dir.loadServerCache(caURL: p.caURL) { rt.servers = c.servers; rt.fetchedAt = c.fetchedAt }
                attachAgent(rt)
                next[p.name] = rt
            } catch {
                fail(error, profile: p.name)
            }
        }
        runtimes = next
        stages = stages.filter { next[$0.key] != nil }
        afterChange()
    }

    /// Cấu hình của một CA: địa chỉ từ profile (luôn đúng), thiết bị và loại khóa từ `config.json` của thư mục CA đó,
    /// tùy chọn chung từ UserDefaults. Không lấy thiết bị từ UserDefaults, để không lẫn giữa các CA.
    private func loadSettings(_ p: CAProfile, dir: StateDir) -> AppSettings {
        var base = AppSettings.load(defaults)
        base.caURL = p.caURL
        base.deviceID = ""
        base.keyProtection = ""
        var s = ConfigFile(dir: dir.url).overlay(base)
        s.caURL = p.caURL
        return s
    }

    /// Mỗi CA có socket agent riêng trong thư mục của nó. Khóa Secure Enclave cần agent; khóa phần mềm thì tắt.
    private func attachAgent(_ rt: ProfileRuntime) {
        guard let makeAgent else { return }
        let a = makeAgent(rt.dir)
        rt.agent = a
        let b = rt.backend
        a.setKeyProvider { try b.userSigningKey() }
        // Không để lỗi mở socket chặn cả app: Connector báo lỗi rõ khi thật sự cần agent.
        if b.keyProtection == .secureEnclave { try? a.ensureRunning() } else { a.stop() }
    }

    /// Thêm CA (`sshtrust ca add`) rồi chọn nó. Địa chỉ được kiểm tra trước khi gọi CLI.
    public func addProfile(url: String, name: String?) async throws {
        guard let cli else { throw ConnectError(message: MacLocalization.text("mac.ca.missing")) }
        let raw = url.trimmingCharacters(in: .whitespacesAndNewlines)
        try ProfileLayout.checkCAURL(raw)
        let before = Set(profiles.map(\.name))
        busy = MacLocalization.text("mac.ca.adding")
        defer { busy = nil }
        try await cli.add(url: raw, name: name?.trimmingCharacters(in: .whitespacesAndNewlines))
        await reloadProfiles()
        if let added = profiles.first(where: { !before.contains($0.name) }) { selectedProfile = added.name }
        publishSelected()
        await refreshStatus()
    }

    /// Xóa CA khỏi máy (`sshtrust ca remove --yes`, thu hồi thiết bị trước trừ khi `local`). CLI lỗi thì giữ nguyên.
    public func removeProfile(_ name: String, local: Bool) async throws {
        guard let cli else { throw ConnectError(message: MacLocalization.text("mac.ca.missing")) }
        busy = MacLocalization.text("mac.ca.removing")
        defer { busy = nil }
        try await cli.remove(name: name, local: local)
        runtimes[name]?.agent?.stop()
        await reloadProfiles()
        await refreshStatus()
    }

    /// Đặt CA mặc định (`sshtrust ca default`).
    public func setDefaultProfile(_ name: String) async throws {
        guard let cli else { throw ConnectError(message: MacLocalization.text("mac.ca.missing")) }
        try await cli.setDefault(name: name)
        await reloadProfiles()
    }

    /// Chọn CA cho màn Trạng thái, đăng nhập và đăng ký.
    public func selectProfile(_ name: String) {
        guard profiles.contains(where: { $0.name == name }) else { return }
        selectedProfile = name
        publishSelected()
    }

    /// Bật/tắt ưu tiên Secure Enclave (chỉ có hiệu lực cho lần đăng ký tiếp theo của mỗi CA). Dựng lại backend.
    public func setPreferSecureEnclave(_ on: Bool) async {
        var prefs = AppSettings.load(defaults)
        prefs.preferSecureEnclave = on
        prefs.savePrefs(defaults)
        for rt in runtimes.values { rt.settings.preferSecureEnclave = on }
        buildRuntimes()
        await refreshStatus()
    }

    /// Loại khóa đang dùng của CA đang chọn.
    public var keyProtection: KeyProtection {
        selectedProfile.flatMap { runtimes[$0] }?.backend.keyProtection ?? KeyStatus(settings: settings).protection
    }
    /// Cờ `attested` của thiết bị CA đang chọn theo CA; nil khi chưa biết.
    public var currentDeviceAttested: Bool? { devices.first(where: { $0.id == settings.deviceID })?.attested }
    /// Account `hardware_key_required` của CA `profile` có dùng được từ máy này không: khóa của thiết bị đã enroll không phải
    /// khóa phần mềm VÀ CA đang coi thiết bị là đã xác nhận (`attested` là giá trị hiệu lực: attestation thật hoặc quản
    /// trị viên xác nhận khi CA bật). Chưa biết (chưa tải danh sách thiết bị) thì không khóa nút; CA vẫn là nơi quyết định.
    public func hardwareKeyUsable(profile: String) -> Bool {
        guard let rt = runtimes[profile] else { return true }
        let id = rt.settings.deviceID
        guard let d = rt.devices.first(where: { $0.id == id }) else { return true }
        return d.attested && d.keyProtection != KeyProtection.software.rawValue
    }
    /// Sự thật về loại khóa (đã/sẽ dùng) cho UI.
    public var keyStatus: KeyStatus { KeyStatus(settings: settings) }

    private func startLoop() {
        loop?.cancel()
        loop = Task { [weak self] in
            while !Task.isCancelled {
                let pending = self?.stages.values.contains(where: { $0.isPending }) ?? false
                try? await Task.sleep(nanoseconds: pending ? 5_000_000_000 : 60_000_000_000)
                if Task.isCancelled { return }
                await self?.tick()
            }
        }
    }

    /// Một nhịp nền: poll trạng thái duyệt, làm mới server của CA có cache cũ, cập nhật icon.
    public func tick() async {
        if stages.values.contains(where: { $0.isPending }) { await refreshStatus() }
        if hasReadyProfile { await refreshServers(force: false, quiet: true) }
        recomputeTray()
    }

    // MARK: Trạng thái

    public func recomputeTray() {
        certs = runtimes.values.flatMap { $0.dir.allCerts() }
        tray = TrayStatus.compute(stage: aggregateStage, certs: certs, now: now())
    }

    /// Icon menu bar nói về mọi CA: sẵn sàng nếu có CA sẵn sàng, rồi chờ duyệt, rồi CA đang chọn.
    private var aggregateStage: Stage {
        let all = profiles.compactMap { stages[$0.name] }
        if let r = all.first(where: { $0.isReady }) { return r }
        if let p = all.first(where: { $0.isPending }) { return p }
        return stage
    }

    /// Làm mới trạng thái của mọi CA (một lượt, tuần tự: số CA ít).
    public func refreshStatus() async {
        for p in profiles { await refreshProfile(p.name) }
        afterChange()
    }

    private func refreshProfile(_ name: String) async {
        guard let rt = runtimes[name] else { stages[name] = .signedOut; return }
        rt.settings = loadSettings(rt.profile, dir: rt.dir)
        let b = rt.backend
        guard await b.hasSession() else {
            stages[name] = .signedOut; rt.devices = []
            return
        }
        // CLI nói device_id của CA này là gì (sau khi đăng ký ở CLI, hoặc khi config.json cũ); config.json chỉ là dự phòng.
        if let id = b.enrolledDeviceID, id != rt.settings.deviceID { rt.settings.deviceID = id }
        do {
            let list = try await b.devices()
            rt.devices = list
            stages[name] = Stage.resolve(signedIn: true, deviceID: rt.settings.deviceID, devices: list, previous: stages[name])
        } catch {
            if isLoginRequired(error) { sessionExpired(name, error); rt.devices = []; return }
            // Mất mạng: giữ giai đoạn cũ, chỉ báo lỗi.
            stages[name] = Stage.resolve(signedIn: true, deviceID: rt.settings.deviceID, devices: nil, previous: stages[name])
            fail(error, profile: name)
        }
    }

    /// Đồng bộ phần publish của CA đang chọn và danh sách server, icon.
    private func afterChange() {
        publishSelected()
        rebuildServers()
        recomputeTray()
    }

    private func publishSelected() {
        let rt = selectedProfile.flatMap { runtimes[$0] }
        settings = rt?.settings ?? AppSettings.load(defaults)
        devices = rt?.devices ?? []
        resolvedIssuer = rt?.backend.resolvedIssuer
        resolvedClientID = rt?.backend.resolvedClientID
    }

    /// Server gộp của mọi CA sẵn sàng, theo thứ tự profile.
    private func rebuildServers() {
        servers = profiles.flatMap { p -> [ServerEntry] in
            guard stages[p.name]?.isReady == true, let rt = runtimes[p.name] else { return [] }
            return rt.servers.map { ServerEntry(profile: p.name, server: $0) }
        }
        lastFetch = runtimes.values.compactMap(\.fetchedAt).max()
    }

    private func sessionExpired(_ name: String, _ e: Error) {
        stages[name] = .signedOut
        afterChange()
        fail(e, profile: name)
    }

    // MARK: Onboarding (CA đang chọn)

    public func signIn() async {
        guard let name = selectedProfile, let rt = runtimes[name] else {
            return fail(ConnectError(message: MacLocalization.text("mac.login.missing_ca")))
        }
        busy = MacLocalization.text("mac.login.starting")
        defer { busy = nil }
        do {
            try await rt.backend.login()
            banner = nil
            await refreshProfile(name)
            afterChange()
            if stages[name]?.isReady == true { await refreshServers(force: true) }
        } catch let e as OIDCError where e == .cancelled {
            info(MacLocalization.text("mac.login.cancelled"))
        } catch {
            fail(error, profile: name)
        }
    }

    public var defaultDeviceName: String { settings.deviceName.isEmpty ? HostInfo.defaultDeviceName() : settings.deviceName }

    public func enroll(name: String) async {
        guard let pn = selectedProfile, let rt = runtimes[pn] else { return }
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !n.isEmpty, n.count <= 100 else { return fail(ConnectError(message: MacLocalization.text("mac.device.name_required"))) }
        busy = MacLocalization.text("mac.device.enrolling")
        defer { busy = nil }
        do {
            let d = try await rt.backend.enroll(name: n)
            rt.settings.deviceID = d.id
            rt.settings.deviceName = n
            rt.settings.keyProtection = rt.backend.keyProtection.rawValue
            persist(rt)
            attachAgent(rt)
            banner = nil
            await refreshProfile(pn)
            afterChange()
            if stages[pn]?.isPending == true { info(MacLocalization.text("mac.device.pending"), profile: pn) }
        } catch {
            if isLoginRequired(error) { sessionExpired(pn, error) } else { fail(error, profile: pn) }
        }
    }

    /// Ghi thiết bị và loại khóa của CA vào `config.json` của thư mục CA đó (CLI cũng đọc file này).
    private func persist(_ rt: ProfileRuntime) {
        try? ConfigFile(dir: rt.dir.url).write(rt.settings)
    }

    // MARK: Server

    /// Tải lại server của mọi CA sẵn sàng có cache quá hạn (hoặc mọi CA khi `force`). Một CA lỗi không chặn CA khác;
    /// khi lỗi, server của CA đó giữ nguyên từ cache.
    public func refreshServers(force: Bool, quiet: Bool = false) async {
        let t = now()
        let targets = profiles.map(\.name).filter { name in
            guard stages[name]?.isReady == true, let rt = runtimes[name] else { return false }
            if force { return true }
            return rt.fetchedAt.map { t.timeIntervalSince($0) >= ServerCache.ttl } ?? true
        }
        guard !targets.isEmpty else { return }
        if !quiet { busy = MacLocalization.text("mac.servers.loading") }
        defer { if !quiet { busy = nil } }
        for name in targets {
            guard let rt = runtimes[name] else { continue }
            do {
                let r = try await rt.backend.servers(deviceID: rt.settings.deviceID)
                let at = now()
                rt.servers = r.servers
                rt.fetchedAt = at
                try? rt.dir.saveServerCache(ServerCache(caURL: rt.profile.caURL, fetchedAt: at, servers: r.servers))
                if r.deviceUnrecognized && !quiet { info(ServerListing.unrecognizedWarning(deviceID: rt.settings.deviceID), profile: name) }
            } catch {
                if isLoginRequired(error) { sessionExpired(name, error) } else if !quiet { fail(error, profile: name) }
            }
        }
        rebuildServers()
    }

    /// Server hợp lệ (qua `SSHCommand.validate`) khớp ô tìm kiếm, gộp từ mọi CA sẵn sàng.
    public var visibleServers: [ServerEntry] {
        servers.filter { e in
            (try? SSHCommand.validate(e.server)) != nil && !ServerLogic.filterServers([e.server], query: query).isEmpty
        }
    }

    /// Số server bị loại vì dữ liệu CA không an toàn.
    public var rejectedServerCount: Int { servers.filter { (try? SSHCommand.validate($0.server)) == nil }.count }

    public func usableAccounts(_ s: MyServer) -> [MyAccount] { ServerLogic.usableAccounts(s, now: now()) }
    public func needsMFA(_ s: MyServer) -> Bool { ServerLogic.needsMFA(s, now: now()) }

    /// Trước khi cấp chứng chỉ hay mở ssh: CA của server phải đang sẵn sàng.
    private func readyRuntime(for profile: String) -> ProfileRuntime? {
        guard let rt = runtimes[profile] else {
            fail(ConnectError(message: MacLocalization.text("mac.ca.not_found", MacLocalization.clean(SSHCommand.clean(profile)))))
            return nil
        }
        guard stages[profile]?.isReady == true else {
            fail(ConnectError(message: MacLocalization.text("mac.device.not_ready", MacLocalization.clean(SSHCommand.clean(profile)), MacLocalization.clean(stages[profile]?.title ?? Stage.signedOut.title))))
            return nil
        }
        return rt
    }

    public func connect(server: ServerEntry, account: String) async {
        guard let rt = readyRuntime(for: server.profile) else { return }
        let name = SSHCommand.clean(server.server.name)
        busy = MacLocalization.text("mac.connect.preparing", MacLocalization.clean(name))
        defer { busy = nil }
        if let argv = rt.backend.sshInvocation(server: server.server.name, account: account) {
            do {
                rt.dir.purgeOldScripts()
                let script = try rt.dir.writeScript(SSHCommand.terminalScript(command: argv, title: "\(server.server.name):\(account) (CA \(server.profile)) — SSHTrust"))
                do { try await launcher.open(script: script) } catch {
                    try? FileManager.default.removeItem(at: script)
                    throw ConnectError(message: MacLocalization.text("mac.connect.terminal", MacLocalization.clean(error.localizedDescription)))
                }
                banner = nil
            } catch { fail(error, profile: server.profile) }
            return
        }
        do {
            let c = Connector(backend: rt.backend, dir: rt.dir, hostPattern: try await hostPatternSource(rt.profile), agent: rt.agent,
                              revocation: revocation, now: now)
            let plan = try await c.connect(server: server.server, account: account, deviceID: rt.settings.deviceID, launcher: launcher)
            banner = nil
            if plan.issuedNewCert { recomputeTray() }
        } catch {
            connectFailed(error, server: server)
        }
    }

    /// Xin chứng chỉ nếu cần rồi trả về lệnh ssh đầy đủ (đã trích dẫn nháy đơn) để dán vào terminal khác.
    /// Trả nil và hiện banner lỗi nếu không chuẩn bị được. Không mở Terminal.
    public func sshCommandLine(server: ServerEntry, account: String) async -> String? {
        guard let rt = readyRuntime(for: server.profile) else { return nil }
        busy = MacLocalization.text("mac.ssh.preparing", MacLocalization.clean(SSHCommand.clean(server.server.name)))
        defer { busy = nil }
        if let argv = rt.backend.sshInvocation(server: server.server.name, account: account) {
            banner = nil
            return argv.map(SSHCommand.shellQuote).joined(separator: " ")
        }
        do {
            let c = Connector(backend: rt.backend, dir: rt.dir, hostPattern: try await hostPatternSource(rt.profile), agent: rt.agent,
                              revocation: revocation, now: now)
            let plan = try await c.prepare(server: server.server, account: account, deviceID: rt.settings.deviceID)
            banner = nil
            if plan.issuedNewCert { recomputeTray() }
            return SSHCommand.displayCommand(args: plan.args)
        } catch {
            connectFailed(error, server: server)
            return nil
        }
    }

    private func connectFailed(_ error: Error, server: ServerEntry) {
        if isLoginRequired(error) { return sessionExpired(server.profile, error) }
        if let e = error as? CAError, e.code == "step_up_required", server.server.accounts.contains(where: { $0.sensitive }) {
            return fail(error, extra: " Đăng xuất rồi đăng nhập lại và hoàn tất MFA trong trình duyệt.", profile: server.profile)
        }
        fail(error, profile: server.profile)
    }

    // MARK: Nhật ký, thiết bị (CA đang chọn)

    public func loadAudit(more: Bool = false) async {
        guard let name = selectedProfile, let rt = runtimes[name], stage != .signedOut else { return }
        var q = AuditQuery(); q.limit = 50
        if more { guard let c = auditNextCursor else { return }; q.cursor = c }
        busy = MacLocalization.text("mac.audit.loading")
        defer { busy = nil }
        do {
            let p = try await rt.backend.audit(q)
            auditEvents = more ? auditEvents + p.events : p.events
            auditNextCursor = p.nextCursor
        } catch {
            if isLoginRequired(error) { sessionExpired(name, error) } else { fail(error, profile: name) }
        }
    }

    // MARK: Đăng xuất (CA đang chọn)

    /// Xóa token, cache, chứng chỉ, known_hosts, socket agent và khóa ghi ra đĩa của CA đang chọn. Khóa trong
    /// Keychain/Secure Enclave và id thiết bị được giữ nguyên để đăng nhập lại dùng lại thiết bị đã duyệt
    /// (xem `forgetDevice`). CA khác không bị ảnh hưởng.
    public func signOut() async {
        guard let name = selectedProfile, let rt = runtimes[name] else { return }
        loop?.cancel()
        try? await rt.backend.logout()
        rt.agent?.stop() // dọn socket và danh tính; ensureRunning dựng lại khi cần
        rt.dir.wipe()
        rt.devices = []; rt.servers = []; rt.fetchedAt = nil
        auditEvents = []; auditNextCursor = nil
        banner = nil
        stages[name] = .signedOut
        afterChange()
        startLoop()
    }

    /// Quên thiết bị của CA đang chọn: xóa khóa và thông tin thiết bị; lần sau phải đăng ký lại và chờ duyệt.
    public func forgetDevice() async {
        guard let name = selectedProfile, let rt = runtimes[name] else { return }
        await signOut()
        do { try rt.backend.deleteKeys() } catch { fail(error, profile: name); return }
        rt.settings.deviceID = ""; rt.settings.deviceName = ""; rt.settings.keyProtection = ""
        persist(rt)
        buildRuntimes() // chọn lại loại khóa theo cài đặt hiện tại
        await refreshProfile(name)
        afterChange()
        info(MacLocalization.text("mac.device.key_deleted"), profile: name)
    }

    /// Có gì để hủy ở CA đang chọn: đã ghi thiết bị hoặc loại khóa trên máy.
    public var canUnenroll: Bool { !settings.deviceID.isEmpty || !settings.keyProtection.isEmpty }

    /// Hủy đăng ký ở CA đang chọn (giống `sshtrust unenroll --ca <tên>`): thu hồi thiết bị ở CA TRƯỚC rồi mới xóa khóa.
    /// CA lỗi (mạng, hết phiên) thì giữ nguyên khóa để thử lại; thiết bị đã không còn ở CA (404) coi như đã thu hồi.
    /// `localOnly`: chỉ xóa cục bộ (dùng khi không đăng nhập được hoặc CA báo xung đột do khóa/thiết bị cũ).
    public func unenroll(localOnly: Bool = false) async {
        guard let name = selectedProfile, let rt = runtimes[name] else { return }
        if !localOnly, !settings.deviceID.isEmpty {
            busy = MacLocalization.text("mac.device.revoking")
            defer { busy = nil }
            do { try await rt.backend.revokeDevice(id: settings.deviceID) } catch {
                if let c = error as? CAError, c.code == "not_found" {
                    // Đã không còn trên CA: tiếp tục xóa cục bộ.
                } else if isLoginRequired(error) {
                    sessionExpired(name, error)
                    banner = Banner(text: label(MacLocalization.text("mac.device.revoke_login"), profile: name), kind: .error)
                    return
                } else {
                    fail(error, extra: MacLocalization.text("mac.device.revoke_failed"), profile: name)
                    return
                }
            }
        }
        let revoked = !localOnly && !settings.deviceID.isEmpty
        await forgetDevice()
        guard banner?.kind != .error else { return } // forgetDevice báo lỗi xóa khóa
        info(revoked
             ? MacLocalization.text("mac.device.unenrolled_remote")
             : MacLocalization.text("mac.device.unenrolled_local"), profile: name)
    }

    // MARK: Lỗi

    func isLoginRequired(_ e: Error) -> Bool {
        if let c = e as? CAError { return c.requiresLogin }
        if let o = e as? OIDCError, case .loginRequired = o { return true }
        return false
    }

    public static func message(for e: Error) -> String {
        switch e {
        case let c as CAError: return c.userMessage
        case let o as OIDCError: return o.userMessage
        case let l as LocalizedError: return l.errorDescription ?? "\(e)"
        default: return e.localizedDescription
        }
    }

    /// Khi có nhiều CA, thông điệp nêu CA gây ra nó.
    private func label(_ text: String, profile: String?) -> String {
        guard let profile, profiles.count > 1 else { return text }
        return "CA \(SSHCommand.clean(profile)): " + text
    }

    private func fail(_ e: Error, extra: String? = nil, profile: String? = nil) {
        banner = Banner(text: label(Self.message(for: e) + (extra ?? ""), profile: profile), kind: .error)
    }
    private func info(_ t: String, profile: String? = nil) { banner = Banner(text: label(t, profile: profile), kind: .info) }
    public func dismissBanner() { banner = nil }
}
