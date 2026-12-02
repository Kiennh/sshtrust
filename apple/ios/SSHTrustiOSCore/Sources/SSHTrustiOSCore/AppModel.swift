import Foundation
import SSHTrustKit

public struct Banner: Equatable, Sendable {
    public enum Kind: Sendable { case info, error }
    public var text: String
    public var kind: Kind
    /// Nút hành động kèm banner (vd đăng nhập lại ngay để step-up MFA).
    public var action: Action? = nil
    public enum Action: Sendable { case reauthenticate }
}

public struct ConnectError: Error, LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }
}

/// Lấy cấu hình CA (có cache). Tham số thứ hai `force`: bỏ cache còn hạn (đăng nhập, đổi CA).
public typealias ClientResolver = @Sendable (_ caURL: String, _ force: Bool) async throws -> DiscoveryResult

/// View-model của toàn app. Không phụ thuộc SwiftUI/UIKit nên test được.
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
    @Published public private(set) var busy: String?
    /// Chứng chỉ đã cấp trong phiên này, khóa `server:account`. Chỉ ở bộ nhớ.
    @Published public private(set) var held: [String: HeldCert] = [:]
    /// Cấu hình CA đang dùng (issuer, client_id, mẫu host). nil khi chưa lấy được từ CA.
    @Published public private(set) var client: ClientDiscovery?

    public let profile: DeviceProfile
    private let makeBackend: (AppSettings, ClientDiscovery) throws -> Backend
    private let resolveClient: ClientResolver
    private let defaults: UserDefaults
    private let now: @Sendable () -> Date
    private let pinStore: HostCAPinStore
    /// Kho bí mật (Keychain thật hoặc bản test) để xóa khóa/token theo profile.
    private let secrets: SecretStorage
    private var backend: Backend?
    private var loop: Task<Void, Never>?
    /// Khóa lỏng trên MainActor: chỉ MỘT thao tác đổi cấu hình (start, đăng nhập, apply CA/cài đặt, quên thiết bị) chạy
    /// tại một thời điểm. Không có khóa này, `apply` (đổi CA) chạy xen giữa `signIn` (đang chờ CA/trình duyệt) có thể bị
    /// `signIn` ghi đè backend/client của CA cũ sau khi đã đổi settings sang CA mới.
    private var configBusy = false

    private func withConfigLock<T>(_ body: () async throws -> T) async throws -> T {
        guard !configBusy else {
            throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.config.busy"))
        }
        configBusy = true
        defer { configBusy = false }
        return try await body()
    }

    /// Hook của `CAHub`: kiểm tra đổi CA (ví dụ URL đã thuộc profile khác) TRƯỚC khi đụng tới trạng thái; ném lỗi để hủy.
    public var validateCAURLChange: ((String) throws -> Void)?
    /// Hook của `CAHub`: sau khi đổi CA thành công, ghi URL mới vào danh sách profile.
    public var onCAURLChanged: ((String) -> Void)?

    /// Profile (CA) mà model này phục vụ. Mọi khóa lưu trữ đi theo scope này.
    public var scopeID: String { settings.scopeID }

    /// `resolveClient` mặc định là discovery thật (mạng + cache trong `defaults`). Test truyền bản giả.
    /// `scopeID` chọn profile (mặc định: profile cũ); `caURL`, nếu có, là URL của profile (ghi đè `caURL` đã lưu).
    public init(profile: DeviceProfile, makeBackend: @escaping (AppSettings, ClientDiscovery) throws -> Backend,
                resolveClient: ClientResolver? = nil,
                defaults: UserDefaults = .standard, managed: ManagedConfig? = nil, now: @escaping @Sendable () -> Date = { Date() },
                scopeID: String = CAScope.legacyID, caURL: String? = nil, secrets: SecretStorage = KeychainStorage()) {
        self.profile = profile; self.makeBackend = makeBackend; self.defaults = defaults; self.now = now
        self.secrets = secrets
        self.pinStore = HostCAPinStore(defaults: defaults)
        if let resolveClient {
            self.resolveClient = resolveClient
        } else {
            let live = ClientDiscoverer(defaults: defaults, now: now, scopeID: scopeID)
            self.resolveClient = { try await live.resolve(caURL: $0, force: $1) }
        }
        var s = AppSettings.load(defaults, managed: managed, scope: scopeID)
        if let caURL { s.caURL = TokenBinding.normalizeCAURL(caURL) }
        self.settings = s
    }

    deinit { loop?.cancel() }

    /// Khóa lịch sử lệnh của một server của CA này (tách theo CA: hai CA có thể cùng tên server).
    public func historyKey(serverName: String, account: String) -> String {
        CAScope.historyKey(serverName: serverName, account: account, scope: scopeID)
    }

    // MARK: Khởi động

    public func start(runLoop: Bool = true) async {
        do { try await withConfigLock { try await install(settings, force: false, known: nil) } } catch { backend = nil; client = nil; fail(error); return }
        loadCachedServers()
        await refreshStatus()
        if stage.isReady { await refreshServers() }
        if runLoop { startLoop() }
    }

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

    /// Một nhịp nền: poll trạng thái duyệt (5 giây khi đang chờ), làm mới server khi cache cũ.
    public func tick() async {
        switch stage {
        case .pending: await refreshStatus()
        case .ready:
            if lastFetch.map({ now().timeIntervalSince($0) >= 600 }) ?? true { await refreshServers(quiet: true) }
        default: break
        }
    }

    // MARK: Trạng thái

    public func refreshStatus() async {
        guard let b = backend else { return }
        guard await b.hasSession() else { stage = .signedOut; return }
        do {
            let list = try await b.devices()
            devices = list
            stage = Stage.resolve(signedIn: true, deviceID: settings.deviceID, devices: list, previous: stage)
            if stage.isReady { defaults.set(settings.deviceID, forKey: ServerCache.readyKey(scope: scopeID)) } else { defaults.removeObject(forKey: ServerCache.readyKey(scope: scopeID)) }
        } catch {
            if isLoginRequired(error) { sessionExpired(error); return }
            // CA không trả lời: giữ giả định gần nhất. Khởi động nguội khi CA sập thì dùng dấu "đã sẵn sàng" đã lưu,
            // không tụt về "chờ duyệt" (chỉ là trạng thái hiển thị; xin chứng chỉ mới vẫn cần CA).
            var prev: Stage? = stage
            if prev?.deviceID != settings.deviceID, defaults.string(forKey: ServerCache.readyKey(scope: scopeID)) == settings.deviceID {
                prev = .ready(deviceID: settings.deviceID)
            }
            stage = Stage.resolve(signedIn: true, deviceID: settings.deviceID, devices: nil, previous: prev)
            fail(error)
        }
    }

    // MARK: Onboarding

    public func signIn() async {
        // Đăng nhập: lấy lại cấu hình từ CA (issuer/client_id có thể đã đổi). Token của cấu hình cũ bị bỏ ở `hasSession`/`login`.
        // Giữ khóa cấu hình suốt lúc đăng nhập: `apply` đến giữa chừng phải chờ/bị từ chối, không đổi backend bên dưới.
        do {
            try await withConfigLock {
                busy = IOSCoreLocalization.text("ios.ca.configuring")
                defer { busy = nil }
                try await install(settings, force: true, known: nil)
                guard let b = backend else { return }
                busy = IOSCoreLocalization.text("ios.login.starting")
                do {
                    try await b.login()
                    banner = nil
                    await refreshStatus()
                    if stage.isReady { await refreshServers() }
                } catch let e as OIDCError where e == .cancelled {
                    info(IOSCoreLocalization.text("ios.login.cancelled"))
                } catch { fail(error) }
            }
        } catch { fail(error) }
    }

    /// Account `hardware_key_required` có dùng được từ máy này không: thiết bị đã enroll được CA công nhận (`attested` hiệu lực)
    /// và không phải khóa phần mềm. Chưa biết (chưa tải danh sách thiết bị) thì không khóa; CA vẫn là nơi quyết định.
    public var hardwareKeyUsable: Bool {
        guard let d = devices.first(where: { $0.id == settings.deviceID }) else { return true }
        return d.attested && d.keyProtection != KeyProtection.software.rawValue
    }

    /// Loại khóa đang dùng (khóa Secure Enclave không xuất được).
    public var keyProtection: KeyProtection { backend?.keyProtection ?? .software }
    /// Sự thật về loại khóa (đã/sẽ dùng) cho UI.
    public var keyStatus: KeyStatus { KeyStatus.make(settings: settings) }
    public var compatAvailable: Bool { keyProtection == .software }

    public var defaultDeviceName: String { settings.deviceName.isEmpty ? profile.defaultName : settings.deviceName }

    public func enroll(name: String) async {
        guard let b = backend else { return }
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !n.isEmpty, n.count <= 100 else { return fail(ConnectError(message: IOSCoreLocalization.text("ios.device.name_required"))) }
        busy = IOSCoreLocalization.text("ios.device.enrolling")
        defer { busy = nil }
        do {
            let d = try await b.enroll(name: n)
            settings.deviceID = d.id; settings.deviceName = n
            settings.keyProtection = b.keyProtection.rawValue
            settings.save(defaults)
            banner = nil
            await refreshStatus()
            if stage.isPending { info(IOSCoreLocalization.text("ios.device.pending")) }
        } catch {
            if isLoginRequired(error) { sessionExpired(error) } else { fail(error) }
        }
    }

    // MARK: Server

    public func refreshServers(quiet: Bool = false) async {
        guard let b = backend, stage.isReady else { return }
        if !quiet { busy = IOSCoreLocalization.text("ios.servers.loading") }
        defer { if !quiet { busy = nil } }
        do {
            let r = try await b.servers(deviceID: settings.deviceID)
            servers = r.servers
            lastFetch = now()
            ServerCache(caURL: settings.caURL, deviceID: settings.deviceID, fetchedAt: now(), servers: r.servers).save(defaults, scope: scopeID)
            if r.deviceUnrecognized && !quiet { info(ServerListing.unrecognizedWarning(deviceID: settings.deviceID)) }
        } catch {
            if isLoginRequired(error) { sessionExpired(error); return }
            if ServerCache.isCAUnavailable(error) {
                // CA sập: chứng chỉ còn hạn vẫn vào được server (sshd kiểm offline), nên giữ/dùng danh sách đã lưu.
                if servers.isEmpty { loadCachedServers() }
                if !quiet {
                    let when = lastFetch.map { " " + IOSCoreLocalization.text("ios.cache.at", Self.cacheTime.string(from: $0)) } ?? ""
                    let why = (error as? CAError).map { Self.unavailableReason($0) } ?? IOSCoreLocalization.text("ios.ca.unavailable")
                    info(IOSCoreLocalization.text("ios.cache.using", IOSCoreLocalization.clean(why), IOSCoreLocalization.clean(when)))
                }
            } else if !quiet { fail(error) }
        }
    }

    private static let cacheTime: DateFormatter = {
        let f = DateFormatter(); f.dateStyle = .short; f.timeStyle = .short; return f
    }()

    private static func unavailableReason(_ e: CAError) -> String {
        switch e {
        case .http(_, _, let status, _): return IOSCoreLocalization.text("ios.ca.http_error", status)
        default: return IOSCoreLocalization.text("ios.ca.unreachable")
        }
    }

    /// Nạp danh sách đã lưu (nếu cùng CA và thiết bị) khi chưa có gì trong bộ nhớ.
    private func loadCachedServers() {
        guard servers.isEmpty, let c = ServerCache.load(defaults, caURL: settings.caURL, deviceID: settings.deviceID, scope: scopeID) else { return }
        servers = c.servers; lastFetch = c.fetchedAt
    }

    public var visibleServers: [MyServer] {
        ServerLogic.filterServers(servers.filter { (try? Validation.validate($0)) != nil }, query: query)
    }

    public var rejectedServerCount: Int { servers.filter { (try? Validation.validate($0)) == nil }.count }
    public func usableAccounts(_ s: MyServer) -> [MyAccount] { ServerLogic.usableAccounts(s, now: now()) }

    public struct Row: Identifiable, Equatable {
        public let server: MyServer
        public let account: MyAccount
        public var id: String { server.id + "|" + account.account }
    }

    /// Danh sách phẳng `account@server` (đã lọc theo ô tìm kiếm).
    public var rows: [Row] {
        visibleServers.flatMap { s in usableAccounts(s).map { Row(server: s, account: $0) } }
    }

    public func heldCert(server: String, account: String) -> HeldCert? {
        held[Validation.principal(server: server, account: account)]
    }

    /// Mẫu host do CA cấp ("" = CA không cung cấp).
    public var hostPattern: String { client?.hostPattern ?? "" }
    /// Terminal nhúng chỉ mở khi CA cấp mẫu host: không có mẫu thì không xác minh được host key (không rơi về `*`).
    public var canConnectTerminal: Bool { !hostPattern.isEmpty }

    /// Xin chứng chỉ đúng principal `<server>:<account>` (dùng lại nếu còn >= 3 phút cho đúng khóa).
    @discardableResult
    public func requestCert(server: MyServer, account: String) async -> HeldCert? {
        guard let b = backend else { return nil }
        guard stage.isReady else { fail(ConnectError(message: IOSCoreLocalization.text("ios.device.not_ready", IOSCoreLocalization.clean(stage.title)))); return nil }
        busy = IOSCoreLocalization.text("ios.certificate.requesting", IOSCoreLocalization.clean(account), IOSCoreLocalization.clean(server.name))
        defer { busy = nil }
        do {
            try Validation.validate(server)
            let acc = try ServerLogic.pickAccount(server, want: account, now: now())
            let principal = Validation.principal(server: server.name, account: acc.account)
            let pub = try b.userPublicKey()
            if let h = held[principal], h.cert.covers(key: pub, principal: principal, now: now(), minLeft: Validation.minCertLife) {
                banner = nil
                return h
            }
            guard !settings.deviceID.isEmpty else { throw ConnectError(message: IOSCoreLocalization.text("ios.device.not_enrolled")) }
            let r = try await b.sign(deviceID: settings.deviceID, principal: principal)
            guard r.cert.principals.contains(principal) else {
                throw ConnectError(message: IOSCoreLocalization.text("ios.certificate.principal_missing", IOSCoreLocalization.clean(principal), IOSCoreLocalization.clean(r.cert.principals.joined(separator: ", "))))
            }
            let h = HeldCert(server: server.name, account: acc.account, principal: principal,
                             authorizedKey: r.authorizedKey, cert: r.cert, hostCA: r.hostCA)
            held[principal] = h
            banner = nil
            return h
        } catch ServerLogic.PickError.noAccess {
            fail(ConnectError(message: IOSCoreLocalization.text("ios.access.none", IOSCoreLocalization.clean(server.name))))
        } catch ServerLogic.PickError.noSuchAccount {
            fail(ConnectError(message: IOSCoreLocalization.text("ios.access.account_denied", IOSCoreLocalization.clean(account), IOSCoreLocalization.clean(server.name))))
        } catch {
            if isLoginRequired(error) { sessionExpired(error) }
            else if let e = error as? CAError, e.code == "step_up_required", server.accounts.contains(where: { $0.sensitive }) {
                fail(error, extra: " " + IOSCoreLocalization.text("ios.login.mfa_hint"))
                banner?.action = .reauthenticate
            } else { fail(error) }
        }
        return nil
    }

    /// Xuất khóa TẠM + chứng chỉ + known_hosts. Chỉ khi chế độ tương thích đang bật và khóa thiết bị là khóa phần mềm.
    /// Mỗi lần gọi sinh một khóa mới và xin một chứng chỉ mới cho khóa đó; khóa không được lưu ở đâu cả.
    public func exportBundle(server: MyServer, account: String) async -> CompatBundle? {
        if keyProtection == .secureEnclave {
            fail(ConnectError(message: CompatWarning.secureEnclaveBody))
            return nil
        }
        guard settings.compatMode else {
            fail(ConnectError(message: IOSCoreLocalization.text("ios.compat.disabled")))
            return nil
        }
        guard let b = backend else { return nil }
        guard stage.isReady, !settings.deviceID.isEmpty else { fail(ConnectError(message: IOSCoreLocalization.text("ios.app.device_not_ready", String(describing: stage.title)))); return nil }
        busy = IOSCoreLocalization.text("ios.app.temp_key_requesting")
        defer { busy = nil }
        do {
            try Validation.validate(server)
            let acc = try ServerLogic.pickAccount(server, want: account, now: now())
            let principal = Validation.principal(server: server.name, account: acc.account)
            let x = try await b.issueExportKey(deviceID: settings.deviceID, principal: principal)
            guard x.issued.cert.principals.contains(principal) else {
                throw ConnectError(message: IOSCoreLocalization.text("ios.app.principal_not_issued", String(describing: principal), String(describing: Validation.clean(x.issued.cert.principals.joined(separator: ", ")))))
            }
            guard x.issued.cert.covers(key: x.publicKey, principal: principal, now: now(), minLeft: 1) else {
                throw ConnectError(message: IOSCoreLocalization.text("ios.app.cert_mismatch"))
            }
            let kh = KnownHostsDecision.evaluate(hostCA: x.issued.hostCA, pattern: hostPattern, caURL: settings.caURL,
                                                 managedFingerprint: settings.managed.hostCAFingerprint, pins: pinStore)
            switch kh {
            case .refuse(let m): fail(ConnectError(message: m))
            case .allow(_, let fp, let first):
                if first { info(IOSCoreLocalization.text("ios.host_ca.pinned_first_use", String(describing: fp))) } else { banner = nil }
            }
            return CompatBundle(privateKeyPEM: x.privateKeyPEM,
                                certificate: x.issued.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines),
                                knownHosts: kh.line, knownHostsIssue: kh.refusal,
                                stem: "sshtrust_\(server.name)_\(acc.account)")
        } catch ServerLogic.PickError.noAccess {
            fail(ConnectError(message: IOSCoreLocalization.text("ios.access.none", IOSCoreLocalization.clean(server.name))))
        } catch ServerLogic.PickError.noSuchAccount {
            fail(ConnectError(message: IOSCoreLocalization.text("ios.access.account_denied", IOSCoreLocalization.clean(account), IOSCoreLocalization.clean(server.name))))
        } catch {
            if isLoginRequired(error) { sessionExpired(error) } else { fail(error) }
        }
        return nil
    }

    /// Chuẩn bị mở terminal nhúng: xin (hoặc dùng lại) chứng chỉ đúng principal `<server>:<account>`, quyết định có tin
    /// host CA không (ghim TOFU/cấp sẵn, mẫu host do CA cấp), và lấy khóa thiết bị để ký trực tiếp. nil nếu thất bại
    /// (lý do nằm ở `banner`). Hết hạn chứng chỉ thì phải gọi lại để xin chứng chỉ mới; phiên đang mở không tái xác thực.
    public func prepareTerminal(server: MyServer, account: String) async -> TerminalTarget? {
        guard let b = backend else { return nil }
        // Kiểm tra mẫu host TRƯỚC khi xin chứng chỉ: không có mẫu thì không kết nối, không cần cấp chứng chỉ vô ích.
        guard canConnectTerminal else { fail(ConnectError(message: TerminalText.needsHostPattern)); return nil }
        // Mẫu quá rộng (vd `*`, chỉ ký tự đại diện) bị từ chối tại đây, trước khi xin chứng chỉ; không rơi về `*`.
        guard HostPattern.isAcceptable(hostPattern) else { fail(ConnectError(message: HostPattern.rejectionMessage)); return nil }
        // address không hợp lệ (dữ liệu CA chưa kiểm, hoặc gọi trực tiếp không qua danh sách): không nối tới đâu cả.
        guard server.address.isEmpty || ServerLogic.isSafeAddress(server.address) else {
            fail(ConnectError(message: IOSCoreLocalization.text("ios.app.address_invalid", String(describing: Validation.clean(server.name)))))
            return nil
        }
        guard let h = await requestCert(server: server, account: account) else { return nil }
        switch TerminalHostTrust.evaluate(hostCA: h.hostCA, pattern: hostPattern, caURL: settings.caURL,
                                          managedFingerprint: settings.managed.hostCAFingerprint, pins: pinStore) {
        case .failure(let e):
            fail(e)
            return nil
        case .success(let trusted):
            do {
                let key = try b.userSigningKey()
                // Khớp khóa/principal đã kiểm ở requestCert và được kiểm lại ở tầng terminal (KeyBridge) trước khi hỏi Face ID.
                guard h.cert.isValid(now: now()) else {
                    throw ConnectError(message: IOSCoreLocalization.text("ios.app.cert_expired_retry"))
                }
                let note = trusted.firstUse ? IOSCoreLocalization.text("ios.host_ca.pinned_first_use", String(describing: trusted.key.fingerprint)) : nil
                if let note { info(note) } else { banner = nil }
                // Nối TCP tới address (nếu có); hostname vẫn là định danh kiểm host certificate.
                return TerminalTarget(serverName: server.name, host: server.hostname, address: server.address, port: server.port,
                                      account: h.account,
                                      principal: h.principal, certificateLine: h.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines),
                                      signingKey: key, hostCA: trusted.key, hostPattern: hostPattern, firstUseNote: note)
            } catch { fail(error); return nil }
        }
    }

    /// Xóa ghim host CA của CA hiện tại (chỉ khi quản trị viên xác nhận đã đổi CA).
    public func resetHostCAPin() {
        pinStore.clear(forCA: settings.caURL)
        info(IOSCoreLocalization.text("ios.host_ca.pin_cleared"))
    }
    public var hostCAPin: String? { pinStore.pin(forCA: settings.caURL) }

    // MARK: Nhật ký

    public func loadAudit(more: Bool = false) async {
        guard let b = backend, stage != .signedOut else { return }
        var q = AuditQuery(); q.limit = 50
        if more { guard let c = auditNextCursor else { return }; q.cursor = c }
        busy = IOSCoreLocalization.text("ios.app.audit_loading")
        defer { busy = nil }
        do {
            let p = try await b.audit(q)
            auditEvents = more ? auditEvents + p.events : p.events
            auditNextCursor = p.nextCursor
        } catch {
            if isLoginRequired(error) { sessionExpired(error) } else { fail(error) }
        }
    }

    // MARK: Đăng xuất

    /// Xóa token và mọi dữ liệu trong bộ nhớ. Khóa trong Keychain và id thiết bị được giữ (xem `forgetDevice`).
    public func signOut() async {
        loop?.cancel()
        try? await backend?.logout()
        ServerCache.clear(defaults, scope: scopeID)
        servers = []; lastFetch = nil; devices = []; auditEvents = []; auditNextCursor = nil; query = ""; held = [:]
        banner = nil
        stage = .signedOut
        startLoop()
    }

    /// Xóa MỌI dữ liệu của profile này trên máy: đăng xuất, token, khóa, cache, cài đặt và ghim host CA (dùng khi xóa CA).
    /// Ném lỗi nếu Keychain không xóa được: khi đó không xóa dở, profile giữ nguyên để thử lại.
    public func discardProfileData() async throws {
        try await withConfigLock {
            loop?.cancel()
            try? await backend?.logout()
            try CAScope.wipeSecrets(scope: scopeID, storage: secrets)
            pinStore.clear(forCA: settings.caURL)
            CAScope.removeState(defaults, scope: scopeID)
            ClientDiscoverer.forgetCache(defaults: defaults, scopeID: scopeID)
            backend = nil; client = nil
            servers = []; lastFetch = nil; devices = []; auditEvents = []; auditNextCursor = nil; query = ""; held = [:]
            banner = nil
            stage = .signedOut
        }
    }

    public func forgetDevice() async {
        do {
            try await withConfigLock {
                await signOut()
                try backend?.deleteKeys()
                settings.deviceID = ""; settings.deviceName = ""; settings.keyProtection = ""
                settings.save(defaults)
                // chọn lại loại khóa theo cài đặt hiện tại
                backend = client.flatMap { try? makeBackend(settings, $0) }
                info(IOSCoreLocalization.text("ios.app.device_wiped"))
            }
        } catch { fail(error) }
    }

    // MARK: Cài đặt

    /// Lưu cấu hình đã kiểm tra. Đổi CA thì phải đăng nhập lại vì token thuộc môi trường cũ.
    /// true khi lưu `new` sẽ đổi CA (UI phải hiện hộp xác nhận host đích trước).
    public func needsEndpointConfirmation(_ new: AppSettings) -> Bool {
        var n = new; n.applyManaged(settings.managed)
        return !n.sameEndpoints(as: settings)
    }

    /// Đổi CA thủ công (không phải giá trị cấp sẵn) phải kèm `confirmedEndpoints: true`, nghĩa là UI đã hiện
    /// host đích và người dùng đồng ý. Trường cấp sẵn luôn bị ghi đè về giá trị cấp sẵn, bất kể `new` chứa gì.
    /// Đổi CA: lấy cấu hình từ CA mới TRƯỚC khi thay đổi gì; CA mới không trả lời được thì giữ nguyên cài đặt cũ.
    public func apply(settings new0: AppSettings, confirmedEndpoints: Bool = false) async throws {
        try await withConfigLock { try await applyLocked(new0, confirmedEndpoints: confirmedEndpoints) }
    }

    private func applyLocked(_ new0: AppSettings, confirmedEndpoints: Bool) async throws {
        var new = new0
        new.applyManaged(settings.managed)
        new.caURL = TokenBinding.normalizeCAURL(new.caURL)
        try new.validate()
        let changedCA = !new.sameEndpoints(as: settings)
        if changedCA && !confirmedEndpoints {
            throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.app.ca_change_confirm", String(describing: new.caHost)))
        }
        if changedCA { try validateCAURLChange?(new.caURL) }
        var s = new
        if changedCA { s.deviceID = ""; s.deviceName = ""; s.keyProtection = "" }
        let known = changedCA ? nil : client
        let built = try await buildBackend(s, force: true, known: known)
        if s.compatMode && built.backend.keyProtection == .secureEnclave {
            throw AppSettings.Invalid(message: KeyStatus.make(settings: s, protection: built.backend.keyProtection).compatExplanation(compatOn: true))
        }
        if changedCA {
            await signOut()   // đăng xuất phiên của CA cũ bằng backend cũ trước khi đổi
            // Khóa của CA cũ không được dùng lại cho CA mới (enroll riêng ở từng CA): xóa theo profile, không phụ thuộc
            // backend cũ (có thể chưa dựng được). Lỗi xóa thì DỪNG, không để enroll CA mới đọc lại khóa cũ.
            try CAScope.wipeSecrets(scope: scopeID, storage: secrets)
            ClientDiscoverer.forgetCache(defaults: defaults, scopeID: scopeID)
        }
        if !s.compatMode { held = [:] }
        settings = s
        settings.save(defaults)
        client = built.client
        backend = built.backend
        if changedCA { onCAURLChanged?(s.caURL) }
        if let n = built.notice { info(n) }
        await refreshStatus()
    }

    // MARK: Cấu hình từ CA

    /// Lấy cấu hình từ CA rồi dựng backend (chưa đổi trạng thái). `known` dùng thay cho việc hỏi CA.
    private func buildBackend(_ s: AppSettings, force: Bool, known: ClientDiscovery?) async throws
        -> (client: ClientDiscovery, backend: Backend, notice: String?) {
        try s.validate()
        let cfg: ClientDiscovery
        let notice: String?
        if let known {
            cfg = known; notice = nil
        } else {
            let r = try await resolveClient(s.caURL.trimmingCharacters(in: .whitespacesAndNewlines), force)
            cfg = r.config; notice = r.notice
        }
        return (cfg, try makeBackend(s, cfg), notice)
    }

    /// Cài cấu hình CA đang dùng (khởi động, đăng nhập). Lỗi: giữ backend = nil và ném lỗi cho người gọi.
    private func install(_ s: AppSettings, force: Bool, known: ClientDiscovery?) async throws {
        let built = try await buildBackend(s, force: force, known: known)
        client = built.client
        backend = built.backend
        if let n = built.notice { info(n) }
    }

    // MARK: Lỗi

    func isLoginRequired(_ e: Error) -> Bool {
        if let c = e as? CAError { return c.requiresLogin }
        if let o = e as? OIDCError, case .loginRequired = o { return true }
        return false
    }

    private func sessionExpired(_ e: Error) { stage = .signedOut; fail(e) }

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
