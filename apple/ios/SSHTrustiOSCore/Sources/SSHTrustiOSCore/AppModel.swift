import Foundation
import SSHTrustKit

public struct Banner: Equatable, Sendable {
    public enum Kind: Sendable { case info, error }
    public var text: String
    public var kind: Kind
}

public struct ConnectError: Error, LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }
}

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

    public let profile: DeviceProfile
    private let makeBackend: (AppSettings) throws -> Backend
    private let defaults: UserDefaults
    private let now: @Sendable () -> Date
    private let pinStore: HostCAPinStore
    private var backend: Backend?
    private var loop: Task<Void, Never>?

    public init(profile: DeviceProfile, makeBackend: @escaping (AppSettings) throws -> Backend,
                defaults: UserDefaults = .standard, managed: ManagedConfig? = nil, now: @escaping @Sendable () -> Date = { Date() }) {
        self.profile = profile; self.makeBackend = makeBackend; self.defaults = defaults; self.now = now
        self.pinStore = HostCAPinStore(defaults: defaults)
        self.settings = AppSettings.load(defaults, managed: managed)
    }

    deinit { loop?.cancel() }

    // MARK: Khởi động

    public func start(runLoop: Bool = true) async {
        do { backend = try makeBackend(settings) } catch { backend = nil; fail(error); return }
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
        } catch {
            if isLoginRequired(error) { sessionExpired(error); return }
            stage = Stage.resolve(signedIn: true, deviceID: settings.deviceID, devices: nil, previous: stage)
            fail(error)
        }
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
            if stage.isReady { await refreshServers() }
        } catch let e as OIDCError where e == .cancelled {
            info("Đã hủy đăng nhập.")
        } catch { fail(error) }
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
        guard !n.isEmpty, n.count <= 100 else { return fail(ConnectError(message: "Tên thiết bị không được để trống (tối đa 100 ký tự).")) }
        busy = "Đang đăng ký thiết bị…"
        defer { busy = nil }
        do {
            let d = try await b.enroll(name: n)
            settings.deviceID = d.id; settings.deviceName = n
            settings.keyProtection = b.keyProtection.rawValue
            settings.save(defaults)
            banner = nil
            await refreshStatus()
            if stage.isPending { info("Đã đăng ký. Chờ admin duyệt thiết bị; app tự kiểm tra lại mỗi 5 giây.") }
        } catch {
            if isLoginRequired(error) { sessionExpired(error) } else { fail(error) }
        }
    }

    // MARK: Server

    public func refreshServers(quiet: Bool = false) async {
        guard let b = backend, stage.isReady else { return }
        if !quiet { busy = "Đang tải danh sách server…" }
        defer { if !quiet { busy = nil } }
        do {
            let r = try await b.servers(deviceID: settings.deviceID)
            servers = r.servers
            lastFetch = now()
            if r.deviceUnrecognized && !quiet { info(ServerListing.unrecognizedWarning(deviceID: settings.deviceID)) }
        } catch {
            if isLoginRequired(error) { sessionExpired(error) } else if !quiet { fail(error) }
        }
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

    /// Xin chứng chỉ đúng principal `<server>:<account>` (dùng lại nếu còn >= 3 phút cho đúng khóa).
    @discardableResult
    public func requestCert(server: MyServer, account: String) async -> HeldCert? {
        guard let b = backend else { return nil }
        guard stage.isReady else { fail(ConnectError(message: "Thiết bị chưa sẵn sàng: \(stage.title).")); return nil }
        busy = "Đang xin chứng chỉ cho \(Validation.clean(account))@\(Validation.clean(server.name))…"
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
            guard !settings.deviceID.isEmpty else { throw ConnectError(message: "Thiết bị chưa đăng ký.") }
            let r = try await b.sign(deviceID: settings.deviceID, principal: principal)
            guard r.cert.principals.contains(principal) else {
                throw ConnectError(message: "CA không cấp principal \(principal) (chỉ cấp: \(Validation.clean(r.cert.principals.joined(separator: ", ")))). Quyền có thể vừa thay đổi, hoặc server prod không cấp cho khóa phần mềm.")
            }
            let h = HeldCert(server: server.name, account: acc.account, principal: principal,
                             authorizedKey: r.authorizedKey, cert: r.cert, hostCA: r.hostCA)
            held[principal] = h
            banner = nil
            return h
        } catch ServerLogic.PickError.noAccess {
            fail(ConnectError(message: "Bạn không còn quyền nào trên \(Validation.clean(server.name)). Hãy làm mới danh sách."))
        } catch ServerLogic.PickError.noSuchAccount {
            fail(ConnectError(message: "Bạn không có quyền dùng account \(Validation.clean(account)) trên \(Validation.clean(server.name))."))
        } catch {
            if isLoginRequired(error) { sessionExpired(error) }
            else if let e = error as? CAError, e.code == "step_up_required", server.accounts.contains(where: { $0.sensitive }) {
                fail(error, extra: " Đăng xuất rồi đăng nhập lại và hoàn tất MFA trong trình duyệt.")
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
            fail(ConnectError(message: "Chế độ tương thích đang tắt. Bật trong Cài đặt nếu muốn dùng app SSH khác."))
            return nil
        }
        guard let b = backend else { return nil }
        guard stage.isReady, !settings.deviceID.isEmpty else { fail(ConnectError(message: "Thiết bị chưa sẵn sàng: \(stage.title).")); return nil }
        busy = "Đang tạo khóa tạm và xin chứng chỉ…"
        defer { busy = nil }
        do {
            try Validation.validate(server)
            let acc = try ServerLogic.pickAccount(server, want: account, now: now())
            let principal = Validation.principal(server: server.name, account: acc.account)
            let x = try await b.issueExportKey(deviceID: settings.deviceID, principal: principal)
            guard x.issued.cert.principals.contains(principal) else {
                throw ConnectError(message: "CA không cấp principal \(principal) cho khóa tạm (chỉ cấp: \(Validation.clean(x.issued.cert.principals.joined(separator: ", ")))).")
            }
            guard x.issued.cert.covers(key: x.publicKey, principal: principal, now: now(), minLeft: 1) else {
                throw ConnectError(message: "Chứng chỉ CA trả về không khớp khóa tạm hoặc đã hết hạn; không xuất.")
            }
            let kh = KnownHostsDecision.evaluate(hostCA: x.issued.hostCA, pattern: settings.hostPattern, caURL: settings.caURL,
                                                 managedFingerprint: settings.managed.hostCAFingerprint, pins: pinStore)
            switch kh {
            case .refuse(let m): fail(ConnectError(message: m))
            case .allow(_, let fp, let first):
                if first { info("Đã ghim host CA lần đầu: \(fp). Lần sau host CA khác sẽ bị từ chối.") } else { banner = nil }
            }
            return CompatBundle(privateKeyPEM: x.privateKeyPEM,
                                certificate: x.issued.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines),
                                knownHosts: kh.line, knownHostsIssue: kh.refusal,
                                stem: "sshtrust_\(server.name)_\(acc.account)")
        } catch ServerLogic.PickError.noAccess {
            fail(ConnectError(message: "Bạn không còn quyền nào trên \(Validation.clean(server.name)). Hãy làm mới danh sách."))
        } catch ServerLogic.PickError.noSuchAccount {
            fail(ConnectError(message: "Bạn không có quyền dùng account \(Validation.clean(account)) trên \(Validation.clean(server.name))."))
        } catch {
            if isLoginRequired(error) { sessionExpired(error) } else { fail(error) }
        }
        return nil
    }

    /// Chuẩn bị mở terminal nhúng: xin (hoặc dùng lại) chứng chỉ đúng principal `<server>:<account>`, quyết định có tin
    /// host CA không (ghim TOFU/cấp sẵn, mẫu host cụ thể), và lấy khóa thiết bị để ký trực tiếp. nil nếu thất bại
    /// (lý do nằm ở `banner`). Hết hạn chứng chỉ thì phải gọi lại để xin chứng chỉ mới; phiên đang mở không tái xác thực.
    public func prepareTerminal(server: MyServer, account: String) async -> TerminalTarget? {
        guard let b = backend else { return nil }
        guard let h = await requestCert(server: server, account: account) else { return nil }
        switch TerminalHostTrust.evaluate(hostCA: h.hostCA, pattern: settings.hostPattern, caURL: settings.caURL,
                                          managedFingerprint: settings.managed.hostCAFingerprint, pins: pinStore) {
        case .failure(let e):
            fail(e)
            return nil
        case .success(let trusted):
            do {
                let key = try b.userSigningKey()
                // Khớp khóa/principal đã kiểm ở requestCert và được kiểm lại ở tầng terminal (KeyBridge) trước khi hỏi Face ID.
                guard h.cert.isValid(now: now()) else {
                    throw ConnectError(message: "Chứng chỉ đã hết hạn hoặc chưa có hiệu lực. Hãy thử lại để xin chứng chỉ mới.")
                }
                let note = trusted.firstUse ? "Đã ghim host CA lần đầu: \(trusted.key.fingerprint). Lần sau host CA khác sẽ bị từ chối." : nil
                if let note { info(note) } else { banner = nil }
                return TerminalTarget(serverName: server.name, host: server.hostname, port: server.port, account: h.account,
                                      principal: h.principal, certificateLine: h.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines),
                                      signingKey: key, hostCA: trusted.key, hostPattern: settings.hostPattern, firstUseNote: note)
            } catch { fail(error); return nil }
        }
    }

    /// Xóa ghim host CA của CA hiện tại (chỉ khi quản trị viên xác nhận đã đổi CA).
    public func resetHostCAPin() {
        pinStore.clear(forCA: settings.caURL)
        info("Đã xóa ghim host CA; lần xuất kế tiếp sẽ ghim lại.")
    }
    public var hostCAPin: String? { pinStore.pin(forCA: settings.caURL) }

    // MARK: Nhật ký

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
            if isLoginRequired(error) { sessionExpired(error) } else { fail(error) }
        }
    }

    // MARK: Đăng xuất

    /// Xóa token và mọi dữ liệu trong bộ nhớ. Khóa trong Keychain và id thiết bị được giữ (xem `forgetDevice`).
    public func signOut() async {
        loop?.cancel()
        try? await backend?.logout()
        servers = []; lastFetch = nil; devices = []; auditEvents = []; auditNextCursor = nil; query = ""; held = [:]
        banner = nil
        stage = .signedOut
        startLoop()
    }

    public func forgetDevice() async {
        await signOut()
        do { try backend?.deleteKeys() } catch { fail(error); return }
        settings.deviceID = ""; settings.deviceName = ""; settings.keyProtection = ""
        settings.save(defaults)
        backend = try? makeBackend(settings) // chọn lại loại khóa theo cài đặt hiện tại
        info("Đã xóa khóa và thông tin thiết bị trên máy này.")
    }

    // MARK: Cài đặt

    /// Lưu cấu hình đã kiểm tra. Đổi CA/Keycloak thì phải đăng nhập lại vì token thuộc môi trường cũ.
    /// true khi lưu `new` sẽ đổi CA/Issuer (UI phải hiện hộp xác nhận host đích trước).
    public func needsEndpointConfirmation(_ new: AppSettings) -> Bool {
        var n = new; n.applyManaged(settings.managed)
        return !n.sameEndpoints(as: settings)
    }

    /// Đổi CA/Issuer thủ công (không phải giá trị cấp sẵn) phải kèm `confirmedEndpoints: true`, nghĩa là UI đã hiện
    /// host đích và người dùng đồng ý. Trường cấp sẵn luôn bị ghi đè về giá trị cấp sẵn, bất kể `new` chứa gì.
    public func apply(settings new0: AppSettings, confirmedEndpoints: Bool = false) async throws {
        var new = new0
        new.applyManaged(settings.managed)
        try new.validate()
        if !new.sameEndpoints(as: settings) && !confirmedEndpoints {
            let h = new.endpointHosts
            throw AppSettings.Invalid(message: "Đổi CA/Issuer cần xác nhận: CA = \(h.ca), Issuer = \(h.issuer).")
        }
        let changedEnv = new.caURL != settings.caURL || new.issuer != settings.issuer || new.clientID != settings.clientID
        var s = new
        if changedEnv { s.deviceID = ""; s.deviceName = ""; s.keyProtection = "" }
        let newBackend = try makeBackend(s)
        if s.compatMode && newBackend.keyProtection == .secureEnclave {
            throw AppSettings.Invalid(message: KeyStatus.make(settings: s, protection: newBackend.keyProtection).compatExplanation(compatOn: true))
        }
        if changedEnv { await signOut() }
        if !s.compatMode { held = [:] }
        settings = s
        settings.save(defaults)
        backend = newBackend
        await refreshStatus()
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
