import Combine
import Foundation
import SSHTrustKit

/// Một CA trên màn hình (một nhóm "gộp theo CA"): profile và model của nó.
@MainActor
public struct CASection {
    public let profile: CAProfile
    public let model: AppModel
    /// Khóa ổn định cho `ForEach` (không dùng `Identifiable` vì struct này thuộc MainActor).
    public var id: String { profile.id }
    public var rows: [AppModel.Row] { model.rows }
}

/// Nhiều CA trên một máy. Mỗi profile có đúng một `AppModel`; mọi trạng thái (token, khóa, device ID, cache, ghim,
/// lịch sử lệnh) đã cô lập theo profile (`CAScope`), nên thao tác trên một CA luôn nhắm đúng model của CA đó.
/// Hub chỉ làm hai việc: giữ danh sách profile (lưu UserDefaults) và gộp phần hiển thị. Không gọi mạng khi khởi tạo.
@MainActor
public final class CAHub: ObservableObject {
    @Published public private(set) var profiles: [CAProfile]
    /// Từ khóa tìm kiếm chung: áp cho mọi CA.
    @Published public var query = "" {
        didSet { for m in models.values { m.query = query } }
    }

    private let defaults: UserDefaults
    private let managed: ManagedConfig
    private let history: CommandHistoryStore?
    private let makeModel: (CAProfile, ManagedConfig) -> AppModel
    private var models: [String: AppModel] = [:]
    /// Chuyển `objectWillChange` của từng model lên hub, để giao diện gộp cập nhật khi bất kỳ CA nào đổi.
    private var forwarders: [String: AnyCancellable] = [:]

    /// `makeModel` dựng `AppModel` cho một profile với cấu hình cấp sẵn đã lọc đúng cho profile đó
    /// (`ca_url` khóa URL; `host_ca_fingerprint` chỉ cho CA chính). Model phải có `scopeID == profile.id`.
    public init(defaults: UserDefaults = .standard, managed: ManagedConfig = ManagedConfig(), history: CommandHistoryStore? = nil,
                makeModel: @escaping (CAProfile, ManagedConfig) -> AppModel) {
        self.defaults = defaults
        self.managed = managed
        self.history = history
        self.makeModel = makeModel
        self.profiles = CAProfileStore.load(defaults, managed: managed)
        for p in profiles { attach(p) }
    }

    // MARK: Truy cập

    public func model(_ id: String) -> AppModel? { models[id] }
    public func profile(_ id: String) -> CAProfile? { profiles.first { $0.id == id } }

    /// Các CA theo đúng thứ tự profile; dùng cho danh sách server gộp.
    public var sections: [CASection] {
        profiles.compactMap { p in models[p.id].map { CASection(profile: p, model: $0) } }
    }

    /// Cấu hình cấp sẵn áp cho một profile: khóa URL nếu do MDM cấp; host CA fingerprint chỉ cho `ca_url` (CA chính).
    public func managedConfig(for p: CAProfile) -> ManagedConfig {
        guard p.managed else { return ManagedConfig() }
        let primary = managed.caURL.map { CAProfileStore.same($0, p.caURL) } ?? false
        return ManagedConfig(caURL: p.caURL, hostCAFingerprint: primary ? managed.hostCAFingerprint : nil)
    }

    // MARK: Vòng đời

    /// Khởi động mọi CA song song: một CA treo hoặc lỗi không chặn các CA còn lại.
    public func start() async {
        await withTaskGroup(of: Void.self) { group in
            for m in models.values { group.addTask { @MainActor in await m.start() } }
        }
    }

    /// Kéo làm mới mọi CA (trạng thái và danh sách server), song song.
    public func refreshAll() async {
        await withTaskGroup(of: Void.self) { group in
            for m in models.values {
                group.addTask { @MainActor in
                    await m.refreshStatus()
                    await m.refreshServers()
                }
            }
        }
    }

    // MARK: Quản lý profile

    /// Thêm CA. `name` rỗng thì lấy nhãn đầu của host. URL phải qua đúng luật https (http chỉ máy dev bản Debug)
    /// và chưa có trong danh sách. Model được khởi động để lấy cấu hình từ CA; chưa đăng nhập.
    @discardableResult
    public func addProfile(name: String, caURL: String) async throws -> CAProfile {
        let url = TokenBinding.normalizeCAURL(caURL)
        _ = try AppSettings.parseURL(url, what: IOSCoreLocalization.text("ios.ca.address_label"), policy: .current)
        if profiles.contains(where: { CAProfileStore.same($0.caURL, url) }) {
            throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.ca.already_listed", String(describing: url)))
        }
        let display = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? CAScope.uniqueName(CAScope.defaultName(for: url), among: profiles.map(\.name))
            : try checkedName(name, excluding: nil)
        let p = CAProfile(id: CAScope.newID(avoiding: profiles.map(\.id)), name: display, caURL: url)
        profiles.append(p)
        CAProfileStore.save(profiles, defaults)
        attach(p)
        await models[p.id]?.start()
        return p
    }

    /// Đổi tên hiển thị. CA do MDM cấp không đổi được tên.
    public func renameProfile(_ id: String, to name: String) throws {
        guard let i = profiles.firstIndex(where: { $0.id == id }) else { return }
        guard !profiles[i].managed else { throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.ca.managed_no_rename")) }
        profiles[i].name = try checkedName(name, excluding: id)
        CAProfileStore.save(profiles, defaults)
    }

    /// Xóa CA: đăng xuất, xóa token, khóa, cache, cài đặt, ghim host CA và lịch sử lệnh của CA đó. CA khác không bị ảnh hưởng.
    /// Lỗi Keychain thì ném lỗi và giữ nguyên profile để thử lại. CA do MDM cấp không xóa được.
    public func removeProfile(_ id: String) async throws {
        guard let p = profile(id) else { return }
        guard !p.managed else { throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.ca.managed_no_delete")) }
        if let m = models[id] { try await m.discardProfileData() }
        history?.removeKeys(withPrefix: CAScope.historyPrefix(scope: id))
        forwarders[id] = nil
        models[id] = nil
        profiles.removeAll { $0.id == id }
        CAProfileStore.save(profiles, defaults)
    }

    // MARK: Nội bộ

    private func attach(_ p: CAProfile) {
        let m = makeModel(p, managedConfig(for: p))
        assert(m.scopeID == p.id, "AppModel của profile \(p.id) phải dùng đúng scope")
        m.query = query
        m.validateCAURLChange = { [weak self] url in try self?.checkURLChange(url, for: p.id) }
        m.onCAURLChanged = { [weak self] url in self?.updateURL(url, for: p.id) }
        models[p.id] = m
        forwarders[p.id] = m.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }
    }

    /// Đổi URL của profile: URL mới không được trùng profile khác (một `host_pattern` chỉ thuộc một CA).
    private func checkURLChange(_ url: String, for id: String) throws {
        guard let p = profile(id) else { return }
        if p.managed { throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.ca.managed_no_address_change")) }
        if let other = profiles.first(where: { $0.id != id && CAProfileStore.same($0.caURL, url) }) {
            throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.ca.address_in_use", String(describing: url), String(describing: other.name)))
        }
    }

    private func updateURL(_ url: String, for id: String) {
        guard let i = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[i].caURL = TokenBinding.normalizeCAURL(url)
        CAProfileStore.save(profiles, defaults)
    }

    private func checkedName(_ raw: String, excluding id: String?) throws -> String {
        let n = try CAScope.cleanName(raw)
        if profiles.contains(where: { $0.id != id && $0.name.caseInsensitiveCompare(n) == .orderedSame }) {
            throw AppSettings.Invalid(message: IOSCoreLocalization.text("ios.ca.name_in_use", String(describing: n)))
        }
        return n
    }
}
