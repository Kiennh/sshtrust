import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

// Vòng 2 rà soát bảo mật iOS: (a) đua giữa `signIn` và `apply` trên MainActor; (b) mẫu host quá rộng/dài ở discovery và kết nối.

/// Cổng mở tay cho `ClientResolver`: `wait()` treo tới khi `release()`, để test xen thao tác khác vào giữa chừng.
actor ResolverGate {
    private var open = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private(set) var entered = 0

    func wait() async {
        entered += 1
        if open { return }
        await withCheckedContinuation { waiters.append($0) }
    }

    func release() {
        open = true
        let w = waiters
        waiters = []
        w.forEach { $0.resume() }
    }
}

/// Ghi lại CA của mỗi backend được dựng. Nếu `signIn` đang chạy ghi đè backend của CA cũ, danh sách sẽ lộ ra.
final class BuildLog: @unchecked Sendable {
    var caURLs: [String] = []
}

private let oldCA = "https://ca-old.example.com"
private let newCA = "https://ca-new.example.com"
private let oldIssuer = "https://sso-old.example.com/realms/x"
private let newIssuer = "https://sso-new.example.com/realms/y"

private func config(forCA ca: String) -> ClientDiscovery {
    ClientDiscovery(issuer: ca == newCA ? newIssuer : oldIssuer, clientID: "sshtrust-ios", hostPattern: "*.corp.example")
}

private func freshDefaults() -> UserDefaults { UserDefaults(suiteName: "t-" + UUID().uuidString)! }

@MainActor
final class ConfigRaceTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let profile = DeviceProfile(defaultName: "iPhone", osVersion: "iOS 17.4")

    private func gatedModel(gate: ResolverGate, log: BuildLog, oldBackend: FakeBackend, newBackend: FakeBackend) -> AppModel {
        let d = freshDefaults()
        var s = AppSettings(); s.caURL = oldCA; s.deviceID = "dev-1"; s.save(d)
        return AppModel(profile: profile,
                        makeBackend: { settings, _ in
                            log.caURLs.append(settings.caURL)
                            return settings.caURL == newCA ? newBackend : oldBackend
                        },
                        resolveClient: { ca, _ in
                            await gate.wait()
                            return DiscoveryResult(config: config(forCA: ca), notice: nil, fromCache: false)
                        },
                        defaults: d, now: { fixtureNow }, secrets: InMemoryStorage())
    }

    private func waitUntilEntered(_ gate: ResolverGate, _ n: Int) async {
        while await gate.entered < n { await Task.yield() }
    }

    /// Nhường MainActor đủ lâu để thao tác thứ hai (nếu không bị chặn) chạy tới cổng CA.
    private func settle() async {
        for _ in 0..<200 { await Task.yield() }
    }

    // MARK: Đua signIn / apply
    // Mỗi test chạy thao tác bị chặn trong Task và KHÔNG await nó trước khi mở cổng, nên nếu khóa hỏng thì test
    // báo đỏ (thao tác thứ hai tới cổng CA) thay vì treo.

    /// signIn đang chờ CA cũ: apply (đổi sang CA mới) phải bị từ chối ngay, không tới bước lấy CA, không đổi settings.
    func testApplyIsRefusedWhileSignInWaitsForCA() async throws {
        let gate = ResolverGate(); let log = BuildLog()
        let m = gatedModel(gate: gate, log: log, oldBackend: FakeBackend(), newBackend: FakeBackend())
        let signing = Task { await m.signIn() }
        await waitUntilEntered(gate, 1)

        var n = m.settings; n.caURL = newCA
        let applying = Task { try await m.apply(settings: n, confirmedEndpoints: true) }
        await settle()
        let applyReachedCA = await gate.entered
        await gate.release()

        do {
            try await applying.value
            XCTFail("apply phải bị từ chối khi đang đăng nhập")
        } catch {
            XCTAssertFalse(AppModel.message(for: error).isEmpty, AppModel.message(for: error))
        }
        await signing.value

        XCTAssertEqual(applyReachedCA, 1, "apply không được tới bước lấy cấu hình CA khi đang đăng nhập")
        XCTAssertEqual(m.settings.caURL, oldCA, "cài đặt không bị đổi giữa chừng")
        XCTAssertEqual(m.client?.issuer, oldIssuer)
        XCTAssertEqual(log.caURLs, [oldCA], "chỉ dựng backend của CA cũ")
    }

    /// apply đang chờ CA mới: signIn phải bị từ chối ngay (không dựng backend CA cũ đè lên), rồi sau khi apply xong
    /// thì signIn chạy lại được và dùng CA mới.
    func testSignInIsRefusedWhileApplyWaitsForNewCAAndLockIsReleased() async throws {
        let gate = ResolverGate(); let log = BuildLog()
        let m = gatedModel(gate: gate, log: log, oldBackend: FakeBackend(), newBackend: FakeBackend())
        var n = m.settings; n.caURL = newCA
        let applying = Task { try await m.apply(settings: n, confirmedEndpoints: true) }
        await waitUntilEntered(gate, 1)

        let signing = Task { await m.signIn() }
        await settle()
        let signInReachedCA = await gate.entered
        let bannerWhileApplying = m.banner
        await gate.release()

        try await applying.value
        await signing.value
        XCTAssertEqual(signInReachedCA, 1, "signIn không được tới bước lấy cấu hình CA khi đang đổi CA")
        XCTAssertEqual(bannerWhileApplying?.kind, .error)
        XCTAssertFalse(bannerWhileApplying?.text.isEmpty ?? true, bannerWhileApplying?.text ?? "nil")
        XCTAssertEqual(m.settings.caURL, newCA)
        XCTAssertEqual(m.client?.issuer, newIssuer)
        XCTAssertEqual(log.caURLs, [newCA], "chỉ dựng backend CA mới")

        await m.signIn()
        XCTAssertEqual(log.caURLs, [newCA, newCA], "khóa đã nhả: đăng nhập sau đó dựng backend CA mới")
        XCTAssertNotEqual(m.banner?.kind, .error)
    }

    // MARK: Mẫu host ở discovery và kết nối

    private func plainModel(_ b: FakeBackend, pattern: String) -> AppModel {
        let d = freshDefaults()
        var s = AppSettings(); s.caURL = oldCA; s.deviceID = "dev-1"; s.save(d)
        return AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(pattern: pattern),
                        defaults: d, now: { fixtureNow })
    }

    /// Mẫu quá rộng qua được discovery (chỉ kiểm cú pháp) nhưng terminal từ chối TRƯỚC khi xin chứng chỉ.
    func testBroadPatternPassesDiscoveryButIsRefusedBeforeCert() async {
        for broad in ["*", "*.*", "!a"] {
            let b = FakeBackend()
            b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
            let m = plainModel(b, pattern: broad)
            await m.start(runLoop: false)
            XCTAssertEqual(m.hostPattern, broad, "discovery không từ chối mẫu \(broad)")
            let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
            XCTAssertNil(t, broad)
            XCTAssertTrue(b.signCalls.isEmpty, "\(broad): không xin chứng chỉ")
            XCTAssertEqual(m.banner?.text, HostPattern.rejectionMessage, broad)
        }
    }

    /// Chuỗi gộp 305 byte (17 host cụ thể) được chấp nhận ở kết nối: giới hạn 253 là của từng hostname.
    func testLongMultiItemPatternConnects() async {
        let long = (0..<17).map { "h\(100 + $0).corp.example" }.joined(separator: ",")
        let b = FakeBackend()
        b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let m = plainModel(b, pattern: long)
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertEqual(t?.hostPattern, long)
    }
}
