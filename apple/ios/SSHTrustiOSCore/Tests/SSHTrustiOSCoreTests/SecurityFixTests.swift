import CryptoKit
import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

// M1-M3 của rà soát bảo mật iOS.

private func defaults() -> UserDefaults { UserDefaults(suiteName: "t-" + UUID().uuidString)! }

final class StubSession: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var bodies: [Data] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var d = Data()
        if let s = request.httpBodyStream {
            s.open(); defer { s.close() }
            var buf = [UInt8](repeating: 0, count: 4096)
            while s.hasBytesAvailable { let n = s.read(&buf, maxLength: buf.count); if n <= 0 { break }; d.append(buf, count: n) }
        } else { d = request.httpBody ?? Data() }
        Self.bodies.append(d)
        let out: [String: Any] = ["certificate": fixtureCert, "serial": "1", "principals": ["web1:deploy"],
                                  "valid_until": "2026-01-01T01:00:00Z", "user_ca": "ecdsa-sha2-nistp256 AAAA"]
        let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: out))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

// MARK: M1 - khóa tạm

@MainActor
final class EphemeralExportTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    func testEachExportUsesFreshKeyDifferentFromDeviceUserKeyAndStoresNothing() async throws {
        let storage = InMemoryStorage()
        let ks = SoftwareKeychainKeyStore(storage: storage, service: "t")
        let idEcdsa = try ks.userKey().publicKey
        let devKey = try ks.deviceKey().publicKey
        let cfg = URLSessionConfiguration.ephemeral; cfg.protocolClasses = [StubSession.self]
        let ca = CAClient(baseURL: URL(string: "https://ca.test")!, session: URLSession(configuration: cfg), now: { fixtureNow })
        StubSession.bodies = []
        let x1 = try await EphemeralExport.issue(ca: ca, token: "T", keyStore: ks, deviceID: "d-1", principal: "web1:deploy")
        let x2 = try await EphemeralExport.issue(ca: ca, token: "T", keyStore: ks, deviceID: "d-1", principal: "web1:deploy")

        XCTAssertNotEqual(x1.publicKey, x2.publicKey, "mỗi lần xuất một khóa riêng")
        XCTAssertNotEqual(x1.privateKeyPEM, x2.privateKeyPEM)
        XCTAssertNotEqual(x1.publicKey, idEcdsa, "không dùng id_ecdsa của thiết bị")
        XCTAssertNotEqual(x2.publicKey, idEcdsa)

        XCTAssertEqual(StubSession.bodies.count, 2)
        for (body, x) in zip(StubSession.bodies, [x1, x2]) {
            let r = try JSONDecoder().decode(SignRequest.self, from: body)
            let certified = try SSHPublicKey(authorizedKey: r.sshPublicKey)
            XCTAssertEqual(certified, x.publicKey, "CA được xin chứng nhận đúng khóa tạm")
            let msg = PoP.signMessage(timestamp: r.timestamp, deviceID: "d-1", sshPublicKey: certified)
            XCTAssertTrue(PoP.verify(publicKey: devKey, message: msg, proof: r.proof), "PoP của khóa thiết bị gắn với khóa tạm")
        }
        // Chỉ device_ecdsa và id_ecdsa (tạo ở đầu test) nằm trong kho; khóa tạm không được ghi.
        XCTAssertNotNil(try storage.read(service: "t", account: "id_ecdsa"))
        let ks2 = SoftwareKeychainKeyStore(storage: storage, service: "t")
        XCTAssertEqual(try ks2.userKey().publicKey, idEcdsa, "id_ecdsa không bị thay")
    }

    func testRefusesWhenDeviceKeyIsHardware() async {
        struct HW: KeyStore {
            var protection: KeyProtection { .secureEnclave }
            func deviceKey() throws -> any SigningKey { SoftwareSigningKey.ephemeral() }
            func userKey() throws -> any UserSigningKey { SoftwareSigningKey.ephemeral() }
            func deleteAll() throws {}
        }
        let ca = CAClient(baseURL: URL(string: "https://ca.test")!)
        do { _ = try await EphemeralExport.issue(ca: ca, token: "T", keyStore: HW(), deviceID: "d", principal: "a:b"); XCTFail() }
        catch { XCTAssertTrue(AppModel.message(for: error).contains("Secure Enclave")) }
    }

    func testWarningIsTruthful() {
        let t = CompatWarning.body
        XCTAssertTrue(t.contains("TẠM"))
        XCTAssertTrue(t.contains("hết hạn"))
        XCTAssertTrue(t.contains("cả khóa riêng lẫn chứng chỉ"), "phải nói lộ khóa + cert = SSH được")
        XCTAssertFalse(t.contains("dùng được khóa cho tới khi chứng chỉ hết hạn"), "câu cũ sai")
        XCTAssertFalse(t.contains("Chia sẻ:"))
    }

    @MainActor
    func testModelExportsFreshKeyEveryTimeAndRejectsMismatchedCert() async throws {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let d = defaults()
        var s = AppSettings(); s.deviceID = "dev-1"; s.compatMode = true; s.save(d)
        let m = AppModel(profile: DeviceProfile(defaultName: "i", osVersion: "iOS 17"), makeBackend: { _, _ in b }, resolveClient: fakeResolver(), defaults: d, now: { fixtureNow })
        await m.start(runLoop: false)
        let a = await m.exportBundle(server: b.serverList[0], account: "deploy")
        let c = await m.exportBundle(server: b.serverList[0], account: "deploy")
        XCTAssertNotEqual(try XCTUnwrap(a).privateKeyPEM, try XCTUnwrap(c).privateKeyPEM)
        XCTAssertEqual(b.exportCalls, ["web1:deploy", "web1:deploy"])
        XCTAssertTrue(m.held.isEmpty, "xuất không động tới chứng chỉ trong phiên")

        b.exportKeyOverride = SoftwareSigningKey.ephemeral().publicKey // cert không khớp khóa
        let bad = await m.exportBundle(server: b.serverList[0], account: "deploy")
        XCTAssertNil(bad)
        XCTAssertEqual(m.banner?.kind, .error)
    }
}

// MARK: M2 - HTTP

final class TransportPolicyTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    func testReleaseRejectsAllHTTPAndEmptyDefaults() {
        var s = AppSettings(); s.caURL = "http://localhost:8443"
        XCTAssertThrowsError(try s.validate(policy: .release)) { XCTAssertTrue(($0 as! AppSettings.Invalid).message.contains("https")) }
        s.caURL = "http://ca.corp"; XCTAssertThrowsError(try s.validate(policy: .release))
        s.caURL = "https://ca.example.com"; XCTAssertNoThrow(try s.validate(policy: .release))
        XCTAssertFalse(s.hasInsecureEndpoint(policy: .release))
        s.caURL = "http://ca.example.com"; XCTAssertTrue(s.hasInsecureEndpoint(policy: .release))

        var empty = AppSettings(); empty.caURL = ""
        XCTAssertThrowsError(try empty.validate(policy: .release), "để trống thì chưa cấu hình")
    }

    func testSingleLabelHostIsNotSafeLocal() {
        var s = AppSettings()
        for host in ["intranet", "ca", "evil"] {
            s.caURL = "http://\(host):8443"
            XCTAssertThrowsError(try s.validate(policy: .debug), "http://\(host) không được coi là local an toàn")
            XCTAssertTrue(s.hasInsecureEndpoint(policy: .debug))
        }
        for host in ["localhost", "127.0.0.1"] {
            s.caURL = "http://\(host):8443"
            XCTAssertNoThrow(try s.validate(policy: .debug))
        }
        s.caURL = "http://[::1]:8443"; XCTAssertNoThrow(try s.validate(policy: .debug))
        s.caURL = "https://u:p@ca.example.com"; XCTAssertThrowsError(try s.validate(policy: .debug))
    }

    func testDebugAllowsOnlySingleLabelMDNSHost() {
        var s = AppSettings()
        s.caURL = "http://nguyens-macbook-pro.local:8443"
        XCTAssertNoThrow(try s.validate(policy: .debug))
        for bad in ["http://a.b.local:8443", "http://.local:8443", "http://evil.local.com:8443", "http://x.localhost.evil.com"] {
            s.caURL = bad
            XCTAssertThrowsError(try s.validate(policy: .debug), bad)
        }
        s.caURL = "http://nguyens-macbook-pro.local:8443"
        XCTAssertThrowsError(try s.validate(policy: .release), "Release không bao giờ cho http, kể cả .local")
    }

    func testReleaseDefaultsEmptyAndCurrentPolicyMatchesBuild() {
        #if DEBUG
        XCTAssertTrue(TransportPolicy.current.allowInsecureHTTP)
        #else
        XCTAssertEqual(AppSettings.defaultCAURL, "")
        XCTAssertFalse(TransportPolicy.current.allowInsecureHTTP)
        #endif
        XCTAssertFalse(TransportPolicy.release.allowInsecureHTTP)
    }
}

// MARK: M3 - cấu hình cấp sẵn, xác nhận đổi CA, mẫu host từ CA, TOFU, hostCA

@MainActor
final class EndpointTrustTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let profile = DeviceProfile(defaultName: "i", osVersion: "iOS 17")

    func testManagedConfigLocksCAAndOverridesEdits() async throws {
        let d = defaults()
        d.set(["ca_url": "https://ca.corp.example", "host_ca_fingerprint": "SHA256:abc"], forKey: ManagedConfig.managedKey)
        let m = ManagedConfig.load(defaults: d, info: ["SSHTrustCAURL": "https://ignored.example"])
        XCTAssertEqual(m.caURL, "https://ca.corp.example", "managed ghi đè Info.plist")
        let b = FakeBackend()
        let model = AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(), defaults: d, managed: m, now: { fixtureNow })
        XCTAssertTrue(model.settings.caLocked)
        var edit = model.settings
        edit.caURL = "https://evil.example"
        XCTAssertFalse(model.needsEndpointConfirmation(edit), "sửa ô khóa bị bỏ qua nên không đổi endpoint")
        try await model.apply(settings: edit)
        XCTAssertEqual(model.settings.caURL, "https://ca.corp.example")
        XCTAssertNil(d.string(forKey: "sshtrust.caURL"), "giá trị cấp sẵn không ghi xuống UserDefaults")
    }

    func testInfoPlistKeysAndBlankValuesIgnored() {
        let m = ManagedConfig.load(defaults: defaults(), info: ["SSHTrustCAURL": "https://a.example", "SSHTrustHostCAFingerprint": "SHA256:abc"])
        XCTAssertEqual(m.caURL, "https://a.example"); XCTAssertEqual(m.hostCAFingerprint, "SHA256:abc")
        XCTAssertNil(ManagedConfig.load(defaults: defaults(), info: ["SSHTrustCAURL": "  "]).caURL)
    }

    /// Issuer/client_id/mẫu host không còn là cài đặt: khóa cũ trong UserDefaults bị bỏ và dọn.
    func testRetiredSettingsAreDroppedFromDefaults() {
        let d = defaults()
        d.set("https://sso.old.example/realms/x", forKey: "sshtrust.issuer")
        d.set("old-client", forKey: "sshtrust.clientID")
        d.set("*.old.example", forKey: "sshtrust.hostPattern")
        d.set("https://ca.example.com", forKey: "sshtrust.caURL")
        let s = AppSettings.load(d, managed: ManagedConfig())
        XCTAssertEqual(s.caURL, "https://ca.example.com")
        XCTAssertNil(d.object(forKey: "sshtrust.issuer")); XCTAssertNil(d.object(forKey: "sshtrust.clientID"))
        XCTAssertNil(d.object(forKey: "sshtrust.hostPattern"))
    }

    func testManualEndpointChangeNeedsConfirmationShowingHost() async throws {
        let b = FakeBackend()
        let d = defaults()
        var s0 = AppSettings(); s0.caURL = "https://ca.example.com"; s0.save(d)
        let model = AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(), defaults: d, managed: ManagedConfig(), now: { fixtureNow },
                             secrets: InMemoryStorage())
        var n = model.settings; n.caURL = "https://other.example.org:9443"
        XCTAssertTrue(model.needsEndpointConfirmation(n))
        do { try await model.apply(settings: n); XCTFail("phải đòi xác nhận") }
        catch { XCTAssertTrue(AppModel.message(for: error).contains("other.example.org:9443")) }
        XCTAssertEqual(model.settings.caURL, "https://ca.example.com", "chưa xác nhận thì không đổi")
        try await model.apply(settings: n, confirmedEndpoints: true)
        XCTAssertEqual(model.settings.caURL, "https://other.example.org:9443")
        // Không đổi CA thì không cần xác nhận.
        var same = model.settings; same.compatMode = false
        XCTAssertFalse(model.needsEndpointConfirmation(same))
    }

    /// Đổi CA mà CA mới không có /v1/client-config thì giữ nguyên CA cũ và thiết bị, không đăng xuất.
    func testFailedDiscoveryOnCAChangeKeepsOldSettings() async throws {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]
        let d = defaults()
        var s0 = AppSettings(); s0.caURL = "https://ca.example.com"; s0.deviceID = "dev-1"; s0.save(d)
        let failing: ClientResolver = { ca, _ in
            if ca.contains("other") { throw ClientDiscoveryError.unsupported }
            return DiscoveryResult(config: ClientDiscovery(issuer: "https://sso.example.com/realms/x", clientID: "c", hostPattern: "*.corp.example"),
                                   notice: nil, fromCache: false)
        }
        let model = AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: failing, defaults: d, now: { fixtureNow })
        await model.start(runLoop: false)
        var n = model.settings; n.caURL = "https://other.example.org"
        do { try await model.apply(settings: n, confirmedEndpoints: true); XCTFail("CA mới không có /v1/client-config phải báo lỗi") }
        catch { XCTAssertTrue(AppModel.message(for: error).contains("API ≥ 0.12.0")) }
        XCTAssertEqual(model.settings.caURL, "https://ca.example.com")
        XCTAssertEqual(model.settings.deviceID, "dev-1", "CA mới lỗi thì không xóa thiết bị")
        XCTAssertFalse(b.loggedOut)
    }

    func testClientConfigComesFromDiscoveryNotSettings() async {
        let b = FakeBackend()
        let d = defaults()
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.save(d)
        let m = AppModel(profile: profile, makeBackend: { _, _ in b },
                         resolveClient: fakeResolver(pattern: "*.prod.evg.internal", issuer: "https://sso.evg/realms/p", clientID: "ios-prod"),
                         defaults: d, now: { fixtureNow })
        await m.start(runLoop: false)
        XCTAssertEqual(m.client?.issuer, "https://sso.evg/realms/p")
        XCTAssertEqual(m.client?.clientID, "ios-prod")
        XCTAssertEqual(m.hostPattern, "*.prod.evg.internal")
    }

    func testHostPatternRules() {
        for bad in ["", "*", "*.*", "?", "a b", "a\tb", "!a", ",a", "*,"] { XCTAssertFalse(HostPattern.isAcceptable(bad), bad) }
        for ok in ["*.corp.example", "web1", "10.0.*", "*.a.example,!bad.a.example"] { XCTAssertTrue(HostPattern.isAcceptable(ok), ok) }
    }

    func testEmptyHostPatternRefusesKnownHostsButStillExportsKey() async throws {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let d = defaults()
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.deviceID = "dev-1"; s.compatMode = true; s.save(d)
        let m = AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(pattern: ""), defaults: d, now: { fixtureNow })
        await m.start(runLoop: false)
        let got = await m.exportBundle(server: b.serverList[0], account: "deploy")
        let bundle = try XCTUnwrap(got)
        XCTAssertNil(bundle.knownHosts)
        XCTAssertTrue(bundle.knownHostsIssue?.contains("mẫu host") ?? false)
        XCTAssertEqual(m.banner?.kind, .error)
    }

    /// CA không cấp mẫu host: terminal từ chối TRƯỚC khi xin chứng chỉ, không rơi về `*`.
    func testTerminalRefusedBeforeCertWhenCAGivesNoHostPattern() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let d = defaults()
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.deviceID = "dev-1"; s.save(d)
        let m = AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(pattern: ""), defaults: d, now: { fixtureNow })
        await m.start(runLoop: false)
        XCTAssertFalse(m.canConnectTerminal)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNil(t)
        XCTAssertTrue(b.signCalls.isEmpty, "không có mẫu host thì không xin chứng chỉ")
        XCTAssertTrue(m.banner?.text.contains("host_pattern") ?? false)
    }

    func testTOFUPinAndMismatch() throws {
        let pins = HostCAPinStore(defaults: defaults())
        let ca = "https://ca.example.com"
        let first = KnownHostsDecision.evaluate(hostCA: fixtureHostCA, pattern: "*.corp", caURL: ca, managedFingerprint: nil, pins: pins)
        guard case .allow(_, let fp, let firstUse) = first else { return XCTFail("\(first)") }
        XCTAssertTrue(firstUse); XCTAssertEqual(fp, fixtureHostCAKey.fingerprint)
        XCTAssertEqual(pins.pin(forCA: ca), fp)
        // Lần sau cùng khóa: cho qua, không còn firstUse. URL khác chỉ ở dấu / cuối vẫn cùng ghim.
        guard case .allow(_, _, let again) = KnownHostsDecision.evaluate(hostCA: fixtureHostCA, pattern: "*.corp", caURL: ca + "/", managedFingerprint: nil, pins: pins) else { return XCTFail() }
        XCTAssertFalse(again)
        // Host CA khác: từ chối, báo cảnh báo rõ.
        let other = String(SoftwareSigningKey.ephemeral().publicKey.authorizedKey.dropLast())
        let bad = KnownHostsDecision.evaluate(hostCA: other, pattern: "*.corp", caURL: ca, managedFingerprint: nil, pins: pins)
        XCTAssertNil(bad.line)
        XCTAssertTrue(bad.refusal?.contains("ĐỔI") ?? false)
        XCTAssertEqual(pins.pin(forCA: ca), fp, "từ chối không được ghi đè ghim")
        // CA khác có ghim riêng.
        XCTAssertNotNil(KnownHostsDecision.evaluate(hostCA: other, pattern: "*.corp", caURL: "https://ca2.example.com", managedFingerprint: nil, pins: pins).line)
        // Sau khi xóa ghim thì ghim lại.
        pins.clear(forCA: ca)
        XCTAssertNotNil(KnownHostsDecision.evaluate(hostCA: other, pattern: "*.corp", caURL: ca, managedFingerprint: nil, pins: pins).line)
    }

    func testManagedFingerprintOverridesTOFU() {
        let pins = HostCAPinStore(defaults: defaults())
        let ok = KnownHostsDecision.evaluate(hostCA: fixtureHostCA, pattern: "*.corp", caURL: "https://c", managedFingerprint: fixtureHostCAKey.fingerprint, pins: pins)
        XCTAssertNotNil(ok.line)
        XCTAssertNil(pins.pin(forCA: "https://c"), "có fingerprint cấp sẵn thì không TOFU")
        let bad = KnownHostsDecision.evaluate(hostCA: fixtureHostCA, pattern: "*.corp", caURL: "https://c", managedFingerprint: "SHA256:zzz", pins: pins)
        XCTAssertNil(bad.line); XCTAssertTrue(bad.refusal?.contains("cấp sẵn") ?? false)
    }

    func testInvalidHostCARejected() {
        let good = fixtureHostCA.split(separator: " ")
        let b64 = String(good[1])
        let cases: [String?] = [
            nil, "", "   ",
            "ecdsa-sha2-nistp256", // thiếu base64
            "ecdsa-sha2-nistp256 AAAA", // blob không hợp lệ
            "ssh-ed25519 " + b64, // sai kiểu
            "ecdsa-sha2-nistp256 " + b64 + "\n@cert-authority * ecdsa-sha2-nistp256 " + b64, // nhiều dòng
            "ecdsa-sha2-nistp256 " + b64 + "\r",   // sẽ được trim -> hợp lệ; ngoại lệ ở dưới
            "ecdsa-sha2-nistp256 " + b64 + "\u{0}evil",
            "ecdsa-sha2-nistp256 " + String(b64.dropLast(4)) + "AAAA", // blob bị sửa
            "ecdsa-sha2-nistp256 " + b64 + "=", // base64 không chuẩn tắc
        ]
        for (i, c) in cases.enumerated() {
            if i == 7 { XCTAssertNotNil(HostCA.parse(c)); continue }
            XCTAssertNil(HostCA.parse(c), "case \(i): \(c ?? "nil")")
        }
        XCTAssertEqual(HostCA.parse(fixtureHostCA + " comment bất kỳ"), fixtureHostCAKey, "comment được bỏ khi dựng lại dòng")
        let line = KnownHostsDecision.evaluate(hostCA: fixtureHostCA + " tuỳ ý", pattern: "*.corp", caURL: "https://c", managedFingerprint: nil, pins: HostCAPinStore(defaults: defaults())).line
        XCTAssertEqual(line, "@cert-authority *.corp " + fixtureHostCA)
    }
}
