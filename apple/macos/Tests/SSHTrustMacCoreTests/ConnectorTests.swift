import CryptoKit
import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

final class ConnectorTests: XCTestCase {
    var dir: StateDir!
    var be: FakeBackend!
    override func setUp() { dir = tempDir(); be = FakeBackend() }
    override func tearDown() { dir.wipe(); try? FileManager.default.removeItem(at: dir.url) }

    func connector(_ at: Date? = nil) -> Connector {
        let t = at ?? fixtureNow
        return Connector(backend: be, dir: dir, hostPattern: fixtureHostPattern, revocation: fixtureRevocation, now: { t })
    }

    /// Không có KRL của Host CA (production hiện tại): từ chối trước mọi lời gọi CA, không xin chứng chỉ, không ghi file.
    func testRefusesWithoutHostKRLBeforeAnyNetwork() async throws {
        let c = Connector(backend: be, dir: dir, hostPattern: fixtureHostPattern, now: { fixtureNow })
        do { _ = try await c.prepare(server: srv(), account: "deploy", deviceID: "d"); XCTFail("phải từ chối") }
        catch let e as ConnectError { XCTAssertEqual(e.message, Connector.noRevocationMessage) } catch { XCTFail("\(error)") }
        XCTAssertTrue(be.signCalls.isEmpty)
        XCTAssertFalse(dir.hasKnownHosts)
        XCTAssertNil(dir.readCert(server: "web1", account: "deploy"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.keyPath))

        let l = FakeLauncher()
        do { _ = try await c.connect(server: srv(), account: "deploy", deviceID: "d", launcher: l); XCTFail() }
        catch is ConnectError {}
        XCTAssertTrue(l.opened.isEmpty)
    }

    func testPassesKRLPathAsRevokedHostKeys() async throws {
        let p = try await connector().prepare(server: srv(), account: "deploy", deviceID: "d")
        XCTAssertTrue(p.args.contains("RevokedHostKeys=/fixture/sshtrust/host_krl"), p.args.joined(separator: " "))
    }

    /// Host khớp mẫu CA được ép StrictHostKeyChecking=yes; host ngoài mẫu thì không.
    func testStrictCheckingOnlyForCertifiedHost() async throws {
        let certified = try await connector().prepare(server: srv(host: fixtureCertifiedHost), account: "deploy", deviceID: "d")
        XCTAssertTrue(certified.args.contains("StrictHostKeyChecking=yes"))
        let other = try await connector().prepare(server: srv(host: "10.0.0.5"), account: "deploy", deviceID: "d")
        XCTAssertFalse(other.args.contains(where: { $0.hasPrefix("StrictHostKeyChecking") }))
    }

    let twoAccounts = srv(accounts: [acct("root"), acct("deploy")])

    func testPickAccount() throws {
        let c = connector()
        XCTAssertEqual(try c.resolveAccount(server: srv(), want: "").account, "deploy")                // duy nhất
        XCTAssertEqual(try c.resolveAccount(server: twoAccounts, want: "root").account, "root")
        XCTAssertThrowsError(try c.resolveAccount(server: twoAccounts, want: ""))                      // phải chọn
        XCTAssertThrowsError(try c.resolveAccount(server: twoAccounts, want: "nobody"))
        let expired = srv(accounts: [acct("deploy", expires: fixtureNow.addingTimeInterval(-1))])
        XCTAssertThrowsError(try c.resolveAccount(server: expired, want: ""))                          // grant hết hạn
    }

    func testRequestsExactPrincipalThenReusesCert() async throws {
        let p1 = try await connector().prepare(server: twoAccounts, account: "deploy", deviceID: "dev-1")
        XCTAssertEqual(be.signCalls, ["web1:deploy"])           // đúng <server>:<account>, không xin thừa
        XCTAssertTrue(p1.issuedNewCert)
        XCTAssertEqual(p1.principal, "web1:deploy")
        XCTAssertEqual(p1.args.suffix(2), ["--", "10.0.0.5"])
        XCTAssertTrue(p1.args.contains("-l")); XCTAssertEqual(p1.args[p1.args.firstIndex(of: "-l")! + 1], "deploy")
        XCTAssertTrue(p1.args.contains(where: { $0.hasPrefix("UserKnownHostsFile=") }))  // host CA đã lưu
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.keyPath))

        // Lần hai: chứng chỉ còn hạn -> không gọi CA.
        let p2 = try await connector().prepare(server: twoAccounts, account: "deploy", deviceID: "dev-1")
        XCTAssertFalse(p2.issuedNewCert)
        XCTAssertEqual(be.signCalls.count, 1)

        // Còn < 3 phút: xin lại.
        let late = Date(timeIntervalSince1970: 1767229200 - 100)
        _ = try await connector(late).prepare(server: twoAccounts, account: "deploy", deviceID: "dev-1")
        XCTAssertEqual(be.signCalls.count, 2)
    }

    func testCertForOtherKeyIsNotReused() async throws {
        be.pub = SSHPublicKey(P256.Signing.PrivateKey().publicKey)   // khóa khác khóa trong chứng chỉ
        _ = try await connector().prepare(server: srv(), account: "deploy", deviceID: "d")
        XCTAssertEqual(be.signCalls.count, 1)
        // CA trả chứng chỉ không có principal yêu cầu -> từ chối.
        do { _ = try await connector().prepare(server: srv(accounts: [acct("zed")]), account: "zed", deviceID: "d"); XCTFail() }
        catch let e as ConnectError { XCTAssertTrue(e.message.contains("web1:zed")) }
    }

    func testRefusesUnsafeServerBeforeAnyNetwork() async {
        do { _ = try await connector().prepare(server: srv(host: "-oProxyCommand=x"), account: "deploy", deviceID: "d"); XCTFail() }
        catch { XCTAssertTrue(be.signCalls.isEmpty) }
    }

    func testNoDeviceNoSign() async {
        do { _ = try await connector().prepare(server: srv(), account: "deploy", deviceID: ""); XCTFail() }
        catch { XCTAssertTrue(be.signCalls.isEmpty) }
    }

    func testCAErrorPropagates() async {
        be.signError = CAError.http(method: "POST", path: "/v1/ssh/sign", status: 403, message: "device is not active")
        do { _ = try await connector().prepare(server: srv(), account: "deploy", deviceID: "d"); XCTFail() }
        catch let e as CAError { XCTAssertEqual(e.code, "device_not_active") }
        catch { XCTFail("\(error)") }
    }

    /// Mẫu rỗng/`*` (CA cũ hoặc host_allow chưa cấu hình): từ chối trước mọi lời gọi CA, không xin chứng chỉ.
    func testRefusesEmptyOrBroadHostPatternBeforeAnyNetwork() async {
        for bad in ["", "*", "!web1"] {
            let c = Connector(backend: be, dir: dir, hostPattern: bad, now: { fixtureNow })
            do { _ = try await c.prepare(server: srv(), account: "deploy", deviceID: "d"); XCTFail(bad) }
            catch let e as ConnectError { XCTAssertFalse(e.message.isEmpty) } catch { XCTFail("\(error)") }
            XCTAssertTrue(be.signCalls.isEmpty, bad)
            XCTAssertFalse(dir.hasKnownHosts, bad)
        }
    }

    /// known_hosts còn mẫu `*` từ bản cũ: không dùng lại chứng chỉ, xin lại và ghi đè bằng mẫu cụ thể.
    func testStaleStarKnownHostsForcesReissueWithSpecificPattern() async throws {
        try FileIO.writeAtomic(Data("@cert-authority * \(fixtureHostCA)".utf8), to: URL(fileURLWithPath: dir.knownHostsPath), mode: 0o644)
        try dir.storeCert(authorizedKey: fixtureCert, cert: try SSHCertificate(authorizedKey: fixtureCert))
        let p = try await connector().prepare(server: srv(), account: "deploy", deviceID: "d")
        XCTAssertTrue(p.issuedNewCert, "cert còn hạn nhưng known_hosts sai mẫu thì phải xin lại")
        XCTAssertEqual(be.signCalls.count, 1)
        XCTAssertEqual(dir.knownHostsPattern(), fixtureHostPattern)
    }

    /// Host CA không phải khóa ECDSA hợp lệ: không ghi known_hosts và không lưu chứng chỉ.
    func testInvalidHostCAStoresNoCert() async {
        be.hostCAValue = "ecdsa-sha2-nistp256 AAAA"
        do { _ = try await connector().prepare(server: srv(), account: "deploy", deviceID: "d"); XCTFail() }
        catch let e as ConnectError { XCTAssertTrue(e.message.contains("host CA")) } catch { XCTFail("\(error)") }
        XCTAssertNil(dir.readCert(server: "web1", account: "deploy"))
        XCTAssertFalse(dir.hasKnownHosts)
    }

    func testConnectWritesSelfDeletingScript() async throws {
        let l = FakeLauncher()
        _ = try await connector().connect(server: srv(), account: "deploy", deviceID: "d", launcher: l)
        XCTAssertEqual(l.opened.count, 1)
        XCTAssertTrue(l.opened[0].lastPathComponent.hasSuffix(".command"))
        XCTAssertTrue(l.scripts[0].contains("'/usr/bin/ssh'"))
        let attrs = try FileManager.default.attributesOfItem(atPath: l.opened[0].path)
        XCTAssertEqual(attrs[.posixPermissions] as? Int, 0o700)
    }
}
