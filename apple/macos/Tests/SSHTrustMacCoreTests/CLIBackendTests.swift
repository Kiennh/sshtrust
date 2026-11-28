import SSHTrustKit
import XCTest
@testable import SSHTrustMacCore

final class FakeCLI: CLIRunner, @unchecked Sendable {
    let executable = "/opt/sshtrust"
    var calls: [[String]] = []
    var envs: [[String: String]] = []
    var results: [String: CLIResult] = [:]   // khóa = lệnh con đầu tiên
    func run(_ args: [String], env: [String: String], timeout: TimeInterval) async throws -> CLIResult {
        calls.append(args); envs.append(env)
        return results[args[0]] ?? CLIResult(code: 0, out: Data(), err: "")
    }
}

private func ok(_ s: String) -> CLIResult { CLIResult(code: 0, out: Data(s.utf8), err: "") }

final class CLIBackendTests: XCTestCase {
    var cli: FakeCLI!
    override func setUp() { cli = FakeCLI() }

    func backend(prefer: Bool = true, protection: String = "") -> CLIBackend {
        var s = AppSettings(); s.preferSecureEnclave = prefer; s.keyProtection = protection
        return CLIBackend(settings: s, runner: cli)
    }

    func testStatusDrivesSessionAndDevices() async throws {
        cli.results["status"] = ok("""
        {"ca_url":"http://ca","issuer":"http://kc","device_id":"dev-1","key_protection":"secure_enclave","logged_in":true,
         "devices":[{"id":"dev-1","name":"mac","platform":"macos","key_protection":"secure_enclave","attested":false,"status":"active",
         "created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}]}
        """)
        let b = backend()
        let has = await b.hasSession()
        XCTAssertTrue(has)
        let ds = try await b.devices()
        XCTAssertEqual(ds.map(\.id), ["dev-1"])
        XCTAssertEqual(b.keyProtection, .secureEnclave)
        XCTAssertEqual(cli.calls.first, ["status", "--json"])
    }

    func testLoggedOutIsLoginRequired() async throws {
        cli.results["status"] = ok(#"{"ca_url":"","issuer":"","device_id":"","key_protection":"","logged_in":false,"devices":[]}"#)
        let b = backend()
        let has = await b.hasSession()
        XCTAssertFalse(has)
        do { _ = try await b.devices(); XCTFail() } catch let e as CAError { XCTAssertTrue(e.requiresLogin) }
    }

    func testEnrollPassesNameAndSoftwareEnv() async throws {
        cli.results["enroll"] = ok(#"{"id":"d9","name":"laptop","platform":"macos","key_protection":"software","attested":false,"status":"pending","created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}"#)
        let b = backend(prefer: false)
        let d = try await b.enroll(name: "laptop")
        XCTAssertEqual(d.id, "d9")
        XCTAssertEqual(cli.calls.last, ["enroll", "--name", "laptop", "--json"])
        XCTAssertEqual(cli.envs.last?["SSHTRUST_KEY_PROTECTION"], "software")
        XCTAssertEqual(b.keyProtection, .software)
        _ = try await backend(prefer: true).enroll(name: "x")
        XCTAssertNil(cli.envs.last?["SSHTRUST_KEY_PROTECTION"])
    }

    func testCLIErrorMapping() async {
        cli.results["servers"] = CLIResult(code: 1, out: Data(), err: "lỗi: cần đăng nhập — chạy `sshtrust login`\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTAssertTrue(e.requiresLogin) } catch { XCTFail("\(error)") }
        cli.results["servers"] = CLIResult(code: 1, out: Data(), err: "lỗi: CA xung đột\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as ConnectError { XCTAssertEqual(e.message, "CA xung đột") } catch { XCTFail("\(error)") }
    }

    func testUnenrollAndLocalDelete() async throws {
        let b = backend()
        try await b.revokeDevice(id: "dev-1")
        XCTAssertEqual(cli.calls.last, ["unenroll", "--yes"])
        try b.deleteKeys()
        XCTAssertEqual(cli.calls.last, ["unenroll", "--yes", "--local"])
    }

    func testSSHInvocationValidatesNames() {
        let b = backend()
        XCTAssertEqual(b.sshInvocation(server: "web1", account: "deploy"), ["/opt/sshtrust", "ssh", "deploy@web1"])
        XCTAssertNil(b.sshInvocation(server: "web1; rm -rf", account: "deploy"))
        XCTAssertNil(b.sshInvocation(server: "web1", account: "-oProxyCommand=x"))
    }

    func testResolvedIssuerAndClientIDFromStatus() async throws {
        let b = backend()
        XCTAssertNil(b.resolvedIssuer); XCTAssertNil(b.resolvedClientID)
        cli.results["status"] = ok(#"{"ca_url":"http://ca","issuer":"http://kc/realms/r","client_id":"sshtrust-client","device_id":"","key_protection":"","logged_in":false,"devices":[]}"#)
        _ = await b.hasSession()
        XCTAssertEqual(b.resolvedIssuer, "http://kc/realms/r")
        XCTAssertEqual(b.resolvedClientID, "sshtrust-client")
        // CLI cũ không in client_id, hoặc issuer rỗng: coi như chưa biết.
        cli.results["status"] = ok(#"{"ca_url":"http://ca","issuer":"","device_id":"","key_protection":"","logged_in":false,"devices":[]}"#)
        _ = await b.hasSession()
        XCTAssertNil(b.resolvedIssuer); XCTAssertNil(b.resolvedClientID)
    }

    func testConfigFileSharedWithCLI() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cfg-" + UUID().uuidString)
        let f = ConfigFile(dir: dir)
        try FileIO.writeAtomic(Data(#"{"ca_url":"https://ca.x","issuer":"https://kc/x","device_id":"dev-7","key_protection":"secure_enclave","extra":1}"#.utf8),
                               to: f.url, mode: 0o600)
        let s = f.overlay(AppSettings())
        XCTAssertEqual(s.caURL, "https://ca.x"); XCTAssertEqual(s.deviceID, "dev-7"); XCTAssertEqual(s.keyProtection, "secure_enclave")
        var n = s; n.deviceID = ""; n.keyProtection = ""
        try f.write(n)
        let j = try JSONSerialization.jsonObject(with: Data(contentsOf: f.url)) as! [String: Any]
        XCTAssertNil(j["device_id"]); XCTAssertEqual(j["extra"] as? Int, 1)
        XCTAssertNil(j["issuer"], "khóa cũ do CLI/app trước ghi phải bị xóa")
    }

    func testBackendWritesConfigOnlyIfMissing() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("cfg-" + UUID().uuidString)
        let f = ConfigFile(dir: dir)
        _ = CLIBackend(settings: AppSettings(), runner: cli, config: f)
        XCTAssertTrue(f.exists)
        var other = AppSettings(); other.caURL = "https://other"
        _ = CLIBackend(settings: other, runner: cli, config: f)
        XCTAssertNotEqual(f.overlay(AppSettings()).caURL, "https://other")
    }

    @MainActor func testConnectOpensTerminalWithCLI() async throws {
        let dir = tempDir(), l = FakeLauncher()
        let defaults = UserDefaults(suiteName: "cli-" + UUID().uuidString)!
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        cli.results["status"] = ok(#"{"ca_url":"","issuer":"","device_id":"dev-1","key_protection":"software","logged_in":true,"devices":[{"id":"dev-1","name":"mac","platform":"macos","key_protection":"software","attested":false,"status":"active","created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}]}"#)
        cli.results["servers"] = ok("[]")
        let b = backend()
        let m = AppModel(makeBackend: { _ in b }, dir: dir, launcher: l, defaults: defaults, now: { fixtureNow })
        await m.start(runLoop: false)
        await m.connect(server: srv(), account: "deploy")
        XCTAssertEqual(l.scripts.count, 1)
        XCTAssertTrue(l.scripts[0].contains("'/opt/sshtrust' 'ssh' 'deploy@web1'"), l.scripts[0])
        let line = await m.sshCommandLine(server: srv(), account: "deploy")
        XCTAssertEqual(line, "'/opt/sshtrust' 'ssh' 'deploy@web1'")
    }
}
