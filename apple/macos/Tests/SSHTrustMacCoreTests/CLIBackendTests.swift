import SSHTrustKit
import XCTest
@testable import SSHTrustMacCore

/// CLI giả. Khóa kết quả theo lệnh con (`status`, `servers`, `ca`...); cặp `--ca <tên>` (đứng sau lệnh con) được
/// tách ra để chọn `resultsByCA`. `onRun` chạy trước khi trả về (dùng để mô phỏng CLI ghi profiles.json).
final class FakeCLI: CLIRunner, @unchecked Sendable {
    let executable = "/opt/sshtrust"
    var calls: [[String]] = []
    var envs: [[String: String]] = []
    var results: [String: CLIResult] = [:]
    var resultsByCA: [String: [String: CLIResult]] = [:]
    var onRun: (([String]) -> Void)?

    func run(_ args: [String], env: [String: String], timeout: TimeInterval) async throws -> CLIResult {
        calls.append(args); envs.append(env)
        onRun?(args)
        let (ca, sub) = FakeCLI.split(args)
        if let ca, let r = resultsByCA[ca]?[sub] { return r }
        return results[sub] ?? CLIResult(code: 0, out: Data(), err: "")
    }

    /// (`--ca` nếu có, lệnh con) của argv: lệnh con là phần tử đầu; `--ca <tên>` có thể đứng sau.
    static func split(_ args: [String]) -> (String?, String) {
        var ca: String?
        if let i = args.firstIndex(of: "--ca"), i + 1 < args.count { ca = args[i + 1] }
        return (ca, args.first ?? "")
    }

    /// Argv của lần gọi thứ `i` không kèm `--ca <tên>`, để kiểm tra lệnh.
    func sub(_ i: Int) -> [String] {
        var a = calls[i]
        if let k = a.firstIndex(of: "--ca"), k + 1 < a.count { a.removeSubrange(k...(k + 1)) }
        return a
    }
}

func ok(_ s: String) -> CLIResult { CLIResult(code: 0, out: Data(s.utf8), err: "") }

final class CLIBackendTests: XCTestCase {
    var cli: FakeCLI!
    override func setUp() { cli = FakeCLI() }

    func backend(prefer: Bool = true, protection: String = "", profile: String = "trust") -> CLIBackend {
        var s = AppSettings(); s.preferSecureEnclave = prefer; s.keyProtection = protection
        return CLIBackend(profile: profile, settings: s, runner: cli)
    }

    func testEveryCommandIsScopedToItsCA() async throws {
        cli.results["status"] = ok(#"{"ca_url":"http://ca","issuer":"","device_id":"","key_protection":"","logged_in":false,"devices":[]}"#)
        let b = backend(profile: "trust-dev")
        _ = await b.hasSession()
        XCTAssertEqual(cli.calls.last, ["status", "--json", "--ca", "trust-dev"])
        try await b.logout()
        XCTAssertEqual(cli.calls.last, ["logout", "--ca", "trust-dev"])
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
        XCTAssertEqual(b.enrolledDeviceID, "dev-1")
        XCTAssertEqual(cli.calls.first, ["status", "--json", "--ca", "trust"])
    }

    func testLoggedOutIsLoginRequired() async throws {
        cli.results["status"] = ok(#"{"ca_url":"","issuer":"","device_id":"","key_protection":"","logged_in":false,"devices":[]}"#)
        let b = backend()
        let has = await b.hasSession()
        XCTAssertFalse(has)
        XCTAssertEqual(b.enrolledDeviceID, "", "CLI nói chưa đăng ký: rỗng, không phải nil")
        do { _ = try await b.devices(); XCTFail() } catch let e as CAError { XCTAssertTrue(e.requiresLogin) }
    }

    func testEnrollPassesNameAndSoftwareEnv() async throws {
        cli.results["enroll"] = ok(#"{"id":"d9","name":"laptop","platform":"macos","key_protection":"software","attested":false,"status":"pending","created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}"#)
        let b = backend(prefer: false)
        let d = try await b.enroll(name: "laptop")
        XCTAssertEqual(d.id, "d9")
        XCTAssertEqual(cli.sub(cli.calls.count - 1), ["enroll", "--name", "laptop", "--json"])
        XCTAssertEqual(cli.envs.last?["SSHTRUST_KEY_PROTECTION"], "software")
        XCTAssertEqual(b.keyProtection, .software)
        _ = try await backend(prefer: true).enroll(name: "x")
        XCTAssertNil(cli.envs.last?["SSHTRUST_KEY_PROTECTION"])
    }

    func testCLIErrorMapping() async {
        // Mã 77 kèm dòng JSON `login_required` (đúng hợp đồng của CLI với lệnh --json) là cần đăng nhập.
        cli.results["servers"] = CLIResult(code: 77, out: Data((#"{"error_code":"login_required","error":"x"}"# + "\n").utf8), err: "lỗi: cần đăng nhập — chạy `sshtrust login`\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTAssertTrue(e.requiresLogin) } catch { XCTFail("\(error)") }
        // Cùng chữ nhưng mã 1: không phải đăng nhập.
        cli.results["servers"] = CLIResult(code: 1, out: Data(), err: "lỗi: cần đăng nhập — chạy `sshtrust login`\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTFail("\(e)") } catch {}
        cli.results["servers"] = CLIResult(code: 1, out: Data(), err: "lỗi: CA xung đột\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as ConnectError { XCTAssertEqual(e.message, "CA xung đột") } catch { XCTFail("\(error)") }
    }

    /// Đăng nhập chỉ do mã thoát 77 của CLI quyết định. stderr chứa cụm "sshtrust login" (từ CA hay mạng) với mã 1
    /// KHÔNG được đăng xuất.
    func testLoginPhraseInStderrWithExitCode1DoesNotSignOut() async {
        for err in ["lỗi: cần đăng nhập — chạy `sshtrust login`", "lỗi: CA trả: chưa đăng nhập (CA: sshtrust login)",
                    "error: not signed in — run `sshtrust login`", "error: sign-in required"] {
            cli.results["servers"] = CLIResult(code: 1, out: Data(), err: err + "\n")
            do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTFail("không được coi là đăng nhập: \(e)") } catch {}
            cli.results["unenroll"] = CLIResult(code: 1, out: Data(), err: err)
            do { try await backend().revokeDevice(id: "d") ; XCTFail() } catch let e as CAError { XCTFail("không được coi là đăng nhập: \(e)") } catch {}
        }
    }

    /// Mã 77 (lệnh không có `--json`) là đăng nhập, bất kể nội dung stderr.
    func testExitCode77IsLoginRequired() async {
        cli.results["unenroll"] = CLIResult(code: 77, out: Data(), err: "lỗi: thông điệp không có cụm nào\n")
        do { try await backend().revokeDevice(id: "d"); XCTFail() } catch let e as CAError { XCTAssertTrue(e.requiresLogin) } catch { XCTFail("\(error)") }
    }

    /// Lệnh `--json`: mã 77 kèm dòng `error_code: login_required` trên stdout là đăng nhập.
    func testJSONErrorCodeWithExitCode77IsLoginRequired() async {
        cli.results["servers"] = CLIResult(code: 77, out: Data((#"{"error_code":"login_required","error":"lỗi: cần đăng nhập"}"# + "\n").utf8), err: "lỗi: cần đăng nhập\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTAssertTrue(e.requiresLogin) } catch { XCTFail("\(error)") }
    }

    /// Lệnh `--json` mã 77 nhưng stdout không có error_code login_required (hoặc mã khác): không đăng xuất.
    func testJSONCommandWithoutLoginErrorCodeIsNotLoginRequired() async {
        cli.results["servers"] = CLIResult(code: 77, out: Data(#"{"error_code":"other","error":"x"}"#.utf8), err: "lỗi: x\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTFail("\(e)") } catch {}
        cli.results["servers"] = CLIResult(code: 77, out: Data(), err: "lỗi: cần đăng nhập\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTFail("\(e)") } catch {}
    }

    /// Mã khác 77 mà stdout có dòng error_code login_required (CA hay lệnh cũ in như vậy): không đăng xuất.
    func testJSONErrorCodeWithOtherExitCodeIsNotLoginRequired() async {
        cli.results["servers"] = CLIResult(code: 1, out: Data(#"{"error_code":"login_required","error":"x"}"#.utf8), err: "lỗi: x\n")
        do { _ = try await backend().servers(deviceID: ""); XCTFail() } catch let e as CAError { XCTFail("\(e)") } catch {}
    }

    /// `ssh` nối thẳng mã thoát của lệnh từ xa: 77 từ server không phải là CLI đòi đăng nhập.
    func testSSHExitCode77IsNotLoginRequired() {
        let r = CLIResult(code: 77, out: Data(), err: "lỗi: cần đăng nhập\n")
        XCTAssertFalse(CLIBackend.loginRequired(args: ["ssh", "deploy@web1", "--ca", "trust"], r))
        let e = CLIBackend.error(for: ["ssh", "deploy@web1", "--ca", "trust"], r)
        XCTAssertNil(e as? CAError)
        XCTAssertTrue(e is ConnectError)
        // Lệnh khác cùng mã 77 và stderr thì là đăng nhập (đối chứng).
        XCTAssertTrue(CLIBackend.loginRequired(args: ["unenroll", "--yes", "--ca", "trust"], r))
    }

    func testUnenrollAndLocalDelete() async throws {
        let b = backend()
        try await b.revokeDevice(id: "dev-1")
        XCTAssertEqual(cli.calls.last, ["unenroll", "--yes", "--ca", "trust"])
        try b.deleteKeys()
        XCTAssertEqual(cli.calls.last, ["unenroll", "--yes", "--local", "--ca", "trust"])
    }

    /// Lệnh ssh của app luôn chỉ rõ CA, để `sshtrust ssh` không phải đoán profile.
    func testSSHInvocationNamesTheCA() {
        let b = backend(profile: "trust-dev")
        XCTAssertEqual(b.sshInvocation(server: "web1", account: "deploy"), ["/opt/sshtrust", "ssh", "deploy@web1", "--ca", "trust-dev"])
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

    func testConfigFileOfProfile() throws {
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
        _ = CLIBackend(profile: "trust", settings: AppSettings(), runner: cli, config: f)
        XCTAssertTrue(f.exists)
        var other = AppSettings(); other.caURL = "https://other"
        _ = CLIBackend(profile: "trust", settings: other, runner: cli, config: f)
        XCTAssertNotEqual(f.overlay(AppSettings()).caURL, "https://other")
    }
}
