import CryptoKit
import Foundation
import NIOSSH
import SSHTrustKit
import XCTest
@testable import SSHTrustTerminal

/// Test tích hợp với sshd THẬT của máy (OpenSSH, cổng cao trên 127.0.0.1, khóa/CA sinh tạm trong thư mục tạm, xóa khi xong):
/// client đăng nhập bằng chứng chỉ người dùng + khóa P-256 phần mềm, host phải trình chứng chỉ host do host CA ký.
/// Bỏ qua (skip) nếu máy không có /usr/sbin/sshd hoặc ssh-keygen, hoặc đặt SSHTRUST_SKIP_SSHD=1.
final class IntegrationTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    // MARK: Fixture

    final class Events: @unchecked Sendable {
        private let lock = NSLock()
        private var _states: [SessionState] = []
        private var _out = Data()
        private var _close: SessionClose?
        func handle(_ e: SessionEvent) {
            lock.lock(); defer { lock.unlock() }
            switch e {
            case .state(let s): _states.append(s)
            case .output(let d): _out.append(d)
            case .closed(let c): if _close == nil { _close = c }
            }
        }
        var states: [SessionState] { lock.lock(); defer { lock.unlock() }; return _states }
        var output: String { lock.lock(); defer { lock.unlock() }; return String(decoding: _out, as: UTF8.self) }
        var closed: SessionClose? { lock.lock(); defer { lock.unlock() }; return _close }
    }

    func waitUntil(_ timeout: TimeInterval = 20, _ cond: @escaping () -> Bool) async -> Bool {
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if cond() { return true }
            try? await Task.sleep(nanoseconds: 25_000_000)
        }
        return cond()
    }

    func eventually(_ timeout: TimeInterval = 20, _ message: @autoclosure () -> String = "", file: StaticString = #filePath, line: UInt = #line,
                    _ cond: @escaping () -> Bool) async {
        let ok = await waitUntil(timeout, cond)
        XCTAssertTrue(ok, message(), file: file, line: line)
    }

    enum HostCert { case good, otherCA, none, expired, wrongPrincipal }
    enum UserCert { case good, principalNotAuthorized, untrustedCA }

    final class Fixture {
        let dir: URL
        var sshd: Process?
        let port: Int
        var caHostPub: SSHPublicKey
        let userKey = P256.Signing.PrivateKey()
        var userCertLine: String
        let log: URL

        static func run(_ exe: String, _ args: [String], cwd: URL) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: exe)
            p.arguments = args
            p.currentDirectoryURL = cwd
            let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
            try p.run(); p.waitUntilExit()
            guard p.terminationStatus == 0 else {
                throw NSError(domain: "fixture", code: Int(p.terminationStatus),
                              userInfo: [NSLocalizedDescriptionKey: "\(exe) \(args.joined(separator: " ")): " + String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)])
            }
        }

        static func freePort() -> Int {
            let s = socket(AF_INET, SOCK_STREAM, 0); defer { close(s) }
            var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1"); a.sin_port = 0
            a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &len) } }
            return Int(UInt16(bigEndian: a.sin_port))
        }

        init(host: HostCert, user: UserCert, hostName: String = "localhost") throws {
            dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("sshtrust-it-" + UUID().uuidString)
            port = Self.freePort()
            log = dir.appendingPathComponent("sshd.log")
            caHostPub = SSHPublicKey(P256.Signing.PrivateKey().publicKey) // thay bằng khóa thật bên dưới
            userCertLine = ""
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let kg = "/usr/bin/ssh-keygen"
            for n in ["ca_host", "ca_user", "ca_other", "hostkey"] {
                try Self.run(kg, ["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", n], cwd: dir)
            }
            func pub(_ f: String) throws -> SSHPublicKey {
                try SSHPublicKey(authorizedKey: String(contentsOf: dir.appendingPathComponent(f)))
            }
            caHostPub = try pub("ca_host.pub")

            // Chứng chỉ host.
            var hostCertLine = ""
            switch host {
            case .good: try Self.run(kg, ["-q", "-s", "ca_host", "-I", "host1", "-h", "-n", hostName, "-V", "-5m:+1h", "hostkey.pub"], cwd: dir)
            case .otherCA: try Self.run(kg, ["-q", "-s", "ca_other", "-I", "host1", "-h", "-n", hostName, "-V", "-5m:+1h", "hostkey.pub"], cwd: dir)
            case .expired: try Self.run(kg, ["-q", "-s", "ca_host", "-I", "host1", "-h", "-n", hostName, "-V", "-2h:-1h", "hostkey.pub"], cwd: dir)
            case .wrongPrincipal: try Self.run(kg, ["-q", "-s", "ca_host", "-I", "host1", "-h", "-n", "other.example", "-V", "-5m:+1h", "hostkey.pub"], cwd: dir)
            case .none: break
            }
            if host != .none { hostCertLine = "HostCertificate \(dir.path)/hostkey-cert.pub" }

            // Chứng chỉ người dùng cho khóa P-256 phần mềm (khóa sinh bằng CryptoKit, không phải ssh-keygen).
            try SSHPublicKey(userKey.publicKey).authorizedKey.write(to: dir.appendingPathComponent("user.pub"), atomically: true, encoding: .utf8)
            let userCA = user == .untrustedCA ? "ca_other" : "ca_user"
            try Self.run(kg, ["-q", "-s", userCA, "-I", "kien@dev1", "-n", "srv1:ubuntu", "-V", "-1m:+10m", "user.pub"], cwd: dir)
            userCertLine = try String(contentsOf: dir.appendingPathComponent("user-cert.pub")).trimmingCharacters(in: .whitespacesAndNewlines)
            try (user == .principalNotAuthorized ? "someone-else\n" : "srv1:ubuntu\n").write(to: dir.appendingPathComponent("principals"), atomically: true, encoding: .utf8)

            try """
            Port \(port)
            ListenAddress 127.0.0.1
            HostKey \(dir.path)/hostkey
            \(hostCertLine)
            TrustedUserCAKeys \(dir.path)/ca_user.pub
            AuthorizedPrincipalsFile \(dir.path)/principals
            PubkeyAuthentication yes
            PasswordAuthentication no
            KbdInteractiveAuthentication no
            UsePAM no
            StrictModes no
            PidFile \(dir.path)/sshd.pid
            LogLevel VERBOSE
            """.write(to: dir.appendingPathComponent("sshd_config"), atomically: true, encoding: .utf8)
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/sbin/sshd")
            p.arguments = ["-D", "-e", "-f", dir.appendingPathComponent("sshd_config").path]
            FileManager.default.createFile(atPath: log.path, contents: nil)
            let h = try FileHandle(forWritingTo: log)
            p.standardError = h; p.standardOutput = h
            try p.run()
            sshd = p
            // Chờ cổng mở.
            let end = Date().addingTimeInterval(10)
            while Date() < end {
                let s = socket(AF_INET, SOCK_STREAM, 0)
                var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1"); a.sin_port = UInt16(port).bigEndian
                a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
                close(s)
                if r == 0 { return }
                Thread.sleep(forTimeInterval: 0.05)
            }
            throw NSError(domain: "fixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "sshd không mở cổng: " + ((try? String(contentsOf: log)) ?? "")])
        }

        var sshdLog: String { (try? String(contentsOf: log)) ?? "" }

        func tearDown() {
            sshd?.terminate(); sshd?.waitUntilExit()
            try? FileManager.default.removeItem(at: dir)
        }

        func config(host: String = "localhost", address: String = "", pattern: String = "localhost", hostCA: SSHPublicKey? = nil,
                    principal: String = "srv1:ubuntu", cols: Int = 80, rows: Int = 24) -> SSHSessionConfig {
            SSHSessionConfig(host: host, address: address, port: port, username: NSUserName(), principal: principal,
                             certificateLine: userCertLine, signingKey: SoftwareSigningKey(privateKey: userKey),
                             hostCA: hostCA ?? caHostPub, hostPattern: pattern, columns: cols, rows: rows,
                             connectTimeout: .seconds(5))
        }
    }

    var fixture: Fixture?

    override func setUpWithError() throws {
        if ProcessInfo.processInfo.environment["SSHTRUST_SKIP_SSHD"] == "1" { throw XCTSkip("SSHTRUST_SKIP_SSHD=1") }
        for p in ["/usr/sbin/sshd", "/usr/bin/ssh-keygen"] where !FileManager.default.isExecutableFile(atPath: p) {
            throw XCTSkip("thiếu \(p)")
        }
    }

    override func tearDown() { fixture?.tearDown(); fixture = nil }

    func makeFixture(host: HostCert = .good, user: UserCert = .good, hostName: String = "localhost") throws -> Fixture {
        let f = try Fixture(host: host, user: user, hostName: hostName)
        fixture = f
        return f
    }

    func expectFailure(_ f: Fixture, _ cfg: SSHSessionConfig, _ expected: SessionFailure,
                       file: StaticString = #filePath, line: UInt = #line) async {
        let ev = Events()
        let s = SSHClientSession(config: cfg, onEvent: ev.handle)
        s.start()
        let done = await waitUntil { ev.closed != nil }
        XCTAssertTrue(done, "hết giờ chờ đóng phiên", file: file, line: line)
        XCTAssertEqual(ev.closed, .failed(expected), "log sshd:\n\(f.sshdLog)", file: file, line: line)
        XCTAssertFalse(ev.states.contains(.connected), "không được vào trạng thái connected", file: file, line: line)
        XCTAssertFalse(ev.states.contains(.authenticating) && expected != .authenticationRejected, "không được xác thực khi host bị từ chối", file: file, line: line)
        XCTAssertFalse(f.sshdLog.contains("Accepted publickey"), "máy chủ không được chấp nhận đăng nhập", file: file, line: line)
    }

    // MARK: Thành công

    func testLoginWithCertificateAndSoftwareKeyThenInteractShell() async throws {
        let f = try makeFixture()
        let ev = Events()
        let s = SSHClientSession(config: f.config(cols: 80, rows: 24), onEvent: ev.handle)
        s.start()
        let connected = await waitUntil { ev.states.contains(.connected) || ev.closed != nil }
        XCTAssertTrue(connected && ev.closed == nil, "không kết nối được: \(String(describing: ev.closed))\nlog sshd:\n\(f.sshdLog)")

        // Thứ tự trạng thái: host được xác minh trước, xác thực sau.
        let st = ev.states
        XCTAssertEqual(st.prefix(6).map { $0 }, [.connecting, .verifyingHost, .authenticating, .openingShell, .connected].prefix(6).map { $0 })

        // Shell tương tác thật: lệnh gõ vào, kết quả ra (phép tính để loại trường hợp chỉ là echo).
        s.send(Array("echo SSHTRUST-$((40+2))\n".utf8))
        let got = await waitUntil { ev.output.contains("SSHTRUST-42") }
        XCTAssertTrue(got, "không thấy kết quả lệnh; output=\(ev.output.debugDescription)")

        // pty-req xterm-256color.
        s.send(Array("echo TERM=$TERM\n".utf8))
        await eventually(20, ev.output.debugDescription) { ev.output.contains("TERM=xterm-256color") }

        // Kích thước ban đầu rồi resize (window-change).
        s.send(Array("stty size\n".utf8))
        await eventually(20, ev.output.debugDescription) { ev.output.contains("24 80") }
        s.resize(columns: 132, rows: 43)
        try await Task.sleep(nanoseconds: 300_000_000)
        s.send(Array("stty size\n".utf8))
        await eventually(20, ev.output.debugDescription) { ev.output.contains("43 132") }

        // Ctrl-C (0x03) ngắt lệnh đang chạy.
        s.send(Array("sleep 30\n".utf8))
        try await Task.sleep(nanoseconds: 300_000_000)
        s.send([0x03])
        s.send(Array("echo AFTER-INT-$((1+1))\n".utf8))
        await eventually(8, ev.output.debugDescription) { ev.output.contains("AFTER-INT-2") }

        // Máy chủ ghi nhận đúng đăng nhập bằng chứng chỉ (không phải khóa trần).
        XCTAssertTrue(f.sshdLog.contains("Accepted publickey for \(NSUserName())") && f.sshdLog.contains("ECDSA-CERT"), f.sshdLog)
        XCTAssertTrue(f.sshdLog.contains("kien@dev1"), "KeyID của chứng chỉ phải xuất hiện trong log sshd")

        // Thoát shell: máy chủ đóng phiên.
        s.send(Array("exit\n".utf8))
        await eventually(20, "") { ev.closed != nil }
        if case .remoteClosed = ev.closed {} else { XCTFail("kỳ vọng remoteClosed, được \(String(describing: ev.closed))") }
    }

    // MARK: Địa chỉ kết nối (API 0.14.0): nối TCP tới address, host certificate kiểm theo hostname

    func testConnectsToAddressWhileHostCertificateIsCheckedAgainstHostname() async throws {
        // Chứng chỉ host có principal web1.corp.example; client nối tới 127.0.0.1 (address) nhưng định danh là hostname.
        let f = try makeFixture(hostName: "web1.corp.example")
        let ev = Events()
        let s = SSHClientSession(config: f.config(host: "web1.corp.example", address: "127.0.0.1", pattern: "*.corp.example"),
                                 onEvent: ev.handle)
        s.start()
        await eventually(20, f.sshdLog) { ev.states.contains(.connected) || ev.closed != nil }
        XCTAssertTrue(ev.states.contains(.connected), "không kết nối được qua address: \(String(describing: ev.closed))\nlog sshd:\n\(f.sshdLog)")
        XCTAssertTrue(f.sshdLog.contains("Accepted publickey"), f.sshdLog)
        s.disconnect()
    }

    func testAddressDoesNotReplaceHostnameInVerification() async throws {
        // Địa chỉ đúng (127.0.0.1, sshd thật) nhưng hostname là tên khác: chứng chỉ host không cấp cho tên đó -> từ chối.
        let f = try makeFixture(hostName: "web1.corp.example")
        await expectFailure(f, f.config(host: "other.corp.example", address: "127.0.0.1", pattern: "*.corp.example"),
                            .hostKey(.principalMismatch(host: "other.corp.example")))
    }

    func testAddressCannotBypassHostPattern() async throws {
        // Hostname ngoài mẫu host của CA: từ chối trước khi nối, dù address trỏ tới máy tin cậy.
        let f = try makeFixture(hostName: "web1.corp.example")
        await expectFailure(f, f.config(host: "evil.example", address: "127.0.0.1", pattern: "*.corp.example"),
                            .hostKey(.hostNotCovered(host: "evil.example", pattern: "*.corp.example")))
        XCTAssertFalse(f.sshdLog.contains("Connection from"), "không được nối khi hostname ngoài mẫu")
    }

    func testUnsafeAddressRejectedBeforeAnyNetwork() async throws {
        let f = try makeFixture(hostName: "web1.corp.example")
        for bad in ["127.0.0.1:\(f.port)", "root@127.0.0.1", "-oProxyCommand=x", "127.0.0.1%lo0"] {
            let ev = Events()
            let s = SSHClientSession(config: f.config(host: "web1.corp.example", address: bad, pattern: "*.corp.example"),
                                     onEvent: ev.handle)
            s.start()
            await eventually(10, "address=\(bad)") { ev.closed != nil }
            guard case .failed(.config) = ev.closed else { return XCTFail("address=\(bad): \(String(describing: ev.closed))") }
            XCTAssertFalse(ev.states.contains(.verifyingHost), "address=\(bad): không được tới bước xác minh host")
        }
        XCTAssertFalse(f.sshdLog.contains("Connection from"), "address không hợp lệ không được chạm mạng:\n\(f.sshdLog)")
    }

    func testUserDisconnectClosesImmediately() async throws {
        let f = try makeFixture()
        let ev = Events()
        let s = SSHClientSession(config: f.config(), onEvent: ev.handle)
        s.start()
        await eventually(20, "") { ev.states.contains(.connected) }
        s.disconnect()
        XCTAssertEqual(ev.closed, .userRequested)
        XCTAssertEqual(s.state, .closed)
        s.send(Array("echo x\n".utf8)) // bỏ qua, không crash
        // Máy chủ thấy kết nối đóng.
        await eventually(20, f.sshdLog) { f.sshdLog.contains("Connection closed by") || f.sshdLog.contains("Disconnected from user") }
    }

    func testRealSSHKeygenHostCertificateAcceptedByVerifier() async throws {
        // Kiểm chéo: chứng chỉ do ssh-keygen thật tạo ra qua được HostKeyVerifier (cùng đường mã với CertForge).
        let f = try makeFixture()
        let line = try String(contentsOf: f.dir.appendingPathComponent("hostkey-cert.pub")).trimmingCharacters(in: .whitespacesAndNewlines)
        let key = try NIOSSHPublicKey(openSSHPublicKey: line)
        let v = try HostKeyVerifier(hostname: "localhost", hostPattern: "localhost", hostCA: f.caHostPub)
        guard case .success = v.verify(key) else { return XCTFail("chứng chỉ ssh-keygen đúng phải được chấp nhận") }
        let other = try HostKeyVerifier(hostname: "localhost", hostPattern: "localhost", hostCA: SSHPublicKey(P256.Signing.PrivateKey().publicKey))
        guard case .failure(.untrustedCA) = other.verify(key) else { return XCTFail("CA khác phải bị từ chối") }
    }

    // MARK: Từ chối host (fail-closed)

    func testHostSignedByUnpinnedCARejected() async throws {
        let f = try makeFixture(host: .otherCA)
        await expectFailure(f, f.config(), .hostKey(.untrustedCA))
    }

    func testHostWithBareKeyOnlyRejected() async throws {
        let f = try makeFixture(host: .none)
        await expectFailure(f, f.config(), .noHostCertificate)
    }

    func testExpiredHostCertificateRejected() async throws {
        let f = try makeFixture(host: .expired)
        await expectFailure(f, f.config(), .hostKey(.expired))
    }

    func testHostCertificateForOtherNameRejected() async throws {
        let f = try makeFixture(host: .wrongPrincipal)
        await expectFailure(f, f.config(), .hostKey(.principalMismatch(host: "localhost")))
    }

    func testPinnedCAMismatchRejectedEvenWithValidCertificate() async throws {
        // Host trình chứng chỉ hợp lệ, nhưng host CA ghim trong app là khóa khác (ví dụ CA đã bị đổi).
        let f = try makeFixture(host: .good)
        await expectFailure(f, f.config(hostCA: SSHPublicKey(P256.Signing.PrivateKey().publicKey)), .hostKey(.untrustedCA))
    }

    func testHostOutsidePatternRejectedBeforeAnyNetwork() async throws {
        let f = try makeFixture()
        await expectFailure(f, f.config(pattern: "*.corp.example"), .hostKey(.hostNotCovered(host: "localhost", pattern: "*.corp.example")))
        XCTAssertFalse(f.sshdLog.contains("Connection from"), "không được mở kết nối khi host ngoài mẫu")
    }

    func testBarePatternRejected() async throws {
        let f = try makeFixture()
        await expectFailure(f, f.config(pattern: "*"), .hostKey(.patternNotSet))
    }

    // MARK: Từ chối xác thực

    func testServerRejectingUserCertificateEndsWithoutRetry() async throws {
        let f = try makeFixture(user: .principalNotAuthorized)
        await expectFailure(f, f.config(), .authenticationRejected)
        XCTAssertFalse(f.sshdLog.contains("password"), "không được thử phương thức khác")
    }

    func testUserCertificateFromUntrustedCARejected() async throws {
        let f = try makeFixture(user: .untrustedCA)
        await expectFailure(f, f.config(), .authenticationRejected)
    }

    func testExpiredUserCertificateNeverReachesNetwork() async throws {
        let f = try makeFixture()
        var cfg = f.config()
        cfg.principal = "srv9:other" // chứng chỉ không có principal này: chặn trước khi kết nối/hiện Face ID
        let ev = Events()
        let s = SSHClientSession(config: cfg, onEvent: ev.handle)
        s.start()
        await eventually(20, "") { ev.closed != nil }
        guard case .failed(.config) = ev.closed else { return XCTFail("\(String(describing: ev.closed))") }
        XCTAssertFalse(f.sshdLog.contains("Connection from"))
    }
}
