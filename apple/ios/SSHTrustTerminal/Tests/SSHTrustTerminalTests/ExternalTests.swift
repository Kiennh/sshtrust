import CryptoKit
import Foundation
import NIOSSH
import SSHTrustKit
import XCTest
@testable import SSHTrustTerminal

/// Máy chủ ngoài: đọc khóa riêng OpenSSH, xác minh host key bằng dấu vân tay đã ghim, đăng nhập bằng khóa với sshd thật.
final class ExternalTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    var dir: URL!
    var sshd: Process?

    override func setUpWithError() throws {
        for p in ["/usr/bin/ssh-keygen"] where !FileManager.default.isExecutableFile(atPath: p) { throw XCTSkip("thiếu \(p)") }
        dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("sshtrust-ext-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    override func tearDown() {
        if let p = sshd {
            let done = DispatchSemaphore(value: 0)
            p.terminationHandler = { _ in done.signal() }
            if p.isRunning { p.terminate(); _ = done.wait(timeout: .now() + 5) }
            sshd = nil
        }
        if let dir { try? FileManager.default.removeItem(at: dir) }
    }

    /// `Process.waitUntilExit` treo khi test đồng bộ chạy trước test async trong cùng tiến trình xctest; chờ bằng semaphore.
    func keygen(_ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        p.arguments = ["-q"] + args
        p.currentDirectoryURL = dir
        let out = Pipe(); p.standardOutput = out; p.standardError = out
        let done = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in done.signal() }
        try p.run()
        guard done.wait(timeout: .now() + 20) == .success else { p.terminate(); throw NSError(domain: "fixture", code: 2) }
        guard p.terminationStatus == 0 else {
            throw NSError(domain: "fixture", code: Int(p.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)])
        }
    }

    func read(_ f: String) throws -> String { try String(contentsOf: dir.appendingPathComponent(f)) }

    // MARK: Phân tích khóa

    func testParseKeysGeneratedBySSHKeygenMatchPublicKeys() throws {
        for (name, args, type) in [("ed", ["-t", "ed25519"], ExternalKeyType.ed25519),
                                   ("p256", ["-t", "ecdsa", "-b", "256"], .p256),
                                   ("p384", ["-t", "ecdsa", "-b", "384"], .p384),
                                   ("p521", ["-t", "ecdsa", "-b", "521"], .p521)] {
            try keygen(args + ["-N", "", "-f", name])
            let key = try ExternalPrivateKey.parseOpenSSH(read(name))
            XCTAssertEqual(key.type, type)
            // Khóa công khai suy ra khớp file .pub do ssh-keygen ghi (bỏ comment).
            let pub = try read(name + ".pub").split(separator: " ").prefix(2).joined(separator: " ")
            XCTAssertEqual(key.publicKeyLine, pub, name)
            XCTAssertTrue(key.fingerprint.hasPrefix("SHA256:"))
            // Lưu rồi nạp lại vẫn là cùng khóa.
            let again = try ExternalPrivateKey(type: key.type, raw: key.rawRepresentation)
            XCTAssertEqual(again.publicKeyLine, key.publicKeyLine, name)
        }
    }

    func testEncryptedKeyRejectedWithClearError() throws {
        try keygen(["-t", "ed25519", "-N", "secret-pass", "-f", "enc"])
        XCTAssertThrowsError(try ExternalPrivateKey.parseOpenSSH(read("enc"))) { XCTAssertEqual($0 as? ExternalKeyError, .encrypted) }
    }

    func testRSAAndLegacyPEMRejected() throws {
        try keygen(["-t", "rsa", "-b", "2048", "-N", "", "-f", "rsa"])
        XCTAssertThrowsError(try ExternalPrivateKey.parseOpenSSH(read("rsa"))) { XCTAssertEqual($0 as? ExternalKeyError, .unsupportedType("ssh-rsa")) }
        XCTAssertThrowsError(try ExternalPrivateKey.parseOpenSSH("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----")) {
            XCTAssertEqual($0 as? ExternalKeyError, .notOpenSSHFormat)
        }
        XCTAssertThrowsError(try ExternalPrivateKey.parseOpenSSH("")) { XCTAssertEqual($0 as? ExternalKeyError, .notOpenSSHFormat) }
    }

    func testTruncatedAndCorruptedKeyRejected() throws {
        try keygen(["-t", "ed25519", "-N", "", "-f", "k"])
        let pem = try read("k")
        XCTAssertThrowsError(try ExternalPrivateKey.parseOpenSSH(String(pem.prefix(pem.count / 2))))
        // Đổi một byte trong thân base64: số kiểm tra hoặc khóa công khai không còn khớp.
        var lines = pem.split(separator: "\n").map(String.init)
        var body = Array(lines[2])
        body[10] = body[10] == "A" ? "B" : "A"
        lines[2] = String(body)
        XCTAssertThrowsError(try ExternalPrivateKey.parseOpenSSH(lines.joined(separator: "\n")))
    }

    func testGeneratedKeyHasUsablePublicLine() {
        for t in ExternalKeyType.allCases {
            let k = ExternalPrivateKey.generate(t)
            XCTAssertNotNil(try? NIOSSHPublicKey(openSSHPublicKey: k.publicKeyLine))
        }
        XCTAssertTrue(ExternalPrivateKey.generate(.ed25519).publicKeyLine.hasPrefix("ssh-ed25519 "))
    }

    // MARK: Host key

    func testExternalHostKeyVerifierPinning() throws {
        try keygen(["-t", "ed25519", "-N", "", "-f", "h"])
        let pubLine = try read("h.pub")
        let key = try NIOSSHPublicKey(openSSHPublicKey: pubLine)
        let fp = SSHFingerprint.sha256(ofPublicKeyLine: pubLine)!
        guard case .failure(.hostKeyUnknown(let info)) = ExternalHostKeyVerifier.evaluate(key, pinned: nil) else { return XCTFail("chưa ghim phải bị từ chối") }
        XCTAssertEqual(info.fingerprint, fp); XCTAssertEqual(info.algorithm, "ssh-ed25519")
        guard case .failure(.hostKeyUnknown) = ExternalHostKeyVerifier.evaluate(key, pinned: "") else { return XCTFail("ghim rỗng = chưa ghim") }
        guard case .success = ExternalHostKeyVerifier.evaluate(key, pinned: fp) else { return XCTFail("khớp ghim phải qua") }
        guard case .failure(.hostKeyChanged(let pinned, let now)) = ExternalHostKeyVerifier.evaluate(key, pinned: "SHA256:khac") else { return XCTFail("khác ghim phải bị từ chối") }
        XCTAssertEqual(pinned, "SHA256:khac"); XCTAssertEqual(now.fingerprint, fp)
    }

    // MARK: sshd thật (đăng nhập bằng khóa, host key trần)

    func startSSHD(passwordAuth: Bool = false) throws -> Int {
        guard FileManager.default.isExecutableFile(atPath: "/usr/sbin/sshd"), ProcessInfo.processInfo.environment["SSHTRUST_SKIP_SSHD"] != "1" else {
            throw XCTSkip("thiếu sshd hoặc SSHTRUST_SKIP_SSHD=1")
        }
        try keygen(["-t", "ed25519", "-N", "", "-f", "hostkey"])
        try keygen(["-t", "ed25519", "-N", "", "-f", "user"])
        try FileManager.default.copyItem(at: dir.appendingPathComponent("user.pub"), to: dir.appendingPathComponent("authorized_keys"))
        let port = IntegrationTests.Fixture.freePort()
        try """
        Port \(port)
        ListenAddress 127.0.0.1
        HostKey \(dir.path)/hostkey
        AuthorizedKeysFile \(dir.path)/authorized_keys
        PubkeyAuthentication yes
        PasswordAuthentication \(passwordAuth ? "yes" : "no")
        KbdInteractiveAuthentication no
        UsePAM no
        StrictModes no
        PidFile \(dir.path)/sshd.pid
        LogLevel VERBOSE
        """.write(to: dir.appendingPathComponent("sshd_config"), atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/sshd")
        p.arguments = ["-D", "-e", "-f", dir.appendingPathComponent("sshd_config").path]
        let log = dir.appendingPathComponent("sshd.log")
        FileManager.default.createFile(atPath: log.path, contents: nil)
        let h = try FileHandle(forWritingTo: log)
        p.standardError = h; p.standardOutput = h
        try p.run(); sshd = p
        let end = Date().addingTimeInterval(10)
        while Date() < end {
            let s = socket(AF_INET, SOCK_STREAM, 0)
            var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1"); a.sin_port = UInt16(port).bigEndian
            a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            close(s)
            if r == 0 { return port }
            Thread.sleep(forTimeInterval: 0.05)
        }
        throw NSError(domain: "fixture", code: 1)
    }

    var sshdLog: String { (try? read("sshd.log")) ?? "" }

    func run(_ cfg: ExternalSessionConfig) async -> (IntegrationTests.Events, SSHClientSession) {
        let ev = IntegrationTests.Events()
        let s = SSHClientSession(external: cfg, onEvent: ev.handle)
        s.start()
        let end = Date().addingTimeInterval(20)
        while Date() < end, ev.closed == nil, !ev.states.contains(.connected) { try? await Task.sleep(nanoseconds: 25_000_000) }
        return (ev, s)
    }

    func hostFingerprint() throws -> String { SSHFingerprint.sha256(ofPublicKeyLine: try read("hostkey.pub"))! }

    func testLoginWithEd25519KeyAndPinnedHostKey() async throws {
        let port = try startSSHD()
        let key = try ExternalPrivateKey.parseOpenSSH(read("user"))
        let (ev, s) = await run(ExternalSessionConfig(host: "127.0.0.1", port: port, username: NSUserName(), credential: .privateKey(key),
                                                         pinnedHostKey: try hostFingerprint(), connectTimeout: .seconds(5)))
        XCTAssertTrue(ev.states.contains(.connected), "\(String(describing: ev.closed))\n\(sshdLog)")
        s.send(Array("echo EXT-$((20+22))\n".utf8))
        let end = Date().addingTimeInterval(20)
        while Date() < end, !ev.output.contains("EXT-42") { try? await Task.sleep(nanoseconds: 25_000_000) }
        XCTAssertTrue(ev.output.contains("EXT-42"), ev.output.debugDescription)
        XCTAssertTrue(sshdLog.contains("Accepted publickey for \(NSUserName())") && sshdLog.contains("ED25519"), sshdLog)
        s.disconnect()
    }

    func testUnpinnedHostStopsBeforeAuthentication() async throws {
        let port = try startSSHD()
        let key = try ExternalPrivateKey.parseOpenSSH(read("user"))
        let (ev, _) = await run(ExternalSessionConfig(host: "127.0.0.1", port: port, username: NSUserName(), credential: .privateKey(key),
                                                         pinnedHostKey: nil, connectTimeout: .seconds(5)))
        let fp = try hostFingerprint()
        XCTAssertEqual(ev.closed, .failed(.hostKeyUnknown(HostKeyInfo(algorithm: "ssh-ed25519", fingerprint: fp))), sshdLog)
        XCTAssertFalse(ev.states.contains(.authenticating))
        XCTAssertFalse(sshdLog.contains("Accepted"), "không được đăng nhập khi host chưa ghim")
    }

    func testChangedHostKeyRejected() async throws {
        let port = try startSSHD()
        let key = try ExternalPrivateKey.parseOpenSSH(read("user"))
        let (ev, _) = await run(ExternalSessionConfig(host: "127.0.0.1", port: port, username: NSUserName(), credential: .privateKey(key),
                                                         pinnedHostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", connectTimeout: .seconds(5)))
        guard case .failed(.hostKeyChanged(let pinned, let now)) = ev.closed else { return XCTFail("\(String(describing: ev.closed))") }
        XCTAssertEqual(pinned, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        XCTAssertEqual(now.fingerprint, try hostFingerprint())
        XCTAssertFalse(sshdLog.contains("Accepted"))
    }

    func testWrongKeyRejectedWithoutRetry() async throws {
        let port = try startSSHD()
        let (ev, _) = await run(ExternalSessionConfig(host: "127.0.0.1", port: port, username: NSUserName(),
                                                         credential: .privateKey(.generate(.ed25519)),
                                                         pinnedHostKey: try hostFingerprint(), connectTimeout: .seconds(5)))
        XCTAssertEqual(ev.closed, .failed(.authenticationRejected), sshdLog)
    }

    func testPasswordRejectedWhenServerDisablesPasswordAuth() async throws {
        let port = try startSSHD(passwordAuth: false)
        let (ev, _) = await run(ExternalSessionConfig(host: "127.0.0.1", port: port, username: NSUserName(), credential: .password("whatever"),
                                                         pinnedHostKey: try hostFingerprint(), connectTimeout: .seconds(5)))
        XCTAssertEqual(ev.closed, .failed(.noPasswordAuth), sshdLog)
    }

    func testWrongPasswordRejected() async throws {
        let port = try startSSHD(passwordAuth: true)
        let (ev, _) = await run(ExternalSessionConfig(host: "127.0.0.1", port: port, username: NSUserName(), credential: .password("definitely-wrong"),
                                                         pinnedHostKey: try hostFingerprint(), connectTimeout: .seconds(5)))
        XCTAssertEqual(ev.closed, .failed(.authenticationRejected), sshdLog)
    }

    func testEmptyPasswordAndEmptyUserRejectedBeforeNetwork() async throws {
        let (ev, _) = await run(ExternalSessionConfig(host: "127.0.0.1", port: 1, username: "u", credential: .password(""), pinnedHostKey: nil))
        guard case .failed(.config) = ev.closed else { return XCTFail("\(String(describing: ev.closed))") }
    }
}
