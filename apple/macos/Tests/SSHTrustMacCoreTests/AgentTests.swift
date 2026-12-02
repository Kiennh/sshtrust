import CryptoKit
import Darwin
import Foundation
import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

/// Chứng chỉ ecdsa-sha2-nistp256 tổng hợp (chữ ký CA giả): đủ để agent đọc, không để xác thực với sshd.
func makeCert(for pub: SSHPublicKey, keyID: String = "kien@d-1", principals: [String] = ["web1:deploy"],
              validAfter: UInt64 = 1000, validBefore: UInt64 = 2000, kind: UInt32 = 1) -> SSHCertificate {
    var w = SSHWriter()
    w.string("ecdsa-sha2-nistp256-cert-v01@openssh.com")
    w.string(Data(repeating: 7, count: 32))
    w.string(SSHPublicKey.curveName)
    w.string(pub.x963)
    w.raw(Data([0, 0, 0, 0, 0, 0, 0, 5]))      // serial (uint64)
    w.uint32(kind)
    w.string(keyID)
    var p = SSHWriter(); for x in principals { p.string(x) }
    w.string(p.data)
    var va = SSHWriter(); va.uint32(UInt32(validAfter >> 32)); va.uint32(UInt32(validAfter & 0xffffffff))
    var vb = SSHWriter(); vb.uint32(UInt32(validBefore >> 32)); vb.uint32(UInt32(validBefore & 0xffffffff))
    w.raw(va.data); w.raw(vb.data)
    w.string(Data()); w.string(Data()); w.string(Data())    // critical options, extensions, reserved
    w.string(Data([1, 2, 3])); w.string(Data([4, 5, 6]))    // signature key, signature
    return try! SSHCertificate(blob: w.data)
}

/// Dữ liệu ssh gửi agent để ký khi xác thực bằng chứng chỉ `cert` (RFC 4252 mục 7, có biến thể hostbound).
func userAuthData(for cert: SSHCertificate, session: UInt8 = 9, user: String = "kien", service: String = "ssh-connection",
                  method: String = "publickey", hasSig: UInt8 = 1, algo: String? = nil, blob: Data? = nil,
                  hostKey: Data? = nil, trailing: Data = Data()) -> Data {
    var w = SSHWriter()
    w.string(Data(repeating: session, count: 32)); w.byte(50); w.string(user); w.string(service); w.string(method)
    w.byte(hasSig); w.string(algo ?? cert.keyType); w.string(blob ?? cert.blob)
    if let h = hostKey { w.string(h) }
    w.raw(trailing)
    return w.data
}

final class AgentTests: XCTestCase {
    var root: URL!
    var sock: String { root.appendingPathComponent("run/agent.sock").path }
    var clock: Date = Date(timeIntervalSince1970: 1500)
    let key = SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
    var servers: [SSHAgentServer] = []

    override func setUp() {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("ag-" + String(UUID().uuidString.prefix(8)), isDirectory: true)
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }
    override func tearDown() { servers.forEach { $0.stop() }; try? FileManager.default.removeItem(at: root) }

    func server(_ limits: SSHAgentServer.Limits = .init(), path: String? = nil) -> SSHAgentServer {
        let k = key
        let s = SSHAgentServer(socketPath: path ?? sock, limits: limits, now: { [unowned self] in clock })
        s.setKeyProvider { k }
        servers.append(s)
        return s
    }

    func eq(_ s: SSHAgentServer, _ request: Data, _ expected: Data, _ msg: String = "", file: StaticString = #filePath, line: UInt = #line) async {
        let r = await s.handle(request)
        XCTAssertEqual(r, expected, msg, file: file, line: line)
    }

    func req(_ type: UInt8, _ build: (inout SSHWriter) -> Void = { _ in }) -> Data {
        var w = SSHWriter(); w.byte(type); build(&w); return w.data
    }
    func signReq(_ blob: Data, _ data: Data, flags: UInt32 = 0) -> Data {
        req(13) { $0.string(blob); $0.string(data); $0.uint32(flags) }
    }

    // MARK: Giao thức (không cần socket)

    func testEmptyIdentities() async {
        await eq(server(), req(11), Data([12, 0, 0, 0, 0]))
    }

    func testIdentitiesAreValidCertBlobsWithKeyIDComment() async throws {
        let s = server()
        let c = makeCert(for: key.publicKey, keyID: "kien@d-9")
        try s.register(certificate: c)
        var rd = SSHReader(await s.handle(req(11)))
        XCTAssertEqual(try rd.byte(), 12)
        XCTAssertEqual(try rd.uint32(), 1)
        XCTAssertEqual(try rd.string(), c.blob)
        XCTAssertEqual(try rd.utf8String(), "kien@d-9")
        XCTAssertTrue(rd.isAtEnd)
        // Hết hạn thì biến mất khỏi danh sách.
        clock = Date(timeIntervalSince1970: 2001)
        await eq(s, req(11), Data([12, 0, 0, 0, 0]))
    }

    func testRegisterRejectsForeignExpiredHostAndNotYetValid() throws {
        let s = server()
        let other = SSHPublicKey(P256.Signing.PrivateKey().publicKey)
        XCTAssertThrowsError(try s.register(certificate: makeCert(for: other)))                     // khóa khác
        XCTAssertThrowsError(try s.register(certificate: makeCert(for: key.publicKey, validBefore: 1400)))  // đã hết hạn
        XCTAssertThrowsError(try s.register(certificate: makeCert(for: key.publicKey, validAfter: 1600)))   // chưa hiệu lực
        XCTAssertThrowsError(try s.register(certificate: makeCert(for: key.publicKey, kind: 2)))    // chứng chỉ host
    }

    func testSignProducesVerifiableSSHSignature() async throws {
        let s = server()
        let c = makeCert(for: key.publicKey)
        try s.register(certificate: c)
        let data = userAuthData(for: c)
        for flags: UInt32 in [0, 2, 4, 0xffff] {           // flags bị bỏ qua
            var rd = SSHReader(await s.handle(signReq(c.blob, data, flags: flags)))
            XCTAssertEqual(try rd.byte(), 14)
            let sig = try rd.string()
            XCTAssertTrue(rd.isAtEnd)
            // Dạng SSH wire: string(format) + string(mpint r || mpint s).
            var sr = SSHReader(sig)
            XCTAssertEqual(try sr.utf8String(), "ecdsa-sha2-nistp256")
            _ = try sr.string(); XCTAssertTrue(sr.isAtEnd)
            let raw = try PoP.rawRS(fromSSHSignature: sig)
            XCTAssertTrue(key.publicKey.cryptoKitKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: raw), for: data))
        }
    }

    func testSignRefusesUnknownExpiredAndPlainKeyBlobs() async throws {
        let s = server()
        let c = makeCert(for: key.publicKey)
        try s.register(certificate: c)
        let fail = Data([5])
        await eq(s, signReq(key.publicKey.blob, Data([1])), fail, "khóa trần (không phải chứng chỉ) bị từ chối")
        await eq(s, signReq(makeCert(for: key.publicKey, keyID: "x@y").blob, Data([1])), fail, "chứng chỉ chưa đăng ký")
        await eq(s, signReq(Data(), Data([1])), fail)
        clock = Date(timeIntervalSince1970: 2500)
        await eq(s, signReq(c.blob, userAuthData(for: c)), fail, "chứng chỉ hết hạn")
    }

    /// Chứng chỉ đã đăng ký nhưng dữ liệu không phải userauth hợp lệ cho nó: không bao giờ ký.
    func testSignOnlyUserAuthForTheRequestedCertificate() async throws {
        let s = server()
        let c = makeCert(for: key.publicKey)
        let other = makeCert(for: key.publicKey, keyID: "other@x")          // chứng chỉ khác, cùng khóa
        try s.register(certificate: c)
        let fail = Data([5])
        func signs(_ d: Data) async -> Bool { await s.handle(signReq(c.blob, d)).first == 14 }

        let good = userAuthData(for: c)
        let ok1 = await signs(good)
        let ok2 = await signs(userAuthData(for: c, method: "publickey-hostbound-v00@openssh.com", hostKey: Data([5, 5])))
        XCTAssertTrue(ok1); XCTAssertTrue(ok2)

        var sshsig = SSHWriter()
        sshsig.raw(Data("SSHSIG".utf8)); sshsig.uint32(1); sshsig.string("file"); sshsig.string(""); sshsig.string("sha512"); sshsig.string(Data(repeating: 1, count: 64))
        let bad: [(String, Data)] = [
            ("rỗng", Data()),
            ("tùy ý", Data("sign-this-arbitrary-data".utf8)),
            ("SSHSIG", sshsig.data),
            ("sai loại gói", userAuthData(for: c).replacingByte(at: 4 + 32, with: 51)),
            ("sai service", userAuthData(for: c, service: "ssh-userauth")),
            ("sai method", userAuthData(for: c, method: "password")),
            ("sai method (none)", userAuthData(for: c, method: "none")),
            ("sai algo", userAuthData(for: c, algo: "ecdsa-sha2-nistp256")),
            ("sai blob", userAuthData(for: c, blob: other.blob)),
            ("blob khóa trần", userAuthData(for: c, blob: key.publicKey.blob)),
            ("has-signature = false", userAuthData(for: c, hasSig: 0)),
            ("byte thừa", userAuthData(for: c, trailing: Data([0]))),
            ("hostbound thiếu hostkey", userAuthData(for: c, method: "publickey-hostbound-v00@openssh.com")),
            ("hostbound byte thừa", userAuthData(for: c, method: "publickey-hostbound-v00@openssh.com", hostKey: Data([1]), trailing: Data([0]))),
            ("độ dài lớn bất thường", userAuthData(for: c).replacingBytes(at: 0, with: [0xff, 0xff, 0xff, 0xff])),
            ("độ dài lớn ở blob", {
                var w = SSHWriter(); w.string(Data(repeating: 9, count: 32)); w.byte(50); w.string("kien"); w.string("ssh-connection")
                w.string("publickey"); w.byte(1); w.string(c.keyType); w.uint32(0xffff_fff0); w.raw(c.blob); return w.data }()),
            ("cắt cụt", Data(userAuthData(for: c).dropLast(1))),
        ]
        for (name, d) in bad { await eq(s, signReq(c.blob, d), fail, name) }
        // Yêu cầu userauth hợp lệ nhưng cho chứng chỉ khác (chưa đăng ký) cũng bị từ chối.
        await eq(s, signReq(other.blob, userAuthData(for: other)), fail, "chứng chỉ chưa đăng ký")
    }

    func testEverythingElseIsFailure() async throws {
        let s = server()
        try s.register(certificate: makeCert(for: key.publicKey))
        let fail = Data([5])
        await eq(s, Data(), fail)
        for t: UInt8 in [0, 1, 2, 3, 4, 8, 9, 10, 15, 17, 18, 19, 20, 22, 23, 25, 26, 28, 99, 255] {
            await eq(s, req(t), fail, "type \(t)")
        }
        await eq(s, req(27) { $0.string("session-bind@openssh.com"); $0.string(Data()); $0.string(Data()); $0.string(Data()); $0.byte(0) }, fail)
        await eq(s, req(27) { $0.string("query") }, fail)
        // REQUEST_IDENTITIES có byte thừa, SIGN_REQUEST thiếu/thừa trường.
        await eq(s, Data([11, 0]), fail)
        await eq(s, req(13) { $0.string(Data([1])) }, fail)
        await eq(s, req(13) { $0.string(Data([1])); $0.string(Data([2])); $0.uint32(0); $0.byte(9) }, fail)
        await eq(s, Data([13, 0xff, 0xff, 0xff, 0xff]), fail)
    }

    func testKeyProviderChangeDropsIdentities() async throws {
        let s = server()
        try s.register(certificate: makeCert(for: key.publicKey))
        s.setKeyProvider { self.key }
        await eq(s, req(11), Data([12, 0, 0, 0, 0]))
    }

    func testSignFailureWhenKeyCannotSign() async throws {
        struct Boom: Error {}
        let s = server()
        let c = makeCert(for: key.publicKey)
        try s.register(certificate: c)
        let k = key
        final class Flip: @unchecked Sendable { var fail = false }
        let f = Flip()
        s.setKeyProvider { if f.fail { throw Boom() }; return k }
        try s.register(certificate: c)
        f.fail = true
        await eq(s, signReq(c.blob, userAuthData(for: c)), Data([5]))
    }

    // MARK: Socket thật

    func connect(_ path: String? = nil) -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        let p = path ?? sock
        withUnsafeMutableBytes(of: &addr.sun_path) { b in for (i, c) in p.utf8.enumerated() { b[i] = c }; b[p.utf8.count] = 0 }
        let r = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        if r != 0 { close(fd); return -1 }
        return fd
    }
    func send(_ fd: Int32, _ packet: Data) {
        var w = SSHWriter(); w.string(packet)
        _ = w.data.withUnsafeBytes { write(fd, $0.baseAddress, w.data.count) }
    }
    func recvPacket(_ fd: Int32, timeout: TimeInterval = 5) -> Data? {
        guard let l = SSHAgentServer.readExact(fd, 4, firstTimeout: timeout, timeout: timeout) else { return nil }
        let n = l.reduce(0) { ($0 << 8) | Int($1) }
        return SSHAgentServer.readExact(fd, n, firstTimeout: timeout, timeout: timeout)
    }
    /// true khi bên kia đã đóng kết nối (EOF) trong `timeout`.
    func closedByPeer(_ fd: Int32, timeout: TimeInterval = 3) -> Bool {
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&p, 1, Int32(timeout * 1000)) > 0 else { return false }
        var b: UInt8 = 0
        return read(fd, &b, 1) <= 0
    }
    func mode(_ p: String) -> Int { var st = stat(); lstat(p, &st); return Int(st.st_mode & 0o777) }

    func testServesOverRealSocketWithTightPermissions() async throws {
        let s = server()
        let c = makeCert(for: key.publicKey)
        try s.register(certificate: c)
        try s.ensureRunning()
        XCTAssertEqual(mode(root.appendingPathComponent("run").path), 0o700)
        XCTAssertEqual(mode(sock), 0o600)
        var st = stat(); lstat(sock, &st); XCTAssertEqual(st.st_mode & S_IFMT, S_IFSOCK)

        let fd = connect(); defer { close(fd) }
        XCTAssertGreaterThanOrEqual(fd, 0)
        send(fd, req(11))
        var rd = SSHReader(try XCTUnwrap(recvPacket(fd)))
        XCTAssertEqual(try rd.byte(), 12); XCTAssertEqual(try rd.uint32(), 1)
        // Nhiều yêu cầu trên cùng một kết nối (ssh làm vậy).
        send(fd, signReq(c.blob, userAuthData(for: c)))
        var sr = SSHReader(try XCTUnwrap(recvPacket(fd)))
        XCTAssertEqual(try sr.byte(), 14)
        send(fd, req(27) { $0.string("session-bind@openssh.com") })
        XCTAssertEqual(recvPacket(fd), Data([5]))
    }

    func testRemovesStaleSocketButRefusesForeignFile() throws {
        try MacLocalization.$localeOverride.withValue(Locale(identifier: "vi")) {
        // Socket cũ do tiến trình trước bỏ lại.
        let runDir = root.appendingPathComponent("run")
        try FileManager.default.createDirectory(at: runDir, withIntermediateDirectories: true)
        let old = server(); try old.ensureRunning()
        // Giả lập chết đột ngột: không gọi stop() của `old`, tạo server mới trên cùng đường dẫn.
        let s = server(); try s.ensureRunning()
        let fd = connect(); XCTAssertGreaterThanOrEqual(fd, 0); close(fd)
        s.stop(); old.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: sock), "stop() dọn socket")

        try Data("x".utf8).write(to: URL(fileURLWithPath: sock))
        XCTAssertThrowsError(try server().ensureRunning()) { XCTAssertTrue(($0 as? AgentError)?.message.contains("không phải socket") == true) }
        XCTAssertEqual(try String(contentsOfFile: sock), "x", "không ghi đè file lạ")
        try FileManager.default.removeItem(atPath: sock)
        try FileManager.default.createSymbolicLink(atPath: sock, withDestinationPath: "/etc/hosts")
        XCTAssertThrowsError(try server().ensureRunning())
    }
    }

    func testRefusesSymlinkedRunDirAndTightensLooseOne() throws {
        let real = root.appendingPathComponent("real"); try FileManager.default.createDirectory(at: real, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("run"), withDestinationURL: real)
        XCTAssertThrowsError(try server().ensureRunning())
        try FileManager.default.removeItem(at: root.appendingPathComponent("run"))
        try FileManager.default.createDirectory(at: root.appendingPathComponent("run"), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        try server().ensureRunning()
        XCTAssertEqual(mode(root.appendingPathComponent("run").path), 0o700)
    }

    func testEnsureRunningRebuildsSocketAfterItWasDeleted() throws {
        let s = server(); try s.ensureRunning()
        try s.ensureRunning()                                  // idempotent
        try FileManager.default.removeItem(atPath: sock)       // ví dụ StateDir.wipe() sau đăng xuất
        try s.ensureRunning()
        let fd = connect(); XCTAssertGreaterThanOrEqual(fd, 0); close(fd)
    }

    func testRejectsOversizedPacketAndEmptyPacket() throws {
        var l = SSHAgentServer.Limits(); l.maxPacket = 1024
        try server(l).ensureRunning()
        let big = connect(); defer { close(big) }
        var w = SSHWriter(); w.uint32(1025)
        _ = w.data.withUnsafeBytes { write(big, $0.baseAddress, 4) }
        XCTAssertTrue(closedByPeer(big))
        let ok = connect(); defer { close(ok) }
        send(ok, req(11) { $0.raw(Data(repeating: 0, count: 100)) })   // dưới giới hạn: được trả lời FAILURE, không bị đóng
        XCTAssertEqual(recvPacket(ok), Data([5]))
        let empty = connect(); defer { close(empty) }
        var z = SSHWriter(); z.uint32(0)
        _ = z.data.withUnsafeBytes { write(empty, $0.baseAddress, 4) }
        XCTAssertTrue(closedByPeer(empty))
    }

    func testIdleAndSlowPacketTimeouts() throws {
        var l = SSHAgentServer.Limits(); l.idleTimeout = 0.3; l.packetTimeout = 0.3
        try server(l).ensureRunning()
        let idle = connect(); defer { close(idle) }
        XCTAssertTrue(closedByPeer(idle), "kết nối rảnh bị đóng")
        let slow = connect(); defer { close(slow) }
        var w = SSHWriter(); w.uint32(100)
        _ = w.data.withUnsafeBytes { write(slow, $0.baseAddress, 4) }  // hứa 100 byte rồi im lặng
        XCTAssertTrue(closedByPeer(slow), "gói treo bị đóng")
    }

    func testConnectionCap() throws {
        var l = SSHAgentServer.Limits(); l.maxConnections = 2
        try server(l).ensureRunning()
        let a = connect(), b = connect(); defer { close(a); close(b) }
        send(a, req(11)); XCTAssertNotNil(recvPacket(a))
        send(b, req(11)); XCTAssertNotNil(recvPacket(b))
        let c = connect(); defer { close(c) }
        XCTAssertTrue(closedByPeer(c), "kết nối thứ 3 bị đóng")
        close(a)                                                // nhả một chỗ
        Thread.sleep(forTimeInterval: 0.3)
        let d = connect(); defer { close(d) }
        send(d, req(11)); XCTAssertNotNil(recvPacket(d))
    }

    func testStopClosesConnectionsAndRemovesSocket() throws {
        let s = server(); try s.ensureRunning()
        let fd = connect(); defer { close(fd) }
        send(fd, req(11)); XCTAssertNotNil(recvPacket(fd))
        s.stop()
        XCTAssertTrue(closedByPeer(fd))
        XCTAssertFalse(FileManager.default.fileExists(atPath: sock))
        XCTAssertEqual(connect(), -1)
    }

    func testTooLongSocketPathFailsClearly() throws {
        try MacLocalization.$localeOverride.withValue(Locale(identifier: "vi")) {
        let long = root.appendingPathComponent(String(repeating: "d", count: 100)).appendingPathComponent("agent.sock").path
        XCTAssertThrowsError(try server(path: long).ensureRunning()) { XCTAssertTrue(($0 as? AgentError)?.message.contains("quá dài") == true) }
    }
    }

    func testSignsAreSerialized() async throws {
        // Hai kết nối ký cùng lúc: khóa chỉ bị gọi một lần tại một thời điểm.
        final class Probe: @unchecked Sendable {
            let lock = NSLock(); var active = 0; var maxActive = 0
            func enter() { lock.lock(); active += 1; maxActive = max(maxActive, active); lock.unlock() }
            func leave() { lock.lock(); active -= 1; lock.unlock() }
        }
        struct SlowKey: UserSigningKey {
            let inner: SoftwareSigningKey; let probe: Probe
            var publicKey: SSHPublicKey { inner.publicKey }
            func sign(_ m: Data) async throws -> Data {
                probe.enter()
                try await Task.sleep(nanoseconds: 150_000_000)
                probe.leave()
                return try await inner.sign(m)
            }
            func exportOpenSSHPrivateKey(comment: String) throws -> String? { nil }
        }
        let probe = Probe(); let k = SlowKey(inner: key, probe: probe)
        let s = SSHAgentServer(socketPath: sock, now: { self.clock }); servers.append(s)
        s.setKeyProvider { k }
        let c = makeCert(for: key.publicKey); try s.register(certificate: c)
        async let r1 = s.handle(signReq(c.blob, userAuthData(for: c, session: 1)))
        async let r2 = s.handle(signReq(c.blob, userAuthData(for: c, session: 2)))
        let (a, b) = await (r1, r2)
        XCTAssertEqual(a.first, 14); XCTAssertEqual(b.first, 14)
        XCTAssertEqual(probe.maxActive, 1)
    }
}

extension Data {
    func replacingByte(at i: Int, with b: UInt8) -> Data { var d = self; d[i] = b; return d }
    func replacingBytes(at i: Int, with bs: [UInt8]) -> Data { var d = self; d.replaceSubrange(i..<i + bs.count, with: bs); return d }
}
