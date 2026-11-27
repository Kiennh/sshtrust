import Darwin
import Foundation
import SSHTrustKit

/// Phần agent mà Connector/AppModel cần. Tách thành protocol để test không cần socket thật.
public protocol AgentService: AnyObject, Sendable {
    /// Đường dẫn socket mà `ssh -o IdentityAgent=` phải trỏ tới.
    var socketPath: String { get }
    /// Khóa người dùng dùng để ký (đổi khi backend được dựng lại).
    func setKeyProvider(_ p: @escaping @Sendable () throws -> any UserSigningKey)
    /// Đảm bảo socket đang lắng nghe (dựng lại nếu file socket đã bị xóa, ví dụ sau khi đăng xuất).
    func ensureRunning() throws
    /// Đăng ký chứng chỉ làm danh tính. Từ chối chứng chỉ hết hạn hoặc không thuộc khóa người dùng hiện tại.
    func register(certificate: SSHCertificate) throws
    /// Bỏ mọi danh tính.
    func clearIdentities()
    /// Dừng và dọn socket.
    func stop()
}

public struct AgentError: Error, LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }
}

/// ssh-agent tối thiểu (draft-miller-ssh-agent) phục vụ qua unix socket, chỉ cho chứng chỉ SSHTrust.
///
/// - Chỉ hai yêu cầu: `SSH_AGENTC_REQUEST_IDENTITIES` (11) và `SSH_AGENTC_SIGN_REQUEST` (13). Mọi loại khác
///   (kể cả extension 27 `session-bind@openssh.com`, add/remove/lock) trả `SSH_AGENT_FAILURE` (5).
/// - Danh tính = blob chứng chỉ (comment = KeyID) còn hạn đã được app đăng ký. Yêu cầu ký chỉ chấp nhận đúng
///   blob chứng chỉ đã đăng ký và còn hạn, và `data` phải là yêu cầu userauth `publickey` cho đúng blob đó (`UserAuthRequest`); ký bằng khóa người dùng (Secure Enclave: mỗi lần ký hiện hộp
///   Touch ID, đó là chủ ý). `flags` bị bỏ qua (ECDSA không có biến thể hash).
/// - Socket trong thư mục 0700, chính nó 0600; kết nối khác UID bị đóng; giới hạn kích thước gói, timeout
///   đọc và số kết nối đồng thời. Các lần ký được tuần tự hóa để không hiện nhiều hộp xác thực cùng lúc.
public final class SSHAgentServer: AgentService, @unchecked Sendable {
    public struct Limits: Sendable {
        public var maxPacket = 256 * 1024
        /// Chờ yêu cầu kế tiếp trên kết nối rảnh.
        public var idleTimeout: TimeInterval = 60
        /// Sau khi đã nhận byte đầu của một gói, thời gian tối đa cho mỗi lần đọc tiếp.
        public var packetTimeout: TimeInterval = 10
        public var maxConnections = 8
        public var maxIdentities = 64
        public init() {}
    }

    // Mã thông điệp (draft-miller-ssh-agent).
    static let failure: UInt8 = 5
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14

    /// `sun_path` của macOS dài tối đa 104 byte (gồm NUL).
    static let maxSocketPathBytes = 103

    public let socketPath: String
    let limits: Limits
    private let now: @Sendable () -> Date

    private let lock = NSLock()           // bảo vệ mọi trạng thái bên dưới
    private var keyProvider: (@Sendable () throws -> any UserSigningKey)?
    private var identities: [SSHCertificate] = []
    private var listenFD: Int32 = -1
    private var wakeWrite: Int32 = -1
    private var generation = 0
    private var connections: Set<Int32> = []
    private let signGate = DispatchSemaphore(value: 1)

    public init(socketPath: String, limits: Limits = Limits(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.socketPath = socketPath; self.limits = limits; self.now = now
    }

    deinit { stop() }

    // MARK: AgentService

    public func setKeyProvider(_ p: @escaping @Sendable () throws -> any UserSigningKey) {
        lock.lock(); defer { lock.unlock() }
        keyProvider = p
        identities = [] // khóa đổi thì danh tính cũ không còn đúng
    }

    public func register(certificate cert: SSHCertificate) throws {
        guard cert.kind == .user, cert.keyType == "ecdsa-sha2-nistp256-cert-v01@openssh.com" else {
            throw AgentError(message: "Chỉ nạp chứng chỉ người dùng ecdsa-sha2-nistp256 vào agent.")
        }
        guard cert.isValid(now: now()) else { throw AgentError(message: "Chứng chỉ đã hết hạn hoặc chưa có hiệu lực, không nạp vào agent.") }
        guard let provider = currentProvider() else { throw AgentError(message: "Agent chưa có khóa người dùng.") }
        let pub = try provider().publicKey
        guard cert.ecdsaPoint == pub.x963 else {
            throw AgentError(message: "Chứng chỉ không thuộc khóa người dùng của thiết bị này, không nạp vào agent.")
        }
        lock.lock(); defer { lock.unlock() }
        identities.removeAll { $0.blob == cert.blob }
        identities.append(cert)
        let t = now()
        identities.removeAll { !$0.isValid(now: t) }
        if identities.count > limits.maxIdentities { identities.removeFirst(identities.count - limits.maxIdentities) }
    }

    private func currentProvider() -> (@Sendable () throws -> any UserSigningKey)? {
        lock.lock(); defer { lock.unlock() }
        return keyProvider
    }

    public func clearIdentities() {
        lock.lock(); defer { lock.unlock() }
        identities = []
    }

    /// Danh tính còn hạn tại thời điểm hiện tại.
    func validIdentities() -> [SSHCertificate] {
        lock.lock(); defer { lock.unlock() }
        let t = now()
        identities.removeAll { !$0.isValid(now: t) }
        return identities
    }

    // MARK: Giao thức

    /// Xử lý một gói (không gồm 4 byte độ dài) và trả gói trả lời (cũng không gồm độ dài).
    func handle(_ packet: Data) async -> Data {
        guard let type = packet.first else { return Data([Self.failure]) }
        switch type {
        case Self.requestIdentities:
            guard packet.count == 1 else { return Data([Self.failure]) }
            return identitiesReply()
        case Self.signRequest:
            return await signReply(Data(packet.dropFirst()))
        default:
            return Data([Self.failure])
        }
    }

    func identitiesReply() -> Data {
        let ids = validIdentities()
        var w = SSHWriter()
        w.byte(Self.identitiesAnswer)
        w.uint32(UInt32(ids.count))
        for c in ids { w.string(c.blob); w.string(c.keyID) }
        return w.data
    }

    func signReply(_ body: Data) async -> Data {
        var r = SSHReader(body)
        guard let blob = try? r.string(), let data = try? r.string(), (try? r.uint32()) != nil, r.isAtEnd else {
            return Data([Self.failure])
        }
        let known = validIdentities().first { $0.blob == blob }
        guard let cert = known else { return Data([Self.failure]) }
        // Chỉ ký yêu cầu xác thực SSH cho đúng chứng chỉ này: không ký dữ liệu tùy ý, SSHSIG, hay userauth cho khóa khác.
        guard UserAuthRequest.isFor(data, algorithm: cert.keyType, blob: cert.blob) else { return Data([Self.failure]) }
        guard let provider = currentProvider() else { return Data([Self.failure]) }

        // Mỗi lần ký có thể hiện hộp Touch ID: chỉ một lần tại một thời điểm.
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            DispatchQueue.global().async { self.signGate.wait(); c.resume() }
        }
        defer { signGate.signal() }
        do {
            let key = try provider()
            guard key.publicKey.x963 == cert.ecdsaPoint, cert.isValid(now: now()) else { return Data([Self.failure]) }
            let rs = try await key.sign(data)
            var w = SSHWriter()
            w.byte(Self.signResponse)
            w.string(try PoP.sshSignature(rawRS: rs))
            return w.data
        } catch {
            return Data([Self.failure]) // không lộ nguyên nhân qua socket; người dùng thấy hộp xác thực/lỗi ở app
        }
    }

    // MARK: Socket

    public func ensureRunning() throws {
        lock.lock(); defer { lock.unlock() }
        if listenFD >= 0 {
            var st = stat()
            if lstat(socketPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK { return }
            stopLocked() // file socket đã bị xóa (đăng xuất, dọn thư mục): dựng lại
        }
        try startLocked()
    }

    private func startLocked() throws {
        guard socketPath.utf8.count <= Self.maxSocketPathBytes else {
            throw AgentError(message: "Đường dẫn socket quá dài cho unix socket (\(socketPath.utf8.count) byte, tối đa \(Self.maxSocketPathBytes)).")
        }
        let dirURL = URL(fileURLWithPath: socketPath).deletingLastPathComponent()
        try Self.prepareDirectory(dirURL)
        // Xóa socket cũ (tiến trình trước chết không dọn). Chỉ xóa nếu đúng là socket của mình, không xóa file lạ.
        var st = stat()
        if lstat(socketPath, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == geteuid() else {
                throw AgentError(message: "Đường dẫn agent đã có một thứ không phải socket của bạn; từ chối ghi đè.")
            }
            unlink(socketPath)
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentError(message: "Không tạo được socket (errno \(errno)).") }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            let bytes = Array(socketPath.utf8)
            for i in 0..<bytes.count { buf[i] = bytes[i] }
            buf[bytes.count] = 0
        }
        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) }
        }
        guard bound == 0 else {
            let e = errno; close(fd)
            throw AgentError(message: "Không bind được socket agent (errno \(e)).")
        }
        guard chmod(socketPath, 0o600) == 0, listen(fd, 16) == 0 else {
            let e = errno; close(fd); unlink(socketPath)
            throw AgentError(message: "Không mở được socket agent (errno \(e)).")
        }
        var pipeFDs: [Int32] = [0, 0]
        guard pipe(&pipeFDs) == 0 else { close(fd); unlink(socketPath); throw AgentError(message: "Không tạo được pipe (errno \(errno)).") }
        _ = fcntl(pipeFDs[0], F_SETFD, FD_CLOEXEC); _ = fcntl(pipeFDs[1], F_SETFD, FD_CLOEXEC)
        listenFD = fd; wakeWrite = pipeFDs[1]
        generation += 1
        let gen = generation
        let wakeRead = pipeFDs[0]
        Thread.detachNewThread { [weak self] in self?.acceptLoop(listenFD: fd, wakeRead: wakeRead, generation: gen) }
    }

    /// Thư mục 0700 của đúng user, không phải symlink.
    static func prepareDirectory(_ url: URL) throws {
        var st = stat()
        if lstat(url.path, &st) != 0 {
            guard errno == ENOENT else { throw AgentError(message: "Không kiểm tra được thư mục agent (errno \(errno)).") }
            do { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]) }
            catch { throw AgentError(message: "Không tạo được thư mục agent: \(error.localizedDescription)") }
            guard lstat(url.path, &st) == 0 else { throw AgentError(message: "Không kiểm tra được thư mục agent (errno \(errno)).") }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else { throw AgentError(message: "Thư mục agent là symlink hoặc file, từ chối dùng.") }
        guard st.st_uid == geteuid() else { throw AgentError(message: "Thư mục agent thuộc user khác, từ chối dùng.") }
        if (st.st_mode & 0o777) != 0o700, chmod(url.path, 0o700) != 0 {
            throw AgentError(message: "Không siết được quyền thư mục agent (errno \(errno)).")
        }
    }

    public func stop() {
        lock.lock(); defer { lock.unlock() }
        stopLocked()
    }

    private func stopLocked() {
        guard listenFD >= 0 else { return }
        generation += 1
        close(wakeWrite)              // đóng đầu ghi của pipe đánh thức acceptLoop; nó tự đóng listenFD và đầu đọc
        listenFD = -1; wakeWrite = -1
        unlink(socketPath)
        for fd in connections { shutdown(fd, SHUT_RDWR) }
    }

    private func acceptLoop(listenFD fd: Int32, wakeRead: Int32, generation gen: Int) {
        defer { close(fd); close(wakeRead) }
        while true {
            var fds = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0), pollfd(fd: wakeRead, events: Int16(POLLIN), revents: 0)]
            let n = poll(&fds, 2, -1)
            if n < 0 { if errno == EINTR { continue }; return }
            if fds[1].revents != 0 { return }
            guard fds[0].revents & Int16(POLLIN) != 0 else { continue }
            let c = accept(fd, nil, nil)
            if c < 0 { if errno == EINTR || errno == ECONNABORTED { continue }; return }
            admit(c, generation: gen)
        }
    }

    private func admit(_ c: Int32, generation gen: Int) {
        _ = fcntl(c, F_SETFD, FD_CLOEXEC)
        var one: Int32 = 1
        setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        // Chỉ chấp nhận cùng UID.
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(c, &uid, &gid) == 0, uid == geteuid() else { close(c); return }
        lock.lock()
        let ok = generation == gen && connections.count < limits.maxConnections
        if ok { connections.insert(c) }
        lock.unlock()
        guard ok else { close(c); return }
        Thread.detachNewThread { [self] in
            serve(c)
            lock.lock(); connections.remove(c); lock.unlock()
            close(c)
        }
    }

    private func serve(_ c: Int32) {
        while true {
            guard let lenBytes = Self.readExact(c, 4, firstTimeout: limits.idleTimeout, timeout: limits.packetTimeout) else { return }
            let n = lenBytes.reduce(0) { ($0 << 8) | Int($1) }
            guard n > 0, n <= limits.maxPacket else { return } // gói rỗng/quá lớn: đóng kết nối
            guard let body = Self.readExact(c, n, firstTimeout: limits.packetTimeout, timeout: limits.packetTimeout) else { return }
            let box = ReplyBox()
            let sem = DispatchSemaphore(value: 0)
            Task.detached { [self] in box.value = await handle(body); sem.signal() }
            sem.wait()
            var out = SSHWriter()
            out.string(box.value)
            guard Self.writeAll(c, out.data, timeout: limits.packetTimeout) else { return }
        }
    }

    private final class ReplyBox: @unchecked Sendable { var value = Data() }

    /// Đọc đúng `n` byte; `firstTimeout` áp cho byte đầu, `timeout` cho các lần đọc sau. nil nếu lỗi/EOF/hết giờ.
    static func readExact(_ fd: Int32, _ n: Int, firstTimeout: TimeInterval, timeout: TimeInterval) -> Data? {
        var out = Data(capacity: n)
        var buf = [UInt8](repeating: 0, count: min(n, 65536))
        while out.count < n {
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ms = Int32(max(1, (out.isEmpty ? firstTimeout : timeout) * 1000))
            let r = poll(&p, 1, ms)
            if r < 0 { if errno == EINTR { continue }; return nil }
            if r == 0 { return nil }
            let got = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress, min($0.count, n - out.count)) }
            if got < 0 { if errno == EINTR { continue }; return nil }
            if got == 0 { return nil }
            out.append(contentsOf: buf[0..<got])
        }
        return out
    }

    static func writeAll(_ fd: Int32, _ data: Data, timeout: TimeInterval) -> Bool {
        var off = 0
        while off < data.count {
            var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let r = poll(&p, 1, Int32(max(1, timeout * 1000)))
            if r < 0 { if errno == EINTR { continue }; return false }
            if r == 0 { return false }
            let n = data.withUnsafeBytes { write(fd, $0.baseAddress! + off, data.count - off) }
            if n < 0 { if errno == EINTR || errno == EAGAIN { continue }; return false }
            off += n
        }
        return true
    }
}
