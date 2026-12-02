import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOPosix
import NIOSSH
import SSHTrustKit

/// Tham số một phiên SSH. Không chứa token; chứng chỉ chỉ ở bộ nhớ.
public struct SSHSessionConfig: Sendable {
    /// Định danh của máy (hostname): host certificate, principal và host_pattern được kiểm theo tên này.
    public var host: String
    /// Nơi nối TCP (IP hoặc tên miền, API 0.14.0). "" = nối tới `host`. Không bao giờ dùng để kiểm chứng chỉ host.
    public var address: String
    public var port: Int
    /// Tên đăng nhập trên máy chủ (= account trong principal `<server>:<account>`).
    public var username: String
    /// Principal mà chứng chỉ người dùng phải có (`<server>:<account>`).
    public var principal: String
    /// Dòng chứng chỉ người dùng (định dạng authorized_keys).
    public var certificateLine: String
    /// Khóa Secure Enclave hoặc khóa phần mềm của thiết bị (khóa được CA chứng nhận).
    public var signingKey: any SigningKey
    /// Host CA đã ghim (khóa công khai) và mẫu host mà CA này được tin.
    public var hostCA: SSHPublicKey
    public var hostPattern: String
    public var columns: Int
    public var rows: Int
    public var term: String
    public var connectTimeout: TimeAmount
    /// Tối đa cho kết nối + bắt tay SSH + xác minh host (tới lúc bắt đầu xác thực), rồi riêng cho xác thực + mở shell. Thời gian
    /// chờ Face ID/Touch ID không bị tính: event loop bị chặn lúc đó, hẹn giờ trễ so với hạn thì được hoãn thay vì cắt phiên.
    public var handshakeTimeout: TimeAmount
    /// Lời giải thích trong hộp Face ID/Touch ID khi ký đăng nhập.
    public var authenticationReason: String?

    public init(host: String, address: String = "", port: Int, username: String, principal: String, certificateLine: String,
                signingKey: any SigningKey, hostCA: SSHPublicKey, hostPattern: String,
                columns: Int = 80, rows: Int = 24, term: String = "xterm-256color",
                connectTimeout: TimeAmount = .seconds(15), handshakeTimeout: TimeAmount = .seconds(30),
                authenticationReason: String? = nil) {
        self.host = host; self.address = address; self.port = port; self.username = username; self.principal = principal
        self.certificateLine = certificateLine; self.signingKey = signingKey
        self.hostCA = hostCA; self.hostPattern = hostPattern
        self.columns = max(1, columns); self.rows = max(1, rows); self.term = term; self.connectTimeout = connectTimeout
        self.handshakeTimeout = handshakeTimeout; self.authenticationReason = authenticationReason
    }
}

/// Cách đăng nhập vào máy chủ ngoài.
public enum ExternalCredential: @unchecked Sendable {
    /// Mật khẩu (chỉ ở bộ nhớ trong lúc kết nối).
    case password(String)
    case privateKey(ExternalPrivateKey)
}

/// Tham số một phiên SSH tới máy chủ NGOÀI (người dùng tự thêm, không qua CA): đăng nhập bằng khóa riêng hoặc mật khẩu,
/// host key xác minh bằng dấu vân tay đã ghim (`pinnedHostKey`; chưa ghim thì phiên dừng với `.hostKeyUnknown` để hỏi người dùng).
public struct ExternalSessionConfig: Sendable {
    public var host: String
    public var port: Int
    public var username: String
    public var credential: ExternalCredential
    /// Dấu vân tay `SHA256:...` đã ghim cho host:port này, nil nếu chưa có.
    public var pinnedHostKey: String?
    public var columns: Int
    public var rows: Int
    public var term: String
    public var connectTimeout: TimeAmount
    public var handshakeTimeout: TimeAmount

    public init(host: String, port: Int, username: String, credential: ExternalCredential, pinnedHostKey: String?,
                columns: Int = 80, rows: Int = 24, term: String = "xterm-256color",
                connectTimeout: TimeAmount = .seconds(15), handshakeTimeout: TimeAmount = .seconds(30)) {
        self.host = host; self.port = port; self.username = username; self.credential = credential
        self.pinnedHostKey = pinnedHostKey
        self.columns = max(1, columns); self.rows = max(1, rows); self.term = term
        self.connectTimeout = connectTimeout; self.handshakeTimeout = handshakeTimeout
    }
}

public enum SessionState: Equatable, Sendable {
    case idle
    case connecting
    /// Đã kết nối TCP, đang kiểm host key.
    case verifyingHost
    /// Host đã được xác minh; đang xác thực bằng chứng chỉ (Face ID có thể đang hiện).
    case authenticating
    /// Đã đăng nhập, đang mở shell.
    case openingShell
    case connected
    case closed
}

public enum SessionEvent: Sendable {
    case state(SessionState)
    /// Byte từ máy chủ (stdout và stderr gộp). Không được ghi log hay lưu đĩa.
    case output(Data)
    case closed(SessionClose)
}

/// Phiên SSH tương tác: kết nối, xác minh host (chứng chỉ host), xác thực `publickey` bằng chứng chỉ người dùng +
/// khóa trên thiết bị, `pty-req xterm-256color`, shell, đổi kích thước, đóng.
///
/// Mỗi phiên có một `MultiThreadedEventLoopGroup(numberOfThreads: 1)` riêng, tắt khi phiên đóng. NIOSSH ký payload
/// userauth đồng bộ trên event loop, và với Secure Enclave việc đó chặn luồng này cho tới khi người dùng xong Face ID;
/// luồng riêng bảo đảm không phiên/việc nào khác bị chặn theo. Đối tượng gọi `onEvent` trên luồng của event loop
/// (không phải main thread). Không log dữ liệu phiên, nội dung gõ, chứng chỉ hay khóa.
public final class SSHClientSession: @unchecked Sendable {
    private struct Shared {
        var state: SessionState = .idle
        var finished = false
        var cancelled = false
        var group: MultiThreadedEventLoopGroup?
        var channel: Channel?
        var child: Channel?
        var hostFailure: HostKeyError?
        var externalHostFailure: SessionFailure?
        var offeredKey = false
        var authenticated = false
        var exitStatus: Int?
        var binding: SigningKeyBinding?
        var timer: Scheduled<Void>?
    }

    /// Phần chung của hai loại phiên.
    private struct Common {
        var host: String, port: Int, columns: Int, rows: Int, term: String
        var connectTimeout: TimeAmount, handshakeTimeout: TimeAmount
        /// Nơi nối TCP ("" = `host`). Chỉ là đích socket; mọi kiểm tra host dùng `host`.
        var address: String = ""
        var connectTarget: String { address.isEmpty ? host : address }
    }

    private enum Mode {
        case trusted(SSHSessionConfig)
        case external(ExternalSessionConfig)
    }

    private let mode: Mode
    private let config: Common
    private let onEvent: @Sendable (SessionEvent) -> Void
    private let shared = NIOLockedValueBox(Shared())

    /// Phiên tới máy chủ của SSHTrust: chứng chỉ người dùng do CA cấp + xác minh chứng chỉ host.
    public init(config: SSHSessionConfig, onEvent: @escaping @Sendable (SessionEvent) -> Void) {
        self.mode = .trusted(config)
        self.config = Common(host: config.host, port: config.port, columns: config.columns, rows: config.rows, term: config.term,
                             connectTimeout: config.connectTimeout, handshakeTimeout: config.handshakeTimeout,
                             address: config.address)
        self.onEvent = onEvent
    }

    /// Phiên tới máy chủ ngoài: khóa riêng hoặc mật khẩu + host key đã ghim.
    public init(external: ExternalSessionConfig, onEvent: @escaping @Sendable (SessionEvent) -> Void) {
        self.mode = .external(external)
        self.config = Common(host: external.host, port: external.port, columns: external.columns, rows: external.rows, term: external.term,
                             connectTimeout: external.connectTimeout, handshakeTimeout: external.handshakeTimeout)
        self.onEvent = onEvent
    }

    public var state: SessionState { shared.withLockedValue { $0.state } }

    // MARK: Điều khiển

    /// Bắt đầu kết nối (không chặn). Kết quả qua `onEvent`. Chỉ gọi một lần.
    public func start() {
        let first: Bool = shared.withLockedValue { s in
            guard s.state == .idle, !s.finished else { return false }
            s.state = .connecting
            return true
        }
        guard first else { return }
        onEvent(.state(.connecting))

        // Kiểm tra sớm, không đụng mạng/Face ID nếu cấu hình sai.
        let early: Early
        do { early = try prepareEarly() } catch {
            finish(.failed((error as? SessionFailure) ?? .unexpected("\(error)")))
            return
        }
        let binding = early.binding

        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let cancelledEarly: Bool = shared.withLockedValue { s in
            if s.finished { return true }
            s.group = group
            s.binding = binding
            return false
        }
        if cancelledEarly { binding?.invalidate(); shutdown(group); return }
        armTimeout(group: group, until: .authenticating)

        let (hostDelegate, authDelegate) = makeDelegates(early)
        var sshConfig = SSHClientConfiguration(userAuthDelegate: authDelegate, serverAuthDelegate: hostDelegate)
        sshConfig.serverHostKeyAlgorithms = early.hostKeyAlgorithms

        ClientBootstrap(group: group)
            .connectTimeout(config.connectTimeout)
            .channelOption(ChannelOptions.socket(SocketOptionLevel(IPPROTO_TCP), TCP_NODELAY), value: 1)
            .channelInitializer { [weak self] channel in
                channel.eventLoop.makeCompletedFuture {
                    let ssh = NIOSSHHandler(role: .client(sshConfig), allocator: channel.allocator,
                                            inboundChildChannelInitializer: SSHClientSession.rejectInboundChannel)
                    try channel.pipeline.syncOperations.addHandler(ssh)
                    try channel.pipeline.syncOperations.addHandler(ParentHandler(session: self))
                }
            }
            .connect(host: config.connectTarget, port: config.port)
            .whenComplete { [weak self] result in
                guard let self else { return }
                switch result {
                case .success(let channel):
                    let cancelled: Bool = self.shared.withLockedValue { s in
                        s.channel = channel
                        return s.finished
                    }
                    if cancelled { channel.close(promise: nil) } else { self.setState(.verifyingHost) }
                case .failure(let error):
                    self.finish(.failed(self.classify(error)))
                }
            }
    }

    /// Kết quả kiểm tra sớm (không đụng mạng).
    private struct Early {
        var binding: SigningKeyBinding?
        var hostKeyAlgorithms: [String]
        var trusted: (verifier: HostKeyVerifier, privateKey: NIOSSHPrivateKey, cert: NIOSSHCertifiedPublicKey, username: String)?
        var external: (pinned: String?, username: String, credential: ExternalCredential)?
    }

    private func prepareEarly() throws -> Early {
        switch mode {
        case .trusted(let c):
            // address chỉ là đích TCP: phải là IP/tên miền an toàn, nếu không từ chối trước khi chạm mạng.
            guard c.address.isEmpty || ServerLogic.isSafeAddress(c.address) else {
                throw SessionFailure.config(TerminalLocalization.text("ios.session.address_invalid"))
            }
            let verifier = try HostKeyVerifier(hostname: c.host, hostPattern: c.hostPattern, hostCA: c.hostCA)
            guard HostPatternMatcher.isAcceptable(c.hostPattern) else { throw SessionFailure.hostKey(.patternNotSet) }
            guard HostPatternMatcher.matches(hostname: c.host, pattern: c.hostPattern) else {
                throw SessionFailure.hostKey(.hostNotCovered(host: c.host, pattern: c.hostPattern))
            }
            let cert = try KeyBridge.certifiedKey(line: c.certificateLine, for: c.signingKey.publicKey, principal: c.principal)
            let (pk, binding) = try KeyBridge.bind(c.signingKey, reason: c.authenticationReason)
            return Early(binding: binding, hostKeyAlgorithms: SSHClientConfiguration.certificateOnlyHostKeyAlgorithms,
                         trusted: (verifier, pk, cert, c.username), external: nil)
        case .external(let c):
            guard !c.host.isEmpty, !c.username.isEmpty else { throw SessionFailure.config(TerminalLocalization.text("ios.session.missing_target")) }
            if case .password(let p) = c.credential, p.isEmpty { throw SessionFailure.config(TerminalLocalization.text("ios.session.password_empty")) }
            return Early(binding: nil, hostKeyAlgorithms: SSHClientConfiguration.bareHostKeyAlgorithms,
                         trusted: nil, external: (c.pinnedHostKey, c.username, c.credential))
        }
    }

    private func makeDelegates(_ early: Early) -> (NIOSSHClientServerAuthenticationDelegate, NIOSSHClientUserAuthenticationDelegate) {
        let isCancelled: @Sendable () -> Bool = { [weak self] in self?.shared.withLockedValue { $0.cancelled || $0.finished } ?? true }
        let onExhausted: @Sendable (NIOSSHAvailableUserAuthenticationMethods?, Bool) -> Void = { [weak self] methods, wantedPassword in
            self?.authExhausted(methods: methods, wantedPassword: wantedPassword)
        }
        if let t = early.trusted {
            let hostDelegate = HostKeyDelegate(verifier: t.verifier) { [weak self] result in
                guard let self else { return }
                switch result {
                case .success: self.setState(.authenticating)
                case .failure(let e): self.shared.withLockedValue { $0.hostFailure = e }
                }
            }
            let auth = CertificateAuthDelegate(username: t.username, privateKey: t.privateKey, certificate: t.cert,
                                               isCancelled: isCancelled,
                                               onOffer: { [weak self] in self?.shared.withLockedValue { $0.offeredKey = true } },
                                               onSigned: { [weak self] in
                                                   // `succeed` chạy đồng bộ cả bước ký (Face ID) trên event loop; từ đây mới tính hạn chờ máy chủ trả lời.
                                                   guard let self, let g = self.shared.withLockedValue({ $0.group }) else { return }
                                                   if !self.shared.withLockedValue({ $0.finished }) { self.armTimeout(group: g, until: .connected) }
                                               },
                                               onExhausted: { onExhausted($0, false) })
            return (hostDelegate, auth)
        }
        let e = early.external!
        let hostDelegate = ExternalHostKeyDelegate(pinned: e.pinned) { [weak self] result in
            guard let self else { return }
            switch result {
            case .success: self.setState(.authenticating)
            case .failure(let f): self.shared.withLockedValue { $0.externalHostFailure = f }
            }
        }
        let auth = ExternalAuthDelegate(username: e.username, credential: e.credential, isCancelled: isCancelled,
                                        onOffer: { [weak self] in self?.shared.withLockedValue { $0.offeredKey = true } },
                                        onExhausted: onExhausted)
        return (hostDelegate, auth)
    }

    /// Gửi byte người dùng gõ tới shell. Bỏ qua nếu chưa/không còn kết nối. Không log nội dung.
    public func send(_ bytes: [UInt8]) {
        guard !bytes.isEmpty, let child = shared.withLockedValue({ $0.child }) else { return }
        var buf = child.allocator.buffer(capacity: bytes.count)
        buf.writeBytes(bytes)
        child.writeAndFlush(buf, promise: nil)
    }

    /// Báo máy chủ kích thước terminal mới (window-change).
    public func resize(columns: Int, rows: Int) {
        guard columns > 0, rows > 0, let child = shared.withLockedValue({ $0.child }) else { return }
        child.triggerUserOutboundEvent(
            SSHChannelRequestEvent.WindowChangeRequest(terminalCharacterWidth: columns, terminalRowHeight: rows,
                                                       terminalPixelWidth: 0, terminalPixelHeight: 0),
            promise: nil)
    }

    /// Ngắt kết nối theo yêu cầu người dùng. Trạng thái `closed` được báo NGAY (kể cả khi hộp Face ID còn chặn
    /// event loop) và `LAContext` của khóa bị vô hiệu để HỦY hộp Face ID đang chờ. Socket đóng khi event loop rảnh.
    /// Không còn offer khóa MỚI nào được tạo sau khi hủy, nhưng nếu một lần ký đã chạy mà context không hủy được nó thì
    /// lần ký đó vẫn có thể hoàn tất; kết quả bị bỏ vì phiên đã đóng.
    public func disconnect() {
        shared.withLockedValue { $0.cancelled = true }
        finish(.userRequested)
    }

    // MARK: Nội bộ

    private func setState(_ new: SessionState) {
        let changed: Bool = shared.withLockedValue { s in
            guard !s.finished, s.state != new else { return false }
            // Chỉ tiến, không lùi.
            s.state = new
            return true
        }
        if changed {
            onEvent(.state(new))
            if new == .authenticating, let g = shared.withLockedValue({ $0.group }) { armTimeout(group: g, until: .connected) }
            if new == .connected { cancelTimer() }
        }
    }

    /// Máy chủ KHÔNG được mở kênh vào client (không có forwarding/agent/X11): từ chối mọi kênh do server khởi tạo.
    static func rejectInboundChannel(_ channel: Channel, _ type: SSHChannelType) -> EventLoopFuture<Void> {
        channel.eventLoop.makeFailedFuture(SessionFailure.unexpected(TerminalLocalization.text("ios.session.channel_from_server")))
    }

    private func cancelTimer() {
        let t: Scheduled<Void>? = shared.withLockedValue { s in let x = s.timer; s.timer = nil; return x }
        t?.cancel()
    }

    /// Hẹn giờ trên event loop: hết hạn mà phiên chưa tới `target` thì đóng với `.timeout`. Hộp Face ID chặn event loop nên task chỉ
    /// chạy muộn sau khi người dùng xong; nếu trễ quá 2 giây so với hạn thì coi như đã bị chặn và hẹn lại một chu kỳ đầy đủ
    /// (thời gian chờ Face ID không bị tính vào timeout).
    private func armTimeout(group: MultiThreadedEventLoopGroup, until target: SessionState) {
        cancelTimer()
        let amount = config.handshakeTimeout
        let deadline = NIODeadline.now() + amount
        let t = group.next().scheduleTask(deadline: deadline) { [weak self] in
            guard let self else { return }
            if NIODeadline.now() - deadline > .seconds(2) {
                self.armTimeout(group: group, until: target)
                return
            }
            let reached: Bool = self.shared.withLockedValue { s in
                s.finished || Self.rank(s.state) >= Self.rank(target)
            }
            if !reached { self.finish(.failed(.timeout)) }
        }
        shared.withLockedValue { $0.timer = t }
    }

    private static func rank(_ s: SessionState) -> Int {
        switch s {
        case .idle: return 0
        case .connecting: return 1
        case .verifyingHost: return 2
        case .authenticating: return 3
        case .openingShell: return 4
        case .connected: return 5
        case .closed: return 6
        }
    }

    /// Kết thúc đúng một lần: báo `closed`, đóng socket, tắt event loop group.
    func finish(_ reason: SessionClose) {
        let (do1, channel, group, binding): (Bool, Channel?, MultiThreadedEventLoopGroup?, SigningKeyBinding?) = shared.withLockedValue { s in
            if s.finished { return (false, nil, nil, nil) }
            s.finished = true
            s.state = .closed
            s.child = nil
            let ch = s.channel, g = s.group, b = s.binding
            s.binding = nil
            return (true, ch, g, b)
        }
        guard do1 else { return }
        cancelTimer()
        // Hủy hộp Face ID/Touch ID đang chờ (nếu có) và vô hiệu context.
        binding?.invalidate()
        onEvent(.state(.closed))
        onEvent(.closed(reason))
        channel?.close(promise: nil)
        if let group { shutdown(group) }
    }

    private func shutdown(_ group: MultiThreadedEventLoopGroup) {
        // Không được tắt group từ chính luồng của nó.
        DispatchQueue.global(qos: .utility).async { group.shutdownGracefully { _ in } }
    }

    private func authExhausted(methods: NIOSSHAvailableUserAuthenticationMethods?, wantedPassword: Bool = false) {
        if wantedPassword {
            if let m = methods, !m.contains(.password) { finish(.failed(.noPasswordAuth)) } else { finish(.failed(.authenticationRejected)) }
            return
        }
        if let m = methods, !m.contains(.publicKey) { finish(.failed(.noPublicKeyAuth)) }
        else { finish(.failed(.authenticationRejected)) }
    }

    /// Đổi lỗi NIO/SSH/CryptoKit thành lỗi tiếng Việt.
    func classify(_ error: Error) -> SessionFailure {
        if let f = error as? SessionFailure { return f }
        if let h = error as? HostKeyError { return .hostKey(h) }
        if let h = shared.withLockedValue({ $0.hostFailure }) { return .hostKey(h) }
        if let h = shared.withLockedValue({ $0.externalHostFailure }) { return h }
        if let e = error as? NIOSSHError {
            if e.type == .keyExchangeNegotiationFailure { return .noHostCertificate }
            if e.type == .invalidHostKeyForKeyExchange { return .hostKey(.notCertified) }
            if e.type == .invalidExchangeHashSignature { return .hostKey(.badSignature) }
            return .unexpected(TerminalLocalization.text("ios.session.protocol_error", String(describing: e.type)))
        }
        if error is NIOConnectionError { return .connectFailed(TerminalLocalization.text("ios.session.unreachable")) }
        if let c = error as? ChannelError, case .connectTimeout = c { return .timeout }
        if error is IOError || error is ChannelError { return .connectFailed(TerminalLocalization.text("ios.session.connection_lost")) }
        // Lỗi còn lại phát sinh sau khi đã offer khóa và trước khi xác thực xong: lỗi ký (Face ID bị hủy, ...).
        let signing = shared.withLockedValue { $0.offeredKey && !$0.authenticated }
        if signing {
            let m = SecureEnclaveError.fromSigningError(error)
            switch m {
            case .userCancelled: return .userCancelled
            default: return .biometry(m.errorDescription ?? TerminalLocalization.text("ios.session.sign_failed"))
            }
        }
        return .unexpected("\(type(of: error))")
    }

    /// Chỉ cho test: giả lập đã gửi offer khóa (lỗi sau đó được hiểu là lỗi ký).
    func markKeyOfferedForTesting() { shared.withLockedValue { $0.offeredKey = true } }

    fileprivate func parentError(_ error: Error) { finish(.failed(classify(error))) }

    fileprivate func parentClosed() {
        let (finished, auth, host, extHost) = shared.withLockedValue { ($0.finished, $0.authenticated, $0.hostFailure, $0.externalHostFailure) }
        if finished { return }
        if let host { finish(.failed(.hostKey(host))); return }
        if let extHost { finish(.failed(extHost)); return }
        if auth { let st = shared.withLockedValue { $0.exitStatus }; finish(.remoteClosed(exitStatus: st)) }
        else { finish(.failed(.connectFailed(TerminalLocalization.text("ios.session.closed_before_auth")))) }
    }

    fileprivate func userAuthSucceeded(context: ChannelHandlerContext) {
        shared.withLockedValue { $0.authenticated = true }
        setState(.openingShell)
        do {
            let ssh = try context.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
            let cols = config.columns, rows = config.rows, term = config.term
            let promise = context.eventLoop.makePromise(of: Channel.self)
            ssh.createChannel(promise) { [weak self] child, kind in
                guard kind == .session else { return child.eventLoop.makeFailedFuture(SessionFailure.shellRefused) }
                return child.eventLoop.makeCompletedFuture {
                    try child.pipeline.syncOperations.addHandler(
                        ShellHandler(columns: cols, rows: rows, term: term, session: self))
                }
            }
            promise.futureResult.whenFailure { [weak self] e in self?.finish(.failed(self?.classify(e) ?? .shellRefused)) }
        } catch {
            finish(.failed(.unexpected(TerminalLocalization.text("ios.session.channel_open_failed"))))
        }
    }

    fileprivate func shellReady(child: Channel) {
        let ok: Bool = shared.withLockedValue { s in
            if s.finished { return false }
            s.child = child
            return true
        }
        if ok { setState(.connected) } else { child.close(promise: nil) }
    }

    fileprivate func shellFailed() { finish(.failed(.shellRefused)) }
    fileprivate func exitStatus(_ s: Int) { shared.withLockedValue { $0.exitStatus = s } }
    fileprivate func emit(_ data: Data) { if !shared.withLockedValue({ $0.finished }) { onEvent(.output(data)) } }
    fileprivate func childClosed() {
        let (finished, st) = shared.withLockedValue { ($0.finished, $0.exitStatus) }
        if !finished { finish(.remoteClosed(exitStatus: st)) }
    }
}

// MARK: - Xác thực

/// Chỉ phương thức `publickey` bằng chứng chỉ, đúng MỘT lần. Lần sau (máy chủ từ chối) trả nil, không thử gì khác:
/// không password, không keyboard-interactive, không gửi khóa trần.
final class CertificateAuthDelegate: NIOSSHClientUserAuthenticationDelegate, @unchecked Sendable {
    private let username: String
    private let privateKey: NIOSSHPrivateKey
    private let certificate: NIOSSHCertifiedPublicKey
    private let isCancelled: @Sendable () -> Bool
    private let onOffer: @Sendable () -> Void
    private let onSigned: @Sendable () -> Void
    private let onExhausted: @Sendable (NIOSSHAvailableUserAuthenticationMethods?) -> Void
    private let offered = NIOLockedValueBox(false)

    init(username: String, privateKey: NIOSSHPrivateKey, certificate: NIOSSHCertifiedPublicKey,
         isCancelled: @escaping @Sendable () -> Bool, onOffer: @escaping @Sendable () -> Void, onSigned: @escaping @Sendable () -> Void,
         onExhausted: @escaping @Sendable (NIOSSHAvailableUserAuthenticationMethods?) -> Void) {
        self.username = username; self.privateKey = privateKey; self.certificate = certificate
        self.isCancelled = isCancelled; self.onOffer = onOffer; self.onSigned = onSigned; self.onExhausted = onExhausted
    }

    func nextAuthenticationType(availableMethods: NIOSSHAvailableUserAuthenticationMethods,
                                nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>) {
        let already = offered.withLockedValue { o -> Bool in let a = o; o = true; return a }
        if already || isCancelled() {
            nextChallengePromise.succeed(nil)
            if !isCancelled() { onExhausted(availableMethods) }
            return
        }
        guard availableMethods.contains(.publicKey) else {
            nextChallengePromise.succeed(nil)
            onExhausted(availableMethods)
            return
        }
        onOffer()
        nextChallengePromise.succeed(NIOSSHUserAuthenticationOffer(
            username: username, serviceName: "ssh-connection",
            offer: .privateKey(.init(privateKey: privateKey, certifiedKey: certificate))))
        onSigned()
    }
}

/// Máy chủ ngoài: đúng MỘT lần thử bằng khóa riêng HOẶC mật khẩu (tùy `credential`), không tự đổi phương thức, không thử lại mật khẩu sai.
final class ExternalAuthDelegate: NIOSSHClientUserAuthenticationDelegate, @unchecked Sendable {
    private let username: String
    private let credential: ExternalCredential
    private let isCancelled: @Sendable () -> Bool
    private let onOffer: @Sendable () -> Void
    private let onExhausted: @Sendable (NIOSSHAvailableUserAuthenticationMethods?, Bool) -> Void
    private let offered = NIOLockedValueBox(false)

    init(username: String, credential: ExternalCredential, isCancelled: @escaping @Sendable () -> Bool,
         onOffer: @escaping @Sendable () -> Void,
         onExhausted: @escaping @Sendable (NIOSSHAvailableUserAuthenticationMethods?, Bool) -> Void) {
        self.username = username; self.credential = credential; self.isCancelled = isCancelled
        self.onOffer = onOffer; self.onExhausted = onExhausted
    }

    func nextAuthenticationType(availableMethods: NIOSSHAvailableUserAuthenticationMethods,
                                nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>) {
        let wantsPassword: Bool
        if case .password = credential { wantsPassword = true } else { wantsPassword = false }
        let already = offered.withLockedValue { o -> Bool in let a = o; o = true; return a }
        if already || isCancelled() {
            nextChallengePromise.succeed(nil)
            if !isCancelled() { onExhausted(availableMethods, wantsPassword) }
            return
        }
        switch credential {
        case .password(let pw):
            guard availableMethods.contains(.password) else {
                nextChallengePromise.succeed(nil)
                onExhausted(availableMethods, true)
                return
            }
            nextChallengePromise.succeed(NIOSSHUserAuthenticationOffer(
                username: username, serviceName: "ssh-connection", offer: .password(.init(password: pw))))
        case .privateKey(let key):
            guard availableMethods.contains(.publicKey) else {
                nextChallengePromise.succeed(nil)
                onExhausted(availableMethods, false)
                return
            }
            onOffer()
            nextChallengePromise.succeed(NIOSSHUserAuthenticationOffer(
                username: username, serviceName: "ssh-connection", offer: .privateKey(.init(privateKey: key.nio))))
        }
    }
}

// MARK: - Handler

/// Handler cuối của kênh TCP/SSH cha: sự kiện xác thực xong, lỗi, đóng.
private final class ParentHandler: ChannelInboundHandler {
    typealias InboundIn = Any
    private weak var session: SSHClientSession?
    init(session: SSHClientSession?) { self.session = session }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is UserAuthSuccessEvent { session?.userAuthSucceeded(context: context) }
        else { context.fireUserInboundEventTriggered(event) }
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        session?.parentError(error)
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        session?.parentClosed()
        context.fireChannelInactive()
    }
}

/// Kênh `session`: xin pty rồi shell, chuyển dữ liệu hai chiều.
private final class ShellHandler: ChannelDuplexHandler {
    typealias InboundIn = SSHChannelData
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = SSHChannelData

    private let columns: Int, rows: Int, term: String
    private weak var session: SSHClientSession?
    private var pendingReplies = 2

    init(columns: Int, rows: Int, term: String, session: SSHClientSession?) {
        self.columns = columns; self.rows = rows; self.term = term; self.session = session
    }

    func handlerAdded(context: ChannelHandlerContext) {
        context.channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).whenFailure { context.fireErrorCaught($0) }
    }

    func channelActive(context: ChannelHandlerContext) {
        context.triggerUserOutboundEvent(SSHChannelRequestEvent.PseudoTerminalRequest(
            wantReply: true, term: term, terminalCharacterWidth: columns, terminalRowHeight: rows,
            terminalPixelWidth: 0, terminalPixelHeight: 0, terminalModes: SSHTerminalModes([:])), promise: nil)
        context.triggerUserOutboundEvent(SSHChannelRequestEvent.ShellRequest(wantReply: true), promise: nil)
        context.fireChannelActive()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case is ChannelSuccessEvent:
            pendingReplies -= 1
            if pendingReplies == 0 { session?.shellReady(child: context.channel) }
        case is ChannelFailureEvent:
            session?.shellFailed()
            context.close(promise: nil)
        case let e as SSHChannelRequestEvent.ExitStatus:
            session?.exitStatus(e.exitStatus)
        default:
            context.fireUserInboundEventTriggered(event)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let d = unwrapInboundIn(data)
        guard case .byteBuffer(let bytes) = d.data else { return }
        switch d.type {
        case .channel, .stdErr: session?.emit(Data(bytes.readableBytesView))
        default: break
        }
    }

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let b = unwrapOutboundIn(data)
        context.write(wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(b))), promise: promise)
    }

    func channelInactive(context: ChannelHandlerContext) {
        session?.childClosed()
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        session?.parentError(error)
        context.close(promise: nil)
    }
}
