import CryptoKit
import Foundation
import NIOCore
import NIOEmbedded
import NIOPosix
import NIOSSH
import SSHTrustKit
import XCTest
@testable import SSHTrustTerminal

final class SessionHardeningTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    /// L1: kênh do máy chủ mở vào client luôn bị từ chối (mọi loại kênh).
    func testServerInitiatedChannelsAreAlwaysRejected() throws {
        let channel = EmbeddedChannel()
        defer { _ = try? channel.finish() }
        let origin = try SocketAddress(ipAddress: "127.0.0.1", port: 1)
        let types: [SSHChannelType] = [
            .session,
            .directTCPIP(.init(targetHost: "127.0.0.1", targetPort: 22, originatorAddress: origin)),
            .forwardedTCPIP(.init(listeningHost: "h", listeningPort: 1, originatorAddress: origin)),
        ]
        for t in types {
            let f = SSHClientSession.rejectInboundChannel(channel, t)
            channel.embeddedEventLoop.run()
            XCTAssertThrowsError(try f.wait(), "\(t) phải bị từ chối")
        }
    }

    /// L2: máy chủ nhận TCP nhưng im lặng -> hết giờ bắt tay, thông báo tiếng Việt, không treo.
    func testSilentServerTimesOut() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { try? group.syncShutdownGracefully() }
        let server = try await ServerBootstrap(group: group).bind(host: "127.0.0.1", port: 0).get()
        defer { try? server.close().wait() }
        let port = server.localAddress!.port!

        let ca = P256.Signing.PrivateKey()
        let key = P256.Signing.PrivateKey()
        let cert = CertForge.line(CertForge.blob(
            subject: key.publicKey, signer: ca,
            .init(kind: 1, keyID: "k@d", principals: ["srv1:ubuntu"], validAfter: nowSeconds(-60), validBefore: nowSeconds(600))))
        let cfg = SSHSessionConfig(host: "127.0.0.1", port: port, username: "ubuntu", principal: "srv1:ubuntu", certificateLine: cert,
                                   signingKey: SoftwareSigningKey(privateKey: key), hostCA: SSHPublicKey(ca.publicKey),
                                   hostPattern: "127.0.0.1", connectTimeout: .seconds(5), handshakeTimeout: .seconds(1))
        let ev = IntegrationTests.Events()
        let s = SSHClientSession(config: cfg, onEvent: ev.handle)
        let t0 = Date()
        s.start()
        var closed = false
        for _ in 0..<200 where !closed { try await Task.sleep(nanoseconds: 50_000_000); closed = ev.closed != nil }
        XCTAssertEqual(ev.closed, .failed(.timeout))
        XCTAssertLessThan(Date().timeIntervalSince(t0), 5)
        XCTAssertTrue(SessionFailure.timeout.errorDescription!.contains("Hết thời gian"))
        XCTAssertFalse(ev.states.contains(.authenticating))
    }
}
