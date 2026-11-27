import CryptoKit
import Foundation
import XCTest
@testable import SSHTrustKit

// Chứng chỉ do `ssh-keygen -s` sinh: -I kien@d-7f3a -n web1:deploy,web1:root -z 4242
// -V 20260101000000Z:20260101010000Z (UTC).
let fixtureCert = "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgmpnMaUP240oBeOA3M3spD3fm+ygqyg733EvpdYiAssQAAAAIbmlzdHAyNTYAAABBBBpTOouxCJYrERVemNLsPQo8QH/nXOIMS6+uNNB/lScebQ5/QDlZuyGaJWdrRD79WrOk+NigRmMWbjpX/8QcIgYAAAAAAAAQkgAAAAEAAAALa2llbkBkLTdmM2EAAAAcAAAAC3dlYjE6ZGVwbG95AAAACXdlYjE6cm9vdAAAAABpVbkAAAAAAGlVxxAAAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAaAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQT9P7D+77DMR92or0ky27VcLPFhrHF5e3VFGHyWXPO/Swb+3qdcOhaRurbRV2KGIDKSj2GloxbzI3G9YE/6jHzAAAAZAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASQAAACAizOZppOTMeW1lfqCDVBGq0xVkr2l4QE50/02npujpLwAAACEA03xo7bXJpim9UjSmrallhjtBAJ93wpAK7dYeYWkAix0= kien@host"

final class CertTests: XCTestCase {
    func testParseCertificate() throws {
        let c = try SSHCertificate(authorizedKey: fixtureCert)
        XCTAssertEqual(c.keyID, "kien@d-7f3a")
        XCTAssertEqual(c.keyIDUsername, "kien")
        XCTAssertEqual(c.keyIDDeviceID, "d-7f3a")
        XCTAssertEqual(c.serial, 4242)
        XCTAssertEqual(c.kind, .user)
        XCTAssertEqual(c.principals, ["web1:deploy", "web1:root"])
        XCTAssertEqual(c.validAfter, 1767225600)
        XCTAssertEqual(c.validBefore, 1767229200)
        XCTAssertTrue(c.extensions.keys.contains("permit-pty"))
        XCTAssertTrue(c.criticalOptions.isEmpty)
    }

    func testCertificateKeepsExactBlob() throws {
        let c = try SSHCertificate(authorizedKey: fixtureCert)
        let b64 = fixtureCert.split(separator: " ")[1]
        XCTAssertEqual(c.blob, Data(base64Encoded: String(b64)))
        XCTAssertEqual(try SSHCertificate(blob: c.blob), c)
    }

    func testWireReaderWriterRoundTripPublicAPI() throws {
        var w = SSHWriter()
        w.byte(13); w.uint32(7); w.string("abc"); w.string(Data([1, 2])); w.mpint(Data([0, 0x80]))
        var r = SSHReader(w.data)
        XCTAssertEqual(try r.byte(), 13)
        XCTAssertEqual(try r.uint32(), 7)
        XCTAssertEqual(try r.utf8String(), "abc")
        XCTAssertEqual(try r.string(), Data([1, 2]))
        XCTAssertEqual(try r.string(), Data([0, 0x80]))
        XCTAssertTrue(r.isAtEnd)
        XCTAssertThrowsError(try r.byte())
    }

    func testCovers() throws {
        let c = try SSHCertificate(authorizedKey: fixtureCert)
        let point = try XCTUnwrap(c.ecdsaPoint)
        XCTAssertEqual(point.count, 65)
        let key = try SSHPublicKey(x963: point)
        let t0 = Date(timeIntervalSince1970: 1767225600 + 600)
        XCTAssertTrue(c.covers(key: key, principal: "web1:deploy", now: t0))
        XCTAssertFalse(c.covers(key: key, principal: "web1:other", now: t0))
        XCTAssertFalse(c.covers(key: key, principal: "web1:deploy", now: Date(timeIntervalSince1970: 1767229200 - 100))) // < 3 phút
        XCTAssertFalse(c.covers(key: key, principal: "web1:deploy", now: Date(timeIntervalSince1970: 1767225599)))
        let other = SSHPublicKey(P256.Signing.PrivateKey().publicKey)
        XCTAssertFalse(c.covers(key: other, principal: "web1:deploy", now: t0))
    }

    func testRemaining() throws {
        let c = try SSHCertificate(authorizedKey: fixtureCert)
        let t0 = Date(timeIntervalSince1970: 1767225600 + 600)
        XCTAssertEqual(c.remaining(now: t0), 3000)
        XCTAssertTrue(c.isValid(now: t0))
        XCTAssertFalse(c.isValid(now: Date(timeIntervalSince1970: 1767225599)))
        XCTAssertTrue(c.isExpired(now: Date(timeIntervalSince1970: 1767229200)))
        XCTAssertEqual(ServerLogic.humanDuration(c.remaining(now: t0)!), "50 phút")
    }

    func testRejectsGarbage() {
        XCTAssertThrowsError(try SSHCertificate(authorizedKey: "ecdsa-sha2-nistp256 AAAA"))
        XCTAssertThrowsError(try SSHCertificate(blob: Data([0, 0, 0, 5, 1])))
        let b = Data(base64Encoded: fixtureCert.split(separator: " ")[1].description)!
        XCTAssertThrowsError(try SSHCertificate(blob: b.dropLast(3)))
        XCTAssertThrowsError(try SSHCertificate(blob: b + Data([0])))
    }
}

final class ServerLogicTests: XCTestCase {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    func srv(_ name: String, host: String = "h", _ accts: [MyAccount] = []) -> MyServer {
        MyServer(id: name, name: name, hostname: host, accounts: accts)
    }
    func acc(_ n: String, exp: TimeInterval? = nil, sensitive: Bool = false) -> MyAccount {
        MyAccount(account: n, principal: "s:" + n, via: "user",
                  expiresAt: exp.map { now.addingTimeInterval($0) }, sensitive: sensitive)
    }

    func testUsableAccountsDropsExpiredAndSorts() {
        let s = srv("s", [acc("root"), acc("deploy"), acc("old", exp: -1), acc("soon", exp: 60)])
        XCTAssertEqual(ServerLogic.usableAccounts(s, now: now).map(\.account), ["deploy", "root", "soon"])
        XCTAssertEqual(ServerLogic.earliestExpiry(s, now: now), now.addingTimeInterval(60))
    }

    func testNeedsMFAIgnoresExpiredSensitive() {
        XCTAssertTrue(ServerLogic.needsMFA(srv("s", [acc("a"), acc("b", sensitive: true)]), now: now))
        XCTAssertFalse(ServerLogic.needsMFA(srv("s", [acc("a"), acc("b", exp: -5, sensitive: true)]), now: now))
    }

    func testMatchServersTiers() {
        let l = [srv("web"), srv("web2"), srv("db", host: "web-db.internal"), srv("cache")]
        XCTAssertEqual(ServerLogic.matchServers(l, query: "WEB").0, .exact)
        XCTAssertEqual(ServerLogic.matchServers(l, query: "WEB").1.map(\.name), ["web"])
        XCTAssertEqual(ServerLogic.matchServers(l, query: "we").0, .prefix)
        XCTAssertEqual(ServerLogic.matchServers(l, query: "we").1.count, 2)
        XCTAssertEqual(ServerLogic.matchServers(l, query: "ache").0, .contains)
        XCTAssertEqual(ServerLogic.matchServers(l, query: "internal").1.map(\.name), ["db"])
        XCTAssertEqual(ServerLogic.matchServers(l, query: "  ").0, .none)
        XCTAssertEqual(ServerLogic.matchServers(l, query: "zzz").0, .none)
    }

    func testFilterAndPick() throws {
        let s = MyServer(id: "1", name: "web", hostname: "w.evg", env: "prod", description: "Cổng thanh toán", accounts: [acc("deploy")])
        XCTAssertEqual(ServerLogic.filterServers([s], query: "prod deploy").count, 1)
        XCTAssertEqual(ServerLogic.filterServers([s], query: "prod nope").count, 0)
        XCTAssertEqual(ServerLogic.filterServers([s], query: "").count, 1)
        XCTAssertEqual(try ServerLogic.pickAccount(s, now: now).account, "deploy")
        XCTAssertThrowsError(try ServerLogic.pickAccount(s, want: "root", now: now))
        let two = srv("s", [acc("a"), acc("b")])
        XCTAssertThrowsError(try ServerLogic.pickAccount(two, now: now)) { XCTAssertEqual($0 as? ServerLogic.PickError, .needAccountChoice) }
        XCTAssertThrowsError(try ServerLogic.pickAccount(srv("s", [acc("a", exp: -1)]), now: now))
    }

    func testValidation() {
        XCTAssertTrue(ServerLogic.isValid(srv("web1", host: "web1.evg.internal", [acc("deploy")])))
        XCTAssertFalse(ServerLogic.isValid(srv("web1", host: "-oProxyCommand=x")))
        XCTAssertFalse(ServerLogic.isValid(srv("web1\n", host: "h")))
        XCTAssertFalse(ServerLogic.isValid(srv("Web1", host: "h")))
        XCTAssertFalse(ServerLogic.isValid(srv("w", host: "h", [acc("Bad Name")])))
    }

    func testHumanDuration() {
        XCTAssertEqual(ServerLogic.humanDuration(0), "đã hết")
        XCTAssertEqual(ServerLogic.humanDuration(30), "dưới 1 phút")
        XCTAssertEqual(ServerLogic.humanDuration(7 * 3600 + 12 * 60), "7 giờ 12 phút")
        XCTAssertEqual(ServerLogic.humanDuration(3 * 86400), "3 ngày")
    }
}
