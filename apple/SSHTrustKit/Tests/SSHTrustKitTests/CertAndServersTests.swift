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
        XCTAssertEqual(withLocale("vi") { ServerLogic.humanDuration(c.remaining(now: t0)!) }, "50 phút")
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
        withLocale("vi") {
            XCTAssertEqual(ServerLogic.humanDuration(0), "đã hết")
            XCTAssertEqual(ServerLogic.humanDuration(30), "dưới 1 phút")
            XCTAssertEqual(ServerLogic.humanDuration(7 * 3600 + 12 * 60), "7 giờ 12 phút")
            XCTAssertEqual(ServerLogic.humanDuration(3 * 86400), "3 ngày")
        }
    }
}

/// Địa chỉ nối tới (API 0.14.0): bộ kiểm khớp internal/agent/address_test.go của Go.
final class ServerAddressTests: XCTestCase {
    private func server(address: String = "10.1.2.3", hostname: String = "web1.internal", port: Int = 2200,
                        accounts: [MyAccount] = [MyAccount(account: "deploy", principal: "web1:deploy", via: "user")]) -> MyServer {
        MyServer(id: "1", name: "web1", hostname: hostname, address: address, port: port, accounts: accounts)
    }

    func testSafeAddressAcceptsIPAndDNS() {
        for a in ["10.1.2.3", "0.0.0.0", "255.255.255.255", "fe80::1", "2001:db8::7", "::", "::ffff:10.0.0.1",
                  "bastion.example.com", "a-b.c_d", "web-1",
                  // Giống Go: không phải IP thì rơi về regex tên miền, nên dạng số-chấm vẫn được nhận.
                  "256.1.1.1", "1.2.3.4.5"] {
            XCTAssertTrue(ServerLogic.isSafeAddress(a), a)
        }
    }

    func testSafeAddressRefusesUnsafeForms() {
        for a in ["-oProxyCommand=x", "a b", "host:22", "[::1]:22", "10.1.2.3:22", "user@host", "a\nb", "a\"b",
                  "host$(id)", "fe80::1%en0", "10.1.2.3/24", "a\tb", " host", "-", "", "h\u{0}x", "fe80::1 "] {
            XCTAssertFalse(ServerLogic.isSafeAddress(a), "phải từ chối: \(a.debugDescription)")
        }
    }

    func testConnectHostAndEndpoint() {
        let s = server()
        XCTAssertEqual(ServerLogic.connectHost(s), "10.1.2.3")
        XCTAssertEqual(ServerLogic.endpoint(s), "10.1.2.3:2200, host web1.internal")
        let plain = server(address: "")
        XCTAssertEqual(ServerLogic.connectHost(plain), "web1.internal")
        XCTAssertEqual(ServerLogic.endpoint(plain), "web1.internal:2200")
    }

    func testEndpointIsCleaned() {
        let s = server(address: "10.0.0.1\u{1B}[2J", hostname: "h\u{202E}x")
        XCTAssertEqual(ServerLogic.endpoint(s), "10.0.0.1 [2J:2200, host h x")
        XCTAssertEqual(ServerLogic.clean("a\u{2028}b\u{00A0}c\u{200B}d"), "a b\u{00A0}c d", "NBSP không nằm trong Clean của Go")
    }

    func testValidServerAddress() {
        XCTAssertTrue(ServerLogic.isValid(server()))
        XCTAssertTrue(ServerLogic.isValid(server(address: "")))
        for a in ["-oProxyCommand=evil", "10.1.2.3:22", "a b", "h\nProxyCommand x"] {
            XCTAssertFalse(ServerLogic.isValid(server(address: a)), a)
        }
    }

    func testDecodeOldCacheAndCAWithoutAddress() throws {
        let json = Data("""
        {"id":"1","name":"web1","hostname":"web1.internal","port":22,"env":"dev","description":"","accounts":[]}
        """.utf8)
        let s = try APICoding.makeDecoder().decode(MyServer.self, from: json)
        XCTAssertEqual(s.address, "")
        XCTAssertEqual(s.tags, [])
        XCTAssertEqual(ServerLogic.connectHost(s), "web1.internal")
    }

    func testDecodeAndEncodeAddress() throws {
        let json = Data("""
        {"id":"1","name":"web1","hostname":"web1.internal","address":"10.1.2.3","port":2200,"env":"prod","accounts":null}
        """.utf8)
        let s = try APICoding.makeDecoder().decode(MyServer.self, from: json)
        XCTAssertEqual(s.address, "10.1.2.3")
        XCTAssertEqual(s.accounts, [])
        // Cache ghi bằng bản mới phải đọc lại được, giữ nguyên address.
        let back = try APICoding.makeDecoder().decode(MyServer.self, from: try APICoding.makeEncoder().encode(s))
        XCTAssertEqual(back, s)
        let text = String(decoding: try APICoding.makeEncoder().encode(s), as: UTF8.self)
        XCTAssertTrue(text.contains("\"address\":\"10.1.2.3\""), text)
    }

    func testMatchAndFilterByAddress() {
        let l = [server(address: "203.0.113.9", hostname: "db.internal"), server(address: "", hostname: "app.internal")]
        var named = l
        named[1].name = "app"
        XCTAssertEqual(ServerLogic.matchServers(named, query: "203.0.113").0, .contains)
        XCTAssertEqual(ServerLogic.matchServers(named, query: "203.0.113").1.map(\.hostname), ["db.internal"])
        XCTAssertEqual(ServerLogic.filterServers(named, query: "203.0.113 db").count, 1)
        XCTAssertEqual(ServerLogic.filterServers(named, query: "203.0.113 app").count, 0)
    }
}
