import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

final class SSHCommandTests: XCTestCase {
    func testArgsShape() throws {
        let a = try SSHCommand.args(.init(server: srv(port: 2222), account: "deploy", keyPath: "/k/id", certPath: "/k/c-cert.pub"))
        XCTAssertEqual(a, ["-p", "2222", "-l", "deploy", "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=/k/id",
                           "-o", "CertificateFile=/k/c-cert.pub", "--", "10.0.0.5"])
    }

    func testKnownHostsAndSpaces() throws {
        let a = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/App Support/id", certPath: "/App Support/c%x",
                                          knownHosts: "/App Support/known_hosts"))
        XCTAssertTrue(a.contains("IdentityFile=\"/App Support/id\""))
        XCTAssertTrue(a.contains("CertificateFile=\"/App Support/c%%x\""))
        XCTAssertTrue(a.contains("UserKnownHostsFile=\"/App Support/known_hosts\" ~/.ssh/known_hosts"))
        XCTAssertEqual(a.suffix(2), ["--", "10.0.0.5"])
    }

    /// File của CA phải đứng trước ~/.ssh/known_hosts (dòng @cert-authority kiểm trước khi TOFU).
    func testCAKnownHostsComesBeforeUserFile() throws {
        let a = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/k", certPath: "/c", knownHosts: "/s/known_hosts"))
        let v = try XCTUnwrap(a.first { $0.hasPrefix("UserKnownHostsFile=") })
        XCTAssertEqual(v, "UserKnownHostsFile=/s/known_hosts ~/.ssh/known_hosts")
        XCTAssertFalse(v.hasPrefix("UserKnownHostsFile=~/.ssh"))
    }

    func testCertifiedHostForcesStrictChecking() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "web1.corp.example"), account: "deploy", keyPath: "/k", certPath: "/c",
                                          knownHosts: "/s/known_hosts", caHostPattern: "*.corp.example"))
        let strict = try XCTUnwrap(a.firstIndex(of: "StrictHostKeyChecking=yes"))
        XCTAssertEqual(a[strict - 1], "-o")
        XCTAssertLessThan(try XCTUnwrap(a.firstIndex(where: { $0.hasPrefix("UserKnownHostsFile=") })), strict)
    }

    /// Host ngoài mẫu CA không được CA cấp host certificate: giữ hành vi mặc định của ssh.
    func testUncertifiedHostKeepsDefaultChecking() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "10.0.0.5"), account: "deploy", keyPath: "/k", certPath: "/c",
                                          knownHosts: "/s/known_hosts", caHostPattern: "*.corp.example"))
        XCTAssertFalse(a.contains(where: { $0.hasPrefix("StrictHostKeyChecking") }))
    }

    func testNegatedHostIsNotForcedStrict() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "web1.corp.example"), account: "deploy", keyPath: "/k", certPath: "/c",
                                          knownHosts: "/s/known_hosts", caHostPattern: "*.corp.example,!web1.corp.example"))
        XCTAssertFalse(a.contains(where: { $0.hasPrefix("StrictHostKeyChecking") }))
    }

    /// Thiếu file CA vẫn ép strict cho host đã được CA cấp chứng chỉ (fail-closed, không TOFU).
    func testCertifiedHostStrictEvenWithoutKnownHostsFile() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "web1.corp.example"), account: "deploy", keyPath: "/k", certPath: "/c",
                                          caHostPattern: "*.corp.example"))
        XCTAssertTrue(a.contains("StrictHostKeyChecking=yes"))
        XCTAssertFalse(a.contains(where: { $0.hasPrefix("UserKnownHostsFile") }))
    }

    func testRevokedHostKeysBeforeHostSeparator() throws {
        let a = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/k", certPath: "/c",
                                          revokedHostKeys: "/App Support/host_krl"))
        let i = try XCTUnwrap(a.firstIndex(of: "RevokedHostKeys=\"/App Support/host_krl\""))
        XCTAssertEqual(a[i - 1], "-o")
        XCTAssertLessThan(i, try XCTUnwrap(a.firstIndex(of: "--")))
        XCTAssertThrowsError(try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/k", certPath: "/c",
                                                       revokedHostKeys: "/a\"b")))
    }

    func testRejectsHostileServerData() {
        let bad = ["-oProxyCommand=evil", "a b", "host;rm -rf /", "h'x", "h\nx", "$(id)", "", "-h", "a`b`"]
        for h in bad {
            XCTAssertThrowsError(try SSHCommand.args(.init(server: srv(host: h), account: "deploy", keyPath: "/k", certPath: "/c")), h)
        }
        XCTAssertThrowsError(try SSHCommand.args(.init(server: srv("Web 1"), account: "deploy", keyPath: "/k", certPath: "/c")))
        XCTAssertThrowsError(try SSHCommand.args(.init(server: srv(port: 0), account: "deploy", keyPath: "/k", certPath: "/c")))
        XCTAssertThrowsError(try SSHCommand.args(.init(server: srv(port: 70000), account: "deploy", keyPath: "/k", certPath: "/c")))
        for acc in ["-oProxy", "Root", "a b", "x;y", "", "a\nb"] {
            XCTAssertThrowsError(try SSHCommand.args(.init(server: srv(), account: acc, keyPath: "/k", certPath: "/c")), acc)
        }
        XCTAssertThrowsError(try SSHCommand.args(.init(server: srv(accounts: [acct("ro$ot")]), account: "deploy", keyPath: "/k", certPath: "/c")))
        XCTAssertThrowsError(try SSHCommand.optionValue("/a\"b"))
        XCTAssertThrowsError(try SSHCommand.optionValue("/a\nb"))
    }

    func testHostnameRegex() {
        XCTAssertTrue(SSHCommand.isSafeHostname("web1.evg.internal"))
        XCTAssertTrue(SSHCommand.isSafeHostname("fe80::1"))
        XCTAssertFalse(SSHCommand.isSafeHostname("-x"))
        XCTAssertFalse(SSHCommand.isSafeHostname("x\n"))   // \z: không chấp nhận newline cuối
    }

    func testShellQuote() {
        XCTAssertEqual(SSHCommand.shellQuote("abc"), "'abc'")
        XCTAssertEqual(SSHCommand.shellQuote("it's"), "'it'\\''s'")
        XCTAssertEqual(SSHCommand.shellQuote("$(id) `x` \"y\""), "'$(id) `x` \"y\"'")
    }

    func testTerminalScript() throws {
        let args = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/App Support/id", certPath: "/c"))
        let s = SSHCommand.terminalScript(args: args, title: "t\u{1B}[31m'; rm -rf ~; '")
        XCTAssertTrue(s.hasPrefix("#!/bin/zsh\nrm -f -- \"$0\"\n"))
        XCTAssertTrue(s.contains("\n'/usr/bin/ssh' '-p' '22' '-l' 'deploy' "))
        XCTAssertTrue(s.contains("'--' '10.0.0.5'\n"))
        XCTAssertFalse(s.contains("\u{1B}"))                         // ESC bị làm sạch ở tiêu đề
        XCTAssertTrue(s.contains("printf '\\033]0;%s\\007' 't [31m'\\''; rm -rf ~; '\\'''"))
    }

    func testScriptSyntaxIsValidZsh() throws {
        // Dùng zsh -n để chắc script không vỡ cú pháp với dữ liệu có dấu nháy.
        let args = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/it's here/id", certPath: "/c"))
        let f = FileManager.default.temporaryDirectory.appendingPathComponent("s-\(UUID().uuidString).sh")
        try SSHCommand.terminalScript(args: args, title: "x'y").write(to: f, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: f) }
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/zsh"); p.arguments = ["-n", f.path]
        try p.run(); p.waitUntilExit()
        XCTAssertEqual(p.terminationStatus, 0)
    }

    func testClean() {
        XCTAssertEqual(SSHCommand.clean("a\u{1B}[2Jb\nc\u{00A0}d"), "a [2Jb c d")
    }

    // MARK: Địa chỉ nối tới (API 0.14.0), đối chiếu internal/agent/address_test.go

    func testNoAddressConnectsToHostnameWithoutAlias() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "web1.internal"), account: "deploy", keyPath: "/k", certPath: "/c"))
        XCTAssertFalse(a.contains(where: { $0.hasPrefix("HostKeyAlias") }))
        XCTAssertEqual(a.suffix(2), ["--", "web1.internal"])
    }

    /// Có address: nối tới address, HostKeyAlias = hostname đặt trước `--`; kiểm host vẫn theo hostname.
    func testAddressConnectsToAddressWithHostKeyAlias() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "web1.internal", address: "10.1.2.3", port: 2200), account: "deploy",
                                          keyPath: "/k", certPath: "/c", knownHosts: "/s/known_hosts", caHostPattern: "*.internal"))
        XCTAssertEqual(a.suffix(2), ["--", "10.1.2.3"])
        let alias = try XCTUnwrap(a.firstIndex(of: "HostKeyAlias=web1.internal"))
        XCTAssertEqual(a[alias - 1], "-o")
        XCTAssertLessThan(alias, try XCTUnwrap(a.firstIndex(of: "--")))
        XCTAssertEqual(a[a.firstIndex(of: "-p")! + 1], "2200")
        // Host certificate khớp theo hostname, không theo address.
        XCTAssertTrue(a.contains("StrictHostKeyChecking=yes"))
        XCTAssertEqual(a.first { $0.hasPrefix("UserKnownHostsFile=") }, "UserKnownHostsFile=/s/known_hosts ~/.ssh/known_hosts")
    }

    func testAddressIPv6NeedsNoBrackets() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "web1.internal", address: "2001:db8::7"), account: "deploy", keyPath: "/k", certPath: "/c"))
        XCTAssertEqual(a.suffix(2), ["--", "2001:db8::7"])
    }

    func testUnsafeAddressRefused() {
        for addr in ["-oProxyCommand=evil", "10.1.2.3:22", "a b", "h\nProxyCommand x", "fe80::1%en0", "user@h"] {
            XCTAssertThrowsError(try SSHCommand.args(.init(server: srv(host: "web1.internal", address: addr), account: "deploy", keyPath: "/k", certPath: "/c")), addr)
        }
    }

    func testAddressInAgentBranchToo() throws {
        let a = try SSHCommand.args(.init(server: srv(host: "web1.internal", address: "10.1.2.3"), account: "deploy", keyPath: "/k", certPath: "/c", agentSocket: "/s/run/agent.sock"))
        XCTAssertEqual(a.suffix(2), ["--", "10.1.2.3"])
        XCTAssertTrue(a.contains("HostKeyAlias=web1.internal"))
    }
}
