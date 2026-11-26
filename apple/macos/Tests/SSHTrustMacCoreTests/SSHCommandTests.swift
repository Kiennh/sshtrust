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
        XCTAssertTrue(a.contains("UserKnownHostsFile=~/.ssh/known_hosts \"/App Support/known_hosts\""))
        XCTAssertEqual(a.suffix(2), ["--", "10.0.0.5"])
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
}
