import XCTest
import SSHTrustTerminal
@testable import SSHTrustiOSCore

@MainActor
final class CommandHistoryTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    var defaults: UserDefaults!
    let suite = "hist-tests"
    override func setUp() { defaults = UserDefaults(suiteName: suite); defaults.removePersistentDomain(forName: suite) }
    override func tearDown() { defaults.removePersistentDomain(forName: suite) }

    func testRecordOrderDedupAndPerServer() {
        var t = Date(timeIntervalSince1970: 1000)
        let h = CommandHistoryStore(url: nil, defaults: defaults, now: { t += 1; return t })
        h.record("ls -la", for: "a"); h.record("df -h", for: "a"); h.record("ls -la", for: "a"); h.record("top", for: "b")
        XCTAssertEqual(h.entries(for: "a").map(\.text), ["ls -la", "df -h"])
        XCTAssertEqual(h.entries(for: "a").first?.uses, 2)
        XCTAssertEqual(h.entries(for: "b").map(\.text), ["top"])
        XCTAssertEqual(h.entries(for: "a", matching: "DF").map(\.text), ["df -h"])
    }

    func testCapRemoveClearAndRejects() {
        let h = CommandHistoryStore(url: nil, defaults: defaults)
        for i in 0..<(CommandHistoryStore.maxPerServer + 20) { h.record("cmd \(i)", for: "a") }
        XCTAssertEqual(h.count(for: "a"), CommandHistoryStore.maxPerServer)
        XCTAssertEqual(h.entries(for: "a").first?.text, "cmd \(CommandHistoryStore.maxPerServer + 19)")
        h.record("", for: "a"); h.record("   ", for: "a"); h.record("a\u{1b}[31mb", for: "a")
        h.record(String(repeating: "x", count: CommandHistoryStore.maxLength + 1), for: "a")
        XCTAssertEqual(h.count(for: "a"), CommandHistoryStore.maxPerServer)
        let id = h.entries(for: "a")[3].id
        h.remove(id, for: "a")
        XCTAssertFalse(h.entries(for: "a").contains { $0.id == id })
        h.clear(for: "a")
        XCTAssertEqual(h.count(for: "a"), 0)
    }

    func testDisabledRecordsNothingAndPersistsFlag() {
        let h = CommandHistoryStore(url: nil, defaults: defaults)
        h.isEnabled = false
        h.record("ls", for: "a")
        XCTAssertEqual(h.count(for: "a"), 0)
        XCTAssertFalse(CommandHistoryStore(url: nil, defaults: defaults).isEnabled)
    }

    func testPersistsToFileAndReloads() throws {
        let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("hist-" + UUID().uuidString + ".json")
        defer { try? FileManager.default.removeItem(at: url) }
        let h = CommandHistoryStore(url: url, defaults: defaults)
        h.record("uname -a", for: "ext:1")
        let again = CommandHistoryStore(url: url, defaults: defaults)
        XCTAssertEqual(again.entries(for: "ext:1").map(\.text), ["uname -a"])
    }
}

final class CommandRecorderTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    /// Màn hình giả: một dòng, người dùng/shell cập nhật được.
    final class Screen {
        var line = "user@host:~$ "
        var cursor = 13
        var alt = false
        var snap: ScreenLine { ScreenLine(text: line, cursorOffset: cursor, alternateScreen: alt) }
    }

    func make(_ screen: Screen = Screen()) -> (CommandRecorder, Screen, () -> [String]) {
        var out: [String] = []
        let r = CommandRecorder(snapshot: { screen.snap }, onCommand: { out.append($0) })
        return (r, screen, { out })
    }

    func typeLine(_ r: CommandRecorder, _ s: String) { r.feed(Array((s + "\r").utf8)) }

    func testPlainLineIsRecorded() {
        let (r, _, out) = make()
        typeLine(r, "ls -la /var/log")
        XCTAssertEqual(out(), ["ls -la /var/log"])
    }

    func testCharByCharAndBackspaceAndCtrlU() {
        let (r, _, out) = make()
        for ch in "lss".utf8 { r.feed([ch]) }
        r.feed([0x7f]); r.feed([0x0d])
        r.feed(Array("garbage".utf8)); r.feed([0x15]); r.feed(Array("pwd\r".utf8))
        XCTAssertEqual(out(), ["ls", "pwd"])
    }

    func testCtrlWDeletesLastWord() {
        let (r, _, out) = make()
        r.feed(Array("cd /tmp/foo".utf8)); r.feed([0x17]); r.feed(Array("bar\r".utf8))
        XCTAssertEqual(out(), ["cd bar"]) // Ctrl-W xóa tới khoảng trắng gần nhất, như unix-word-rubout
    }

    func testCtrlCDiscardsLine() {
        let (r, _, out) = make()
        r.feed(Array("rm -rf /".utf8)); r.feed([0x03]); typeLine(r, "echo ok")
        XCTAssertEqual(out(), ["echo ok"])
    }

    func testEmptyEnterAndLeadingSpaceNotRecorded() {
        let (r, _, out) = make()
        r.feed([0x0d]); typeLine(r, " secret-thing"); typeLine(r, "visible")
        XCTAssertEqual(out(), ["visible"])
    }

    func testPasswordPromptNotRecorded() {
        let s = Screen(); s.line = "[sudo] password for kien: "; s.cursor = s.line.count
        let (r, _, out) = make(s)
        typeLine(r, "hunter2")
        s.line = "user@host:~$ "; s.cursor = 13
        typeLine(r, "whoami")
        XCTAssertEqual(out(), ["whoami"])
        let s2 = Screen(); s2.line = "Enter passphrase for key: "; s2.cursor = s2.line.count
        let (r2, _, out2) = make(s2)
        typeLine(r2, "topsecret")
        XCTAssertEqual(out2(), [])
    }

    func testAlternateScreenNotRecorded() {
        let s = Screen(); s.alt = true
        let (r, _, out) = make(s)
        typeLine(r, ":wq")
        XCTAssertEqual(out(), [])
    }

    func testTabCompletionUsesScreenLine() {
        let (r, s, out) = make()
        r.feed(Array("cd pro".utf8)); r.feed([0x09])
        s.line = "user@host:~$ cd projects/"; s.cursor = s.line.count // shell đã hoàn thành
        r.feed([0x0d])
        XCTAssertEqual(out(), ["cd projects/"])
    }

    func testArrowHistoryRecallUsesScreenAndStripsRightPrompt() {
        let (r, s, out) = make()
        r.feed([0x1b, 0x5b, 0x41]) // mũi tên lên
        s.line = "user@host:~$ git status                                  [10:23]"; s.cursor = 25
        r.feed([0x0d])
        XCTAssertEqual(out(), ["git status"])
    }

    func testDirtyLineWithChangedPromptIsDropped() {
        let (r, s, out) = make()
        r.feed([0x09])
        s.line = "other> ls"; s.cursor = 9
        r.feed([0x0d])
        XCTAssertEqual(out(), [])
    }

    func testBracketedPasteSingleLineKeptMultiLineDropped() {
        let (r, _, out) = make()
        r.feed(Array("\u{1b}[200~echo hi\u{1b}[201~\r".utf8))
        r.feed(Array("\u{1b}[200~echo a\necho b\u{1b}[201~\r".utf8))
        XCTAssertEqual(out(), ["echo hi"])
    }

    func testDisabledAndResetRecordNothing() {
        let (r, _, out) = make()
        r.isEnabled = false
        typeLine(r, "ls")
        r.isEnabled = true
        r.feed(Array("half".utf8)); r.reset(); typeLine(r, "full")
        XCTAssertEqual(out(), ["full"])
    }

    func testUnicodeCommand() {
        let (r, _, out) = make()
        typeLine(r, "echo xin chào")
        XCTAssertEqual(out(), ["echo xin chào"])
    }
}

@MainActor
final class ShortcutTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    var defaults: UserDefaults!
    let suite = "shortcut-tests"
    override func setUp() { defaults = UserDefaults(suiteName: suite); defaults.removePersistentDomain(forName: suite) }
    override func tearDown() { defaults.removePersistentDomain(forName: suite) }

    func testControlBytes() {
        XCTAssertEqual(ShortcutAction.ctrl("c").bytes(applicationCursor: false), [0x03])
        XCTAssertEqual(ShortcutAction.ctrl("D").bytes(applicationCursor: false), [0x04])
        XCTAssertEqual(ShortcutAction.ctrl("[").bytes(applicationCursor: false), [0x1b])
        XCTAssertEqual(ShortcutAction.ctrl("?").bytes(applicationCursor: false), [0x7f])
        XCTAssertNil(ShortcutAction.ctrl("1").bytes(applicationCursor: false))
        XCTAssertNil(ShortcutAction.ctrl("ab").bytes(applicationCursor: false))
        XCTAssertNil(ShortcutAction.ctrl("é").bytes(applicationCursor: false))
    }

    func testKeysFollowCursorMode() {
        XCTAssertEqual(ShortcutAction.key(.up).bytes(applicationCursor: false), [0x1b, 0x5b, 0x41])
        XCTAssertEqual(ShortcutAction.key(.up).bytes(applicationCursor: true), [0x1b, 0x4f, 0x41])
        XCTAssertEqual(ShortcutAction.key(.pageUp).bytes(applicationCursor: true), [0x1b, 0x5b, 0x35, 0x7e])
        XCTAssertEqual(ShortcutAction.key(.f5).bytes(applicationCursor: false), Array("\u{1b}[15~".utf8))
        XCTAssertEqual(ShortcutAction.key(.tab).bytes(applicationCursor: false), [0x09])
        XCTAssertEqual(ShortcutAction.key(.esc).bytes(applicationCursor: false), [0x1b])
        for k in SpecialKey.allCases { XCTAssertFalse(k.bytes(applicationCursor: false).isEmpty, "\(k)") }
    }

    func testTextAltAndNonByteActions() {
        XCTAssertEqual(ShortcutAction.text("ls ").bytes(applicationCursor: false), Array("ls ".utf8))
        XCTAssertEqual(ShortcutAction.textLine("clear").bytes(applicationCursor: false), Array("clear".utf8) + [0x0d])
        XCTAssertEqual(ShortcutAction.alt("b").bytes(applicationCursor: false), [0x1b, 0x62])
        XCTAssertNil(ShortcutAction.toggleCtrl.bytes(applicationCursor: false)); XCTAssertNil(ShortcutAction.history.bytes(applicationCursor: false))
    }

    func testValidation() {
        XCTAssertFalse(KeyShortcut(label: "", action: .text("x")).isValid)
        XCTAssertFalse(KeyShortcut(label: "waytoolonglabel", action: .text("x")).isValid)
        XCTAssertFalse(KeyShortcut(label: "x", action: .text("a\u{1b}b")).isValid)
        XCTAssertFalse(KeyShortcut(label: "x", action: .text(String(repeating: "a", count: 201))).isValid)
        XCTAssertFalse(KeyShortcut(label: "x", action: .ctrl("12")).isValid)
        XCTAssertTrue(KeyShortcut(label: "^X", action: .ctrl("x")).isValid)
    }

    func testStoreCRUDMovePersistAndReset() throws {
        let s = ShortcutStore(defaults: defaults)
        XCTAssertEqual(s.shortcuts, ShortcutStore.factory)
        XCTAssertTrue(s.shortcuts.contains { $0.action == .history }, "mặc định có nút Lịch sử")
        let n = KeyShortcut(label: "gs", action: .textLine("git status"))
        try s.add(n)
        XCTAssertEqual(ShortcutStore(defaults: defaults).shortcuts.last, n)
        var edited = n; edited.label = "gst"
        try s.update(edited)
        XCTAssertEqual(s.shortcuts.last?.label, "gst")
        XCTAssertThrowsError(try s.add(KeyShortcut(label: "", action: .text("x"))))
        s.move(from: IndexSet(integer: s.shortcuts.count - 1), to: 0)
        XCTAssertEqual(s.shortcuts.first?.label, "gst")
        s.remove(n.id)
        XCTAssertFalse(s.shortcuts.contains { $0.id == n.id })
        s.resetToDefaults()
        XCTAssertEqual(s.shortcuts, ShortcutStore.factory)
        XCTAssertEqual(ShortcutStore(defaults: defaults).shortcuts, ShortcutStore.factory)
    }

    func testCorruptStoredEntriesAreDropped() throws {
        let bad = [KeyShortcut(label: "ok", action: .text("x")), KeyShortcut(label: "", action: .text("x"))]
        defaults.set(try JSONEncoder().encode(bad), forKey: ShortcutStore.defaultsKey)
        XCTAssertEqual(ShortcutStore(defaults: defaults).shortcuts.count, 1)
    }

    func testMaxCount() throws {
        let s = ShortcutStore(defaults: defaults)
        while s.shortcuts.count < ShortcutStore.maxCount { try s.add(KeyShortcut(label: "x", action: .text("x"))) }
        XCTAssertThrowsError(try s.add(KeyShortcut(label: "x", action: .text("x"))))
    }
}
