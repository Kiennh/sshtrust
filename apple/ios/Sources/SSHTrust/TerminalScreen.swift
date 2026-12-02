import SSHTrustiOSCore
import SSHTrustKit
import SSHTrustTerminal
import SwiftTerm
import SwiftUI
import UIKit

/// Đích của một phiên terminal sau khi chuẩn bị xong.
enum TerminalLaunch {
    case trusted(TerminalTarget)
    case external(ExternalTarget)
}

/// Nguồn của một màn terminal: máy chủ của SSHTrust (CA) hoặc máy chủ ngoài. `prepare` nhận mật khẩu vừa nhập (máy ngoài "hỏi mỗi lần").
struct TerminalSource {
    let title: String
    /// Khóa lịch sử lệnh theo máy chủ.
    let historyKey: String
    var needsPassword = false
    let prepare: @MainActor (_ password: String?) async -> TerminalLaunch?
    let failureText: @MainActor () -> String
    /// Ghim host key máy chủ ngoài sau khi người dùng xác nhận dấu vân tay.
    var pinHostKey: (@MainActor (_ fingerprint: String, _ host: String, _ port: Int) -> Void)?
}

/// Điều khiển một phiên terminal: chuẩn bị chứng chỉ/khóa -> phiên SSH -> hiển thị. Chạy trên main actor; sự kiện từ luồng
/// event loop của phiên được chuyển về main theo thứ tự. Không ghi nội dung terminal ra đĩa, không log. Chỉ lệnh người dùng gõ
/// (đã lọc, xem `CommandRecorder`) được lưu vào lịch sử theo máy chủ, và chỉ khi công tắc lịch sử bật.
@MainActor
final class TerminalController: ObservableObject {
    enum Phase: Equatable {
        case preparing, connecting, verifyingHost, authenticating, openingShell, connected
        case awaitingPassword
        case awaitingHostTrust(HostKeyInfo, host: String, port: Int)
        case closed(message: String, isError: Bool)

        var label: String {
            switch self {
            case .preparing: return "Đang chuẩn bị…"
            case .connecting: return "Đang kết nối…"
            case .verifyingHost: return String(localized: "Đang xác minh host…")
            case .authenticating: return String(localized: "Đang xác thực (Face ID/Touch ID nếu được hỏi)…")
            case .openingShell: return "Đang mở shell…"
            case .connected: return String(localized: "Đã kết nối")
            case .awaitingPassword: return String(localized: "Nhập mật khẩu để kết nối")
            case .awaitingHostTrust: return String(localized: "Xác nhận máy chủ")
            case .closed(let m, _): return m
            }
        }
        /// Đang có phiên/việc chuẩn bị chạy (không cho bắt đầu chồng).
        var isLive: Bool {
            switch self {
            case .closed, .awaitingPassword, .awaitingHostTrust: return false
            default: return true
            }
        }
    }

    @Published private(set) var phase: Phase = .preparing
    private var session: SSHClientSession?
    private var generation = 0
    private weak var terminalView: TerminalView?
    private var cols = 80, rows = 24
    private let source: TerminalSource
    private var started = false
    /// Mật khẩu vừa nhập, giữ trong bộ nhớ chỉ tới khi kết nối xong/đóng (để thử lại sau khi xác nhận host key).
    private var heldPassword: String?
    var onShowHistory: (() -> Void)?
    private lazy var recorder = CommandRecorder(snapshot: { [weak self] in self?.screenLine() },
                                                onCommand: { [weak self] c in
                                                    guard let self else { return }
                                                    self.historyStore?.record(c, for: self.source.historyKey)
                                                })
    var historyStore: CommandHistoryStore?

    init(source: TerminalSource) { self.source = source }

    var title: String { source.title }
    var historyKey: String { source.historyKey }

    func attach(_ view: TerminalView) { terminalView = view }

    /// Điểm vào của màn hình: hỏi mật khẩu trước nếu cần, không thì kết nối.
    func begin() {
        if source.needsPassword { phase = .awaitingPassword } else { start() }
    }

    /// Bắt đầu (hoặc bắt đầu lại sau khi đóng). Mỗi lần chuẩn bị lại chứng chỉ nên chứng chỉ hết hạn không bị dùng lại.
    func start(password: String? = nil) {
        guard !started || !phase.isLive else { return }
        if source.needsPassword, (password ?? heldPassword ?? "").isEmpty { phase = .awaitingPassword; return }
        started = true
        if let password { heldPassword = password }
        generation += 1
        let gen = generation
        phase = .preparing
        recorder.reset()
        terminalView?.feed(text: "\u{1b}c") // xóa màn hình phiên trước
        let pw = heldPassword
        Task { [weak self] in
            guard let self else { return }
            guard let launch = await self.source.prepare(pw) else {
                if gen == self.generation { self.phase = .closed(message: self.source.failureText(), isError: true); self.heldPassword = nil }
                return
            }
            guard gen == self.generation, self.phase == .preparing else { return }
            self.open(launch, gen: gen)
        }
    }

    private func open(_ launch: TerminalLaunch, gen: Int) {
        let handler: @Sendable (SessionEvent) -> Void = { [weak self] event in
            // Luồng của event loop -> main, giữ thứ tự (FIFO).
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.handle(event, gen: gen) } }
        }
        let s: SSHClientSession
        switch launch {
        case .trusted(let target):
            let config = SSHSessionConfig(host: target.host, address: target.address, port: target.port, username: target.account,
                                          principal: target.principal,
                                          certificateLine: target.certificateLine, signingKey: target.signingKey,
                                          hostCA: target.hostCA, hostPattern: target.hostPattern, columns: cols, rows: rows,
                                          authenticationReason: String(localized: "Xác nhận đăng nhập SSH tới \(Validation.clean(target.serverName))"))
            s = SSHClientSession(config: config, onEvent: handler)
            externalEndpoint = nil
        case .external(let t):
            let config = ExternalSessionConfig(host: t.host, port: t.port, username: t.username, credential: t.credential,
                                               pinnedHostKey: t.pinnedHostKey, columns: cols, rows: rows)
            s = SSHClientSession(external: config, onEvent: handler)
            externalEndpoint = (t.host, t.port)
        }
        session = s
        phase = .connecting
        s.start()
    }

    private var externalEndpoint: (host: String, port: Int)?

    private func handle(_ event: SessionEvent, gen: Int) {
        guard gen == generation else { return }
        switch event {
        case .output(let d): terminalView?.feed(byteArray: ArraySlice(d))
        case .state(let st):
            guard phase.isLive else { return }
            switch st {
            case .connecting: phase = .connecting
            case .verifyingHost: phase = .verifyingHost
            case .authenticating: phase = .authenticating
            case .openingShell: phase = .openingShell
            case .connected:
                phase = .connected
                heldPassword = nil
                session?.resize(columns: cols, rows: rows) // kích thước thật có thể đến trước khi kết nối xong
            case .idle, .closed: break
            }
        case .closed(let c):
            session = nil
            if case .failed(.hostKeyUnknown(let info)) = c, let ep = externalEndpoint {
                phase = .awaitingHostTrust(info, host: ep.host, port: ep.port)
                return
            }
            heldPassword = nil
            let isError: Bool
            switch c { case .failed: isError = true; default: isError = false }
            phase = .closed(message: c.message, isError: isError)
        }
    }

    /// Người dùng đã đối chiếu dấu vân tay và đồng ý: ghim rồi kết nối lại.
    func trustHost() {
        guard case .awaitingHostTrust(let info, let host, let port) = phase else { return }
        source.pinHostKey?(info.fingerprint, host, port)
        phase = .closed(message: "", isError: false) // cho phép start()
        start()
    }

    func declineHost() {
        heldPassword = nil
        phase = .closed(message: String(localized: "Chưa tin máy chủ nên không kết nối. Không có dữ liệu nào được gửi."), isError: false)
    }

    func cancelPassword() {
        phase = .closed(message: String(localized: "Đã hủy."), isError: false)
    }

    func sizeChanged(cols: Int, rows: Int) {
        guard cols > 0, rows > 0 else { return }
        self.cols = cols; self.rows = rows
        if phase == .connected { session?.resize(columns: cols, rows: rows) }
    }

    /// Mọi byte gửi lên máy chủ (bàn phím, nút phím tắt, lịch sử). Việc ghi lịch sử được hoãn một nhịp main để không đọc
    /// màn hình ngay trong callback của SwiftTerm (đang giữ khóa terminal); thứ tự vẫn giữ nguyên.
    func userInput(_ bytes: [UInt8]) {
        session?.send(bytes)
        guard phase == .connected, historyStore?.isEnabled == true else { return }
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated { self?.recorder.feed(bytes) }
        }
    }

    func sendControlC() { userInput([0x03]) }

    /// Thực thi một nút phím tắt.
    func perform(_ action: ShortcutAction) {
        switch action {
        case .toggleCtrl: terminalView?.controlModifier.toggle()
        case .toggleAlt: terminalView?.metaModifier.toggle()
        case .history: onShowHistory?()
        default:
            let appCursor = terminalView?.terminalInputStateSnapshot()?.applicationCursor ?? false
            if let b = action.bytes(applicationCursor: appCursor) { userInput(b) }
        }
    }

    var stickyState: (ctrl: Bool, alt: Bool) { (terminalView?.controlModifier ?? false, terminalView?.metaModifier ?? false) }

    /// Chèn lệnh từ lịch sử vào dòng lệnh (không Enter trừ khi `run`).
    func insert(command: String, run: Bool) {
        guard phase == .connected else { return }
        userInput(Array(command.utf8) + (run ? [0x0d] : []))
    }

    func refocus() { DispatchQueue.main.async { [weak self] in _ = self?.terminalView?.becomeFirstResponder() } }

    /// Chụp dòng logic chứa con trỏ cho `CommandRecorder`.
    private func screenLine() -> ScreenLine? {
        guard let v = terminalView else { return nil }
        let st = v.terminalStateSnapshot()
        let rows = st.visibleRows
        let cy = st.cursor.row
        guard cy >= 0, cy < rows.count else { return nil }
        var first = cy
        while first > 0, rows[first].isWrapped { first -= 1 }
        var last = cy
        while last + 1 < rows.count, rows[last + 1].isWrapped { last += 1 }
        let text = rows[first...last].map(\.text).joined()
        let width = st.dimensions.cols
        let offset = (cy - first) * width + st.cursor.col
        let alt = v.terminalInputStateSnapshot()?.isAlternateBuffer ?? false
        return ScreenLine(text: text, cursorOffset: offset, alternateScreen: alt)
    }

    /// Ngắt phiên (nút Ngắt, xuống nền, đóng màn hình).
    func disconnect(message: String? = nil) {
        generation += 1 // bỏ qua mọi sự kiện/chuẩn bị còn dở của phiên cũ
        session?.disconnect()
        session = nil
        heldPassword = nil
        recorder.reset()
        if phase.isLive || phase == .awaitingPassword { phase = .closed(message: message ?? String(localized: "Đã ngắt kết nối."), isError: false) }
    }
}

struct TerminalScreen: View {
    @StateObject private var controller: TerminalController
    @ObservedObject var history: CommandHistoryStore
    @ObservedObject var shortcuts: ShortcutStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var showHistory = false
    @State private var showShortcuts = false
    @State private var pendingInsert: (text: String, run: Bool)?
    @State private var password = ""
    @State private var confirmClearHistory = false

    init(source: TerminalSource, history: CommandHistoryStore, shortcuts: ShortcutStore) {
        _controller = StateObject(wrappedValue: TerminalController(source: source))
        self.history = history
        self.shortcuts = shortcuts
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                TerminalHost(controller: controller, shortcuts: shortcuts.shortcuts)
                overlay
                // Che nội dung khi app không ở foreground (ảnh chụp app switcher, hộp thoại hệ thống).
                if scenePhase != .active { Color.black.ignoresSafeArea().overlay(Text("SSHTrust").foregroundColor(.gray)) }
            }
            .navigationTitle(controller.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Ngắt kết nối", role: .destructive) { controller.disconnect(); dismiss() }
                }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button { showHistory = true } label: { Image(systemName: "clock.arrow.circlepath") }
                        .accessibilityLabel("Lịch sử lệnh")
                    Button("Ctrl-C") { controller.sendControlC() }.disabled(controller.phase != .connected)
                    Menu {
                        Button { showShortcuts = true } label: { Label("Cấu hình phím tắt", systemImage: "keyboard") }
                        Button(role: .destructive) { confirmClearHistory = true } label: { Label("Xóa lịch sử máy này", systemImage: "trash") }
                    } label: { Image(systemName: "ellipsis.circle") }
                }
            }
            .toolbarBackground(.visible, for: .navigationBar)
        }
        .preferredColorScheme(.dark)
        .interactiveDismissDisabled()
        .onAppear { controller.historyStore = history; controller.onShowHistory = { showHistory = true } }
        .task { controller.begin() }
        .onChange(of: scenePhase) { phase in
            // Quyết định: xuống nền thì ĐÓNG phiên (iOS sẽ giết socket sớm; giữ phiên đang xác thực/mở shell lúc nền không có lợi).
            if phase == .background { controller.disconnect(message: String(localized: "Đã ngắt kết nối vì app xuống nền. Bấm Kết nối lại để mở phiên mới (cần xác thực lại).")) }
        }
        .onDisappear { controller.disconnect() }
        .sheet(isPresented: $showHistory, onDismiss: {
            if let p = pendingInsert { controller.insert(command: p.text, run: p.run); pendingInsert = nil }
            controller.refocus()
        }) {
            HistorySheet(history: history, historyKey: controller.historyKey, title: controller.title,
                         canInsert: controller.phase == .connected) { text, run in pendingInsert = (text, run); showHistory = false }
        }
        .sheet(isPresented: $showShortcuts, onDismiss: { controller.refocus() }) {
            NavigationStack { ShortcutsEditor(store: shortcuts) }.preferredColorScheme(.dark)
        }
        .confirmationDialog("Xóa toàn bộ lịch sử lệnh của máy này?", isPresented: $confirmClearHistory, titleVisibility: .visible) {
            Button("Xóa lịch sử", role: .destructive) { history.clear(for: controller.historyKey) }
        }
    }

    @ViewBuilder var overlay: some View {
        switch controller.phase {
        case .closed(let m, let isError):
            closedOverlay(m, isError: isError)
        case .connected:
            EmptyView()
        case .awaitingPassword:
            passwordOverlay
        case .awaitingHostTrust(let info, let host, let port):
            hostTrustOverlay(info, host: host, port: port)
        default:
            VStack(spacing: 12) {
                ProgressView().tint(.white)
                Text(controller.phase.label).font(.callout).foregroundColor(.white).multilineTextAlignment(.center)
            }
            .padding(20).background(.black.opacity(0.75), in: RoundedRectangle(cornerRadius: 12))
        }
    }

    func closedOverlay(_ message: String, isError: Bool) -> some View {
        VStack(spacing: 14) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle")
                .font(.largeTitle).foregroundColor(isError ? .red : .green)
            Text(message).font(.callout).foregroundColor(.white).multilineTextAlignment(.center)
            HStack {
                Button("Kết nối lại") { controller.begin() }.buttonStyle(.borderedProminent)
                Button("Đóng") { dismiss() }.buttonStyle(.bordered)
            }
        }
        .padding(20).frame(maxWidth: 360)
        .background(.black.opacity(0.85), in: RoundedRectangle(cornerRadius: 12))
        .padding()
    }

    var passwordOverlay: some View {
        VStack(spacing: 14) {
            Image(systemName: "key.fill").font(.title).foregroundColor(.white)
            Text("Nhập mật khẩu cho \(controller.title). Mật khẩu chỉ giữ trong bộ nhớ cho lần kết nối này.")
                .font(.callout).foregroundColor(.white).multilineTextAlignment(.center)
            SecureField("Mật khẩu", text: $password)
                .textContentType(.password).textInputAutocapitalization(.never).autocorrectionDisabled()
                .padding(10).background(Color.white.opacity(0.12), in: RoundedRectangle(cornerRadius: 8)).foregroundColor(.white)
                .onSubmit(submitPassword)
            HStack {
                Button("Kết nối", action: submitPassword).buttonStyle(.borderedProminent).disabled(password.isEmpty)
                Button("Hủy") { password = ""; controller.cancelPassword() }.buttonStyle(.bordered)
            }
        }
        .padding(20).frame(maxWidth: 360)
        .background(.black.opacity(0.85), in: RoundedRectangle(cornerRadius: 12))
        .padding()
    }

    func submitPassword() {
        guard !password.isEmpty else { return }
        let p = password
        password = ""
        controller.start(password: p)
    }

    func hostTrustOverlay(_ info: HostKeyInfo, host: String, port: Int) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Máy chủ mới", systemImage: "exclamationmark.shield.fill").font(.headline).foregroundColor(.yellow)
            Text("Lần đầu kết nối tới \(Validation.clean(host)):\(port). Đối chiếu dấu vân tay host key dưới đây với máy chủ (trên máy đó chạy `ssh-keygen -lf /etc/ssh/ssh_host_\(info.algorithm == "ssh-ed25519" ? "ed25519" : "ecdsa")_key.pub`). Chỉ tin cậy nếu khớp hoàn toàn; chưa có mật khẩu hay khóa nào được gửi đi.")
                .font(.callout).foregroundColor(.white)
            VStack(alignment: .leading, spacing: 4) {
                Text(info.algorithm).font(.caption).foregroundColor(.gray)
                Text(info.fingerprint).font(.system(.callout, design: .monospaced)).foregroundColor(.white).textSelection(.enabled)
            }
            .padding(10).frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.white.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Button("Tin cậy và kết nối") { controller.trustHost() }.buttonStyle(.borderedProminent)
                Button("Hủy") { controller.declineHost() }.buttonStyle(.bordered)
            }
        }
        .padding(20).frame(maxWidth: 400)
        .background(.black.opacity(0.9), in: RoundedRectangle(cornerRadius: 12))
        .padding()
    }
}

/// Bọc `TerminalView` của SwiftTerm với thanh phím tắt tự cấu hình thay cho `TerminalAccessory` mặc định.
struct TerminalHost: UIViewRepresentable {
    let controller: TerminalController
    let shortcuts: [KeyShortcut]

    func makeUIView(context: Context) -> TerminalView {
        let v = TerminalView(frame: .zero)
        v.terminalDelegate = context.coordinator
        v.optionAsMetaKey = true
        let bar = ShortcutBar(width: UIScreen.main.bounds.width)
        bar.onAction = { [weak controller] a in controller?.perform(a) }
        bar.stickyState = { [weak controller] in controller?.stickyState ?? (false, false) }
        bar.reload(shortcuts)
        v.inputAccessoryView = bar
        context.coordinator.bar = bar
        controller.attach(v)
        DispatchQueue.main.async { _ = v.becomeFirstResponder() }
        return v
    }

    func updateUIView(_ uiView: TerminalView, context: Context) {
        if context.coordinator.lastShortcuts != shortcuts {
            context.coordinator.lastShortcuts = shortcuts
            context.coordinator.bar?.reload(shortcuts)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(controller, shortcuts) }

    final class Coordinator: NSObject, TerminalViewDelegate {
        let controller: TerminalController
        var bar: ShortcutBar?
        var lastShortcuts: [KeyShortcut]
        init(_ c: TerminalController, _ s: [KeyShortcut]) { controller = c; lastShortcuts = s }

        /// SwiftTerm gọi delegate trên main thread (một số đường `send` khai báo nonisolated): giữ thứ tự phím, không dùng Task.
        private func onMain(_ work: @escaping @MainActor () -> Void) {
            if Thread.isMainThread { MainActor.assumeIsolated(work) } else { DispatchQueue.main.async { MainActor.assumeIsolated(work) } }
        }

        func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
            onMain { [controller] in controller.sizeChanged(cols: newCols, rows: newRows) }
        }
        func send(source: TerminalView, data: ArraySlice<UInt8>) {
            let bytes = Array(data)
            onMain { [controller] in controller.userInput(bytes) }
        }
        func setTerminalTitle(source: TerminalView, title: String) {}
        func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
        func scrolled(source: TerminalView, position: Double) {}
        /// Máy chủ không được tự mở liên kết, ghi hay đọc clipboard của iPhone (OSC 8/52): bỏ qua.
        func requestOpenLink(source: TerminalView, link: String, params: [String: String]) {}
        func clipboardCopy(source: TerminalView, content: Data) {}
        func clipboardRead(source: TerminalView) -> Data? { nil }
        func requestOpenLink(source: TerminalView, request: TerminalLinkRequest) {}
        func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}
        func bell(source: TerminalView) {}
    }
}
