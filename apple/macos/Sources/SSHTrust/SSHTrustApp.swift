import AppKit
import AuthenticationServices
import SSHTrustKit
import SSHTrustMacCore
import SwiftUI

@main
struct SSHTrustApp: App {
    @StateObject private var model: AppModel

    init() {
        let browser = ASWebAuthenticationBrowser(anchor: {
            NSApp.windows.first(where: { $0.isVisible && $0.canBecomeKey }) ?? ASPresentationAnchor()
        })
        let dir = StateDir.standard()
        // ssh-agent cho khóa Secure Enclave: mở socket khi cần, dừng và dọn khi app thoát.
        let agent = SSHAgentServer(socketPath: dir.agentSocketPath)
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: nil) { _ in
            agent.stop()
        }
        let m = AppModel(
            makeBackend: { try LiveBackend(settings: $0, browser: browser, dir: dir) },
            dir: dir, launcher: TerminalAppLauncher(), agent: agent)
        _model = StateObject(wrappedValue: m)
        Task { @MainActor in await m.start() }
    }

    var body: some Scene {
        MenuBarExtra {
            MenuView(model: model)
        } label: {
            TrayLabel(symbol: model.tray.symbol)
        }
        .menuBarExtraStyle(.window)

        Window("SSHTrust", id: "main") {
            MainView(model: model)
        }
    }
}

/// Menu bar label. It is created at launch (unlike the popover content), so it
/// opens the main window once, which keeps the app usable even when macOS
/// hides the status item (crowded menu bar, notch).
private struct TrayLabel: View {
    let symbol: String
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        HStack(spacing: 3) {
            Image(systemName: symbol)
            Text("SSH")
        }
            .onAppear {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
                DispatchQueue.main.async { Self.centerOnPrimaryScreen() }
            }
    }

    /// A restored frame can land on a secondary display; start on the primary one.
    private static func centerOnPrimaryScreen() {
        guard let screen = NSScreen.screens.first,
              let win = NSApp.windows.first(where: { $0.title == "SSHTrust" && $0.canBecomeKey })
        else { return }
        let area = screen.visibleFrame
        win.setFrameOrigin(NSPoint(x: area.midX - win.frame.width / 2,
                                   y: area.midY - win.frame.height / 2))
    }
}
