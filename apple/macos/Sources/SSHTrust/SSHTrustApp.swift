import AppKit
import AuthenticationServices
import SSHTrustKit
import SSHTrustMacCore
import SwiftUI

@main
struct SSHTrustApp: App {
    @StateObject private var model: AppModel

    init() {
        // Chế độ nhẹ: app chỉ là giao diện của CLI `sshtrust` (Go). Cấu hình, khóa, đăng nhập, chứng chỉ nằm ở
        // ~/.sshtrust và Keychain/Secure Enclave của CLI, dùng chung với dòng lệnh (một máy = một thiết bị ở CA).
        let dir = StateDir.cliShared()
        let config = ConfigFile(dir: dir.url)
        let defaults = UserDefaults.standard
        let m = AppModel(
            makeBackend: { settings in
                guard let bin = CLILocator.find() else {
                    throw ConnectError(message: "Không tìm thấy binary sshtrust. Dựng lại app bằng apple/macos/build-app.sh (đã gói sshtrust), hoặc cài sshtrust vào /usr/local/bin, hoặc đặt SSHTRUST_BIN.")
                }
                return CLIBackend(settings: settings, runner: ProcessCLIRunner(executable: bin), config: config)
            },
            dir: dir, launcher: TerminalAppLauncher(), agent: nil,
            defaults: defaults, settingsIO: .shared(file: config, defaults: defaults))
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
