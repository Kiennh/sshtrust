import AuthenticationServices
import SSHTrustiOSCore
import SSHTrustKit
import SwiftUI
import UIKit

/// Chặn bàn phím bên thứ ba trong toàn app: nó thấy được mọi phím gõ (cả trong terminal và khi đăng nhập). Chỉ chặn
/// extension point `keyboard`; các extension khác giữ mặc định của hệ thống.
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier) -> Bool {
        extensionPointIdentifier != .keyboard
    }
}

@main
struct SSHTrustApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model: AppModel
    @StateObject private var external = ExternalStore()
    @StateObject private var history = CommandHistoryStore()
    @StateObject private var shortcuts = ShortcutStore()

    init() {
        let browser = ASWebAuthenticationBrowser(anchor: {
            let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
            return scene?.windows.first(where: { $0.isKeyWindow }) ?? ASPresentationAnchor()
        })
        let v = UIDevice.current.systemVersion
        let profile = DeviceProfile(defaultName: UIDevice.current.name, osVersion: "iOS \(v)")
        let m = AppModel(profile: profile, makeBackend: { try LiveBackend(settings: $0, client: $1, profile: profile, browser: browser) })
        _model = StateObject(wrappedValue: m)
        Task { @MainActor in await m.start() }
    }

    var body: some Scene {
        WindowGroup { RootView(model: model, external: external, history: history, shortcuts: shortcuts) }
    }
}
