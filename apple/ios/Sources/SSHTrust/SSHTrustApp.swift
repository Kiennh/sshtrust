import AuthenticationServices
import SSHTrustiOSCore
import SSHTrustKit
import SwiftUI
import UIKit

@main
struct SSHTrustApp: App {
    @StateObject private var model: AppModel

    init() {
        let browser = ASWebAuthenticationBrowser(anchor: {
            let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
            return scene?.windows.first(where: { $0.isKeyWindow }) ?? ASPresentationAnchor()
        })
        let v = UIDevice.current.systemVersion
        let profile = DeviceProfile(defaultName: UIDevice.current.name, osVersion: "iOS \(v)")
        let m = AppModel(profile: profile, makeBackend: { try LiveBackend(settings: $0, profile: profile, browser: browser) })
        _model = StateObject(wrappedValue: m)
        Task { @MainActor in await m.start() }
    }

    var body: some Scene {
        WindowGroup { RootView(model: model) }
    }
}
