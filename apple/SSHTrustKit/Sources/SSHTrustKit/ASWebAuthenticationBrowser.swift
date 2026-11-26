#if canImport(AuthenticationServices) && (os(iOS) || os(macOS))
import AuthenticationServices
import Foundation

/// Cài đặt `BrowserAuthenticating` bằng `ASWebAuthenticationSession` (trình duyệt hệ thống, không WebView nhúng).
/// App cung cấp cửa sổ neo qua `anchor`.
@MainActor
public final class ASWebAuthenticationBrowser: NSObject, BrowserAuthenticating, ASWebAuthenticationPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private let ephemeral: Bool
    private var session: ASWebAuthenticationSession?

    public init(ephemeral: Bool = false, anchor: @escaping @MainActor () -> ASPresentationAnchor) {
        self.anchor = anchor
        self.ephemeral = ephemeral
    }

    public nonisolated func authenticate(url: URL, callbackScheme: String) async throws -> URL {
        try await withCheckedThrowingContinuation { cont in
            Task { @MainActor in
                let s = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { cb, err in
                    if let cb { cont.resume(returning: cb) }
                    else if let e = err as? ASWebAuthenticationSessionError, e.code == .canceledLogin {
                        cont.resume(throwing: OIDCError.cancelled)
                    } else {
                        cont.resume(throwing: err ?? OIDCError.cancelled)
                    }
                }
                s.presentationContextProvider = self
                s.prefersEphemeralWebBrowserSession = self.ephemeral
                self.session = s
                if !s.start() { cont.resume(throwing: OIDCError.invalidResponse("không mở được phiên đăng nhập")) }
            }
        }
    }

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { anchor() }
}
#endif
