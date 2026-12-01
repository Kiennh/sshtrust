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
                // Phiên trước (vd cửa sổ đăng xuất bị bỏ lại do quá giờ) còn sống thì `start()` của phiên mới trả false.
                self.session?.cancel()
                self.session = nil
                let s = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { [weak self] cb, err in
                    Task { @MainActor in self?.session = nil }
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
                // Khi `start()` thất bại, handler không bao giờ được gọi: resume ở đây là duy nhất.
                if !s.start() {
                    self.session = nil
                    cont.resume(throwing: OIDCError.invalidResponse("không mở được phiên đăng nhập (đóng cửa sổ đăng nhập đang mở rồi thử lại)"))
                }
            }
        }
    }

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { anchor() }
}
#endif
