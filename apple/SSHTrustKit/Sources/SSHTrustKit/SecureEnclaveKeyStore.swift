import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Điều kiện mở khóa Secure Enclave mỗi lần ký.
///
/// Mặc định `.biometryCurrentSet`: đúng bất biến "yêu cầu sinh trắc học khi ký", và khóa bị vô hiệu
/// khi tập vân tay/khuôn mặt thay đổi (kẻ có passcode thêm vân tay của mình thì không dùng được khóa cũ).
/// Đổi lại: người dùng reset Face ID/Touch ID thì khóa mất, phải "Quên thiết bị" rồi enroll lại, và máy
/// chưa đăng ký sinh trắc học không tạo được khóa. `.userPresence` (sinh trắc học hoặc passcode) dễ
/// dùng hơn và không bị vô hiệu khi đổi sinh trắc học; `.none` chỉ để test.
public enum SecureEnclaveAccessPolicy: String, Sendable, Equatable {
    case biometryCurrentSet
    case userPresence
    #if DEBUG
    /// Không đòi xác thực. Chỉ tồn tại trong bản DEBUG (test); bản release không có case này nên không
    /// có đường nào bật được.
    case none
    #endif

    var flags: SecAccessControlCreateFlags {
        switch self {
        case .biometryCurrentSet: return [.privateKeyUsage, .biometryCurrentSet]
        case .userPresence: return [.privateKeyUsage, .userPresence]
        #if DEBUG
        case .none: return [.privateKeyUsage]
        #endif
        }
    }

    var accessible: CFString {
        // Các chế độ có xác thực yêu cầu máy đã đặt passcode; xóa passcode thì khóa bị xóa.
        #if DEBUG
        if self == .none { return kSecAttrAccessibleWhenUnlockedThisDeviceOnly }
        #endif
        return kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
    }

    /// Chọn chính sách theo việc máy có sinh trắc học hay không: Touch ID/Face ID sẵn sàng thì
    /// `.biometryCurrentSet`, ngược lại `.userPresence` (mật khẩu đăng nhập). Hàm thuần để test.
    public static func preferred(biometryAvailable: Bool) -> SecureEnclaveAccessPolicy {
        biometryAvailable ? .biometryCurrentSet : .userPresence
    }

    /// Mặc định cho macOS: hỏi `LAContext` xem sinh trắc học có dùng được không. Mac không có Touch ID
    /// (hoặc đang đóng nắp, chưa đăng ký vân tay) rơi về `.userPresence`. Mặc định của iOS KHÔNG đổi:
    /// `SecureEnclaveKeyStore.init` vẫn mặc định `.biometryCurrentSet`.
    public static func macOSDefault() -> SecureEnclaveAccessPolicy {
        var err: NSError?
        let ok = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
        return preferred(biometryAvailable: ok)
    }

    func makeAccessControl() throws -> SecAccessControl {
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, accessible, flags, &err) else {
            let e = err?.takeRetainedValue()
            throw SecureEnclaveError.creationFailed(e.map { "\($0)" } ?? "SecAccessControl")
        }
        return ac
    }
}

/// Lỗi Secure Enclave, thông điệp tiếng Việt để hiển thị trực tiếp.
public enum SecureEnclaveError: Error, LocalizedError, Equatable {
    case unavailable
    case userCancelled
    case authenticationFailed
    case biometryUnavailable
    case missingEntitlement
    case keyInvalidated
    case creationFailed(String)
    case keychain(Int32)
    case storage(String)
    case other(String)
    /// The key is not one this package made (a `SigningKey` from another implementation). Its own case, so that
    /// building the error does not load the localized catalog (the helper must not need the resource bundle).
    case foreignKey

    public var errorDescription: String? {
        switch self {
        case .unavailable:
            return SSHTrustLocalization.text("error.secure_enclave.unavailable")
        case .userCancelled:
            return SSHTrustLocalization.text("error.secure_enclave.user_cancelled")
        case .authenticationFailed:
            return SSHTrustLocalization.text("error.secure_enclave.authentication_failed")
        case .biometryUnavailable:
            return SSHTrustLocalization.text("error.secure_enclave.biometry_unavailable")
        case .missingEntitlement:
            return SSHTrustLocalization.text("error.secure_enclave.missing_entitlement")
        case .keyInvalidated:
            return SSHTrustLocalization.text("error.secure_enclave.key_invalidated")
        case .creationFailed(let detail):
            return SSHTrustLocalization.text("error.secure_enclave.creation_failed", SSHTrustLocalization.value(detail))
        case .keychain(let status):
            return SSHTrustLocalization.text("error.secure_enclave.keychain", status)
        case .storage(let detail):
            return SSHTrustLocalization.text("error.secure_enclave.storage", SSHTrustLocalization.value(detail))
        case .other(let detail):
            return SSHTrustLocalization.text("error.secure_enclave.other", SSHTrustLocalization.value(detail))
        case .foreignKey:
            return SSHTrustLocalization.text("se.foreign_key")
        }
    }

    /// Phân loại theo (domain, code). Mã LocalAuthentication: -1 auth failed, -2 user cancel, -3 user fallback,
    /// -4 system cancel, -5 passcode not set, -6 biometry not available, -7 not enrolled, -8 lockout, -9 app cancel.
    /// Mã Security: -128 errSecUserCanceled, -25293 errSecAuthFailed, -34018 errSecMissingEntitlement.
    /// Chưa kiểm chứng trên thiết bị thật: các mã này lấy từ tài liệu Apple.
    public static func classify(domain: String, code: Int) -> SecureEnclaveError? {
        if domain == "com.apple.LocalAuthentication" {
            switch code {
            case -2, -3, -4, -9: return .userCancelled
            case -1: return .authenticationFailed
            case -5, -6, -7, -8: return .biometryUnavailable
            default: return nil
            }
        }
        switch code {
        case -128: return .userCancelled
        case -25293: return .authenticationFailed
        case -34018: return .missingEntitlement
        case -25308: return .biometryUnavailable // errSecInteractionNotAllowed
        default: return nil
        }
    }

    static func map(_ error: Error) -> SecureEnclaveError {
        if let e = error as? SecureEnclaveError { return e }
        if case CryptoKitError.underlyingCoreCryptoError(let status) = error,
           let c = classify(domain: NSOSStatusErrorDomain, code: Int(status)) { return c }
        let ns = error as NSError
        if let c = classify(domain: ns.domain, code: ns.code) { return c }
        return .other("\(ns.domain) \(ns.code)")
    }
}

/// Khóa P-256 nằm trong Secure Enclave. Khóa riêng không xuất được; chỉ `dataRepresentation` (blob mờ,
/// chỉ dùng lại được trên đúng thiết bị này) được lưu.
public struct SecureEnclaveSigningKey: UserSigningKey, @unchecked Sendable {
    let privateKey: SecureEnclave.P256.Signing.PrivateKey
    public var publicKey: SSHPublicKey { SSHPublicKey(privateKey.publicKey) }

    init(privateKey: SecureEnclave.P256.Signing.PrivateKey) { self.privateKey = privateKey }

    /// Ký SHA-256 của `message`. `signature(for:)` chặn luồng cho tới khi người dùng xác thực,
    /// nên chạy trên hàng đợi nền để không đứng luồng chính. Trả r||s (64 byte), giống khóa phần mềm.
    public func sign(_ message: Data) async throws -> Data {
        let key = privateKey
        return try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do { c.resume(returning: try key.signature(for: message).rawRepresentation) }
                catch { c.resume(throwing: SecureEnclaveError.map(error)) }
            }
        }
    }

    /// Khóa trong chip không xuất được: luôn nil (xem contract `UserSigningKey`).
    public func exportOpenSSHPrivateKey(comment: String) throws -> String? { nil }
}

/// Kho khóa Secure Enclave (`key_protection=secure_enclave`). Không cần entitlement hay Apple Developer
/// trả phí; không chạy trên Simulator (`SecureEnclave.isAvailable == false`).
public final class SecureEnclaveKeyStore: KeyStore, @unchecked Sendable {
    public static let defaultService = "vn.evgcorp.sshtrust.se-keys"
    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    private let storage: SecretStorage
    private let service: String
    private let policy: SecureEnclaveAccessPolicy
    private let reasons: AuthenticationReasons
    private let lock = NSLock()

    public var protection: KeyProtection { .secureEnclave }

    /// Lời giải thích hiện trong hộp Touch ID/mật khẩu mỗi lần ký (`LAContext.localizedReason`), tách theo vai trò.
    /// nil = để hệ thống dùng chuỗi mặc định.
    public struct AuthenticationReasons: Sendable, Equatable {
        public var device: String?
        public var user: String?
        public init(device: String? = nil, user: String? = nil) { self.device = device; self.user = user }
    }

    public init(storage: SecretStorage = KeychainStorage(), service: String = defaultService,
                accessPolicy: SecureEnclaveAccessPolicy = .biometryCurrentSet,
                authenticationReasons: AuthenticationReasons = AuthenticationReasons()) {
        self.storage = storage; self.service = service; self.policy = accessPolicy; self.reasons = authenticationReasons
    }

    public func deviceKey() throws -> any SigningKey { try loadOrCreate("device_se", reason: reasons.device) }
    /// Khóa SSH được chứng nhận CHÍNH LÀ khóa thiết bị (`device_se`): CA chỉ ưu đãi phần cứng cho chứng chỉ trên
    /// đúng khóa thiết bị (`policy.HardwareBackedKey`, docs/vi/dev/keys.md mục 2.1 và 3). Không còn khóa `id_se` riêng;
    /// blob `id_se` của bản cũ chỉ bị xóa ở `deleteAll()`. Khác `deviceKey()` ở lời giải thích hộp xác thực
    /// (`reasons.user`, dùng khi ssh đăng nhập). Xuất PEM luôn nil. Khóa này ký hai miền thông điệp khác hẳn nhau
    /// (PoP và userauth); bên gọi ký (helper, agent) chịu trách nhiệm chỉ ký đúng miền.
    public func userKey() throws -> any UserSigningKey { try loadOrCreate("device_se", reason: reasons.user) }

    /// Chưa có chứng thực phần cứng: App Attest/DeviceCheck cần tài khoản Apple Developer trả phí
    /// (capability), không dùng được với Personal Team. Trả nil nên CA ghi `attested=false`; xem
    /// `policy.require_attestation` (`enforce` sẽ từ chối thiết bị này). Thêm App Attest khi có tài khoản trả phí.
    public func attestation(for deviceKey: any SigningKey) async throws -> Data? { nil }

    public func deleteAll() throws {
        lock.lock(); defer { lock.unlock() }
        try storage.delete(service: service, account: "device_se")
        try storage.delete(service: service, account: "id_se") // khóa người dùng riêng của bản cũ, nếu còn
    }

    private func loadOrCreate(_ account: String, reason: String?) throws -> SecureEnclaveSigningKey {
        lock.lock(); defer { lock.unlock() }
        if let blob = try readBlob(account) {
            // Không tự sinh khóa mới khi blob hỏng: đổi khóa thiết bị sẽ làm lệch định danh đã enroll.
            do {
                var ctx: LAContext?
                if let reason { ctx = LAContext(); ctx?.localizedReason = reason }
                return SecureEnclaveSigningKey(privateKey: try SecureEnclave.P256.Signing.PrivateKey(
                    dataRepresentation: blob, authenticationContext: ctx))
            }
            catch { throw SecureEnclaveError.keyInvalidated }
        }
        guard SecureEnclave.isAvailable else { throw SecureEnclaveError.unavailable }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: true,
                                                            accessControl: try policy.makeAccessControl())
        } catch let e as SecureEnclaveError { throw e }
        catch {
            let m = SecureEnclaveError.map(error)
            if case .other = m { throw SecureEnclaveError.creationFailed(String(describing: error)) }
            throw m
        }
        do { try storage.write(key.dataRepresentation, service: service, account: account) }
        catch let e as KeychainError { throw SecureEnclaveError.keychain(e.status) }
        catch let e as FileStorageError { throw e }
        catch { throw SecureEnclaveError.storage(error.localizedDescription) }
        return SecureEnclaveSigningKey(privateKey: key)
    }

    private func readBlob(_ account: String) throws -> Data? {
        do { return try storage.read(service: service, account: account) }
        catch let e as KeychainError { throw SecureEnclaveError.keychain(e.status) }
        catch let e as FileStorageError { throw e }
        catch { throw SecureEnclaveError.storage(error.localizedDescription) }
    }
}
