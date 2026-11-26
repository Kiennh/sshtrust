import CryptoKit
import Foundation

/// Khóa P-256 phần mềm lưu trong Keychain (`key_protection=software`).
/// CA giới hạn TTL và principal cho khóa mềm (policy.software_key_*); server prod không cấp.
public final class SoftwareKeychainKeyStore: KeyStore, @unchecked Sendable {
    public static let defaultService = "vn.evgcorp.sshtrust.keys"
    private let storage: SecretStorage
    private let service: String
    private let lock = NSLock()

    public var protection: KeyProtection { .software }

    public init(storage: SecretStorage = KeychainStorage(), service: String = defaultService) {
        self.storage = storage
        self.service = service
    }

    public func deviceKey() throws -> any SigningKey { try loadOrCreate("device_ecdsa") }
    public func userKey() throws -> any UserSigningKey { try loadOrCreate("id_ecdsa") }

    public func deleteAll() throws {
        lock.lock(); defer { lock.unlock() }
        try storage.delete(service: service, account: "device_ecdsa")
        try storage.delete(service: service, account: "id_ecdsa")
    }

    private func loadOrCreate(_ account: String) throws -> SoftwareSigningKey {
        lock.lock(); defer { lock.unlock() }
        if let raw = try storage.read(service: service, account: account) {
            return SoftwareSigningKey(privateKey: try P256.Signing.PrivateKey(rawRepresentation: raw))
        }
        let k = P256.Signing.PrivateKey()
        try storage.write(k.rawRepresentation, service: service, account: account)
        return SoftwareSigningKey(privateKey: k)
    }
}
