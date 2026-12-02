import Foundation
import Security

/// Kho byte đơn giản theo (service, account). Tách ra để test không cần Keychain thật.
public protocol SecretStorage: Sendable {
    func read(service: String, account: String) throws -> Data?
    func write(_ data: Data, service: String, account: String) throws
    func delete(service: String, account: String) throws
}

public struct KeychainError: Error, CustomStringConvertible, Equatable {
    public let status: OSStatus
    public var description: String { SSHTrustLocalization.text("keychain.error", Int32(status)) }
}

/// Keychain thật (kSecClassGenericPassword). Dữ liệu chỉ dùng được sau lần mở khóa đầu và
/// không đồng bộ iCloud / không sang thiết bị khác.
public struct KeychainStorage: SecretStorage {
    public init() {}

    private func query(_ service: String, _ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    public func read(service: String, account: String) throws -> Data? {
        var q = query(service, account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return nil }
        guard st == errSecSuccess else { throw KeychainError(status: st) }
        return out as? Data
    }

    public func write(_ data: Data, service: String, account: String) throws {
        let q = query(service, account)
        let st = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if st == errSecSuccess { return }
        guard st == errSecItemNotFound else { throw KeychainError(status: st) }
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let st2 = SecItemAdd(add as CFDictionary, nil)
        guard st2 == errSecSuccess else { throw KeychainError(status: st2) }
    }

    public func delete(service: String, account: String) throws {
        let st = SecItemDelete(query(service, account) as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw KeychainError(status: st) }
    }
}

/// Bản trong bộ nhớ, dùng cho test.
public final class InMemoryStorage: SecretStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    public init() {}

    public func read(service: String, account: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        return items[service + "\u{0}" + account]
    }
    public func write(_ data: Data, service: String, account: String) throws {
        lock.lock(); defer { lock.unlock() }
        items[service + "\u{0}" + account] = data
    }
    public func delete(service: String, account: String) throws {
        lock.lock(); defer { lock.unlock() }
        items[service + "\u{0}" + account] = nil
    }
}
