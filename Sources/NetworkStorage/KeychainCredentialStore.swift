import Foundation
import Security
import LocalAuthentication

public enum KeychainCredentialStoreError: Error, LocalizedError, Equatable, Sendable {
    case invalidReference
    case invalidPasswordData
    case operationFailed(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .invalidReference:
            return "凭据引用不能为空，且长度不能超过 1024 字节。"
        case .invalidPasswordData:
            return "钥匙串中的密码不是有效的 UTF-8 文本。"
        case .operationFailed(let status):
            return "无法访问本机钥匙串（系统错误 \(status)）。"
        }
    }
}

/// Injectable device-local secret storage. Tests and previews should use an in-memory vault.
public protocol CredentialVault: Sendable {
    func password(for reference: String) throws -> String?
    func setPassword(_ password: String, for reference: String) throws
    func removePassword(for reference: String) throws
}

/// Device-local generic passwords. This store neither uses Internet-password items nor iCloud sync.
public struct KeychainCredentialStore: CredentialVault {
    private static let service = "org.networkclient.credentials"
    private let allowsInteraction: Bool

    public init(allowsInteraction: Bool = true) { self.allowsInteraction = allowsInteraction }

    public func setPassword(_ password: String, for reference: String) throws {
        let query = try Self.query(for: reference)
        let changes: [String: Any] = [
            kSecValueData as String: Data(password.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        var item = query
        item.merge(changes) { _, new in new }
        let status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let updateStatus = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
            guard updateStatus == errSecSuccess else { throw KeychainCredentialStoreError.operationFailed(updateStatus) }
        } else if status != errSecSuccess {
            throw KeychainCredentialStoreError.operationFailed(status)
        }
    }

    public func password(for reference: String) throws -> String? {
        var query = try Self.query(for: reference)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if !allowsInteraction {
            let context = LAContext()
            context.interactionNotAllowed = true
            query[kSecUseAuthenticationContext as String] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound || (!allowsInteraction && status == errSecInteractionNotAllowed) { return nil }
        guard status == errSecSuccess else { throw KeychainCredentialStoreError.operationFailed(status) }
        guard let data = result as? Data, let password = String(data: data, encoding: .utf8) else {
            throw KeychainCredentialStoreError.invalidPasswordData
        }
        return password
    }

    public func removePassword(for reference: String) throws {
        let query = try Self.query(for: reference)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainCredentialStoreError.operationFailed(status)
        }
    }

    private static func query(for reference: String) throws -> [String: Any] {
        guard !reference.isEmpty, reference.utf8.count <= 1_024, !reference.contains("\0") else {
            throw KeychainCredentialStoreError.invalidReference
        }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: reference,
            kSecAttrSynchronizable as String: false
        ]
    }
}
