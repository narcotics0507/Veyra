import Foundation

public enum NetworkAccessMode: String, Codable, CaseIterable, Sendable {
    case localProxy
    case systemTunnel
}

/// Saved intent is not evidence that a privileged service has installed or enforced protection.
public struct SystemAccessSettings: Codable, Equatable, Sendable {
    public var mode: NetworkAccessMode
    public var protection: NetworkProtectionScope
    public var mtu: Int

    public init(mode: NetworkAccessMode = .systemTunnel,
                protection: NetworkProtectionScope = .globalWhileArmed,
                mtu: Int = 1500) {
        self.mode = mode
        self.protection = protection
        self.mtu = mtu
    }

    /// Existing workspaces must never acquire system privileges merely by being decoded.
    public static let legacyLocal = SystemAccessSettings(mode: .localProxy, protection: .disabled)

    public func validate() throws {
        guard (1280...1500).contains(mtu),
              mode != .systemTunnel || protection == .globalWhileArmed,
              mode != .localProxy || protection == .disabled else {
            throw SystemAccessSettingsError.invalidCombination
        }
    }
}

public enum NetworkProtectionScope: String, Codable, CaseIterable, Sendable {
    case disabled
    case globalWhileArmed
}

public enum SystemAccessSettingsError: Error, Equatable, Sendable {
    case invalidCombination
}
