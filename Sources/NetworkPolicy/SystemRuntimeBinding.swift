import Foundation

/// Constructed by the privileged service after independently selecting its physical egress.
/// This value is not an IPC operation and grants no operating-system authority.
public struct SystemRuntimeBinding: Sendable, Equatable {
    public static let controllerSocketPath = "/Library/Application Support/NetworkClientSystem/control/core.sock"

    public let tunnel: SystemTunConfiguration
    public let physicalInterface: String
    let tunnelYAML: [String]

    public init(tunnel: SystemTunConfiguration, physicalInterface: String) throws {
        try tunnel.validate()
        guard (1280...1500).contains(tunnel.mtu) else {
            throw SystemAccessSettingsError.invalidCombination
        }
        let bytes = Array(physicalInterface.utf8)
        guard (3...15).contains(bytes.count),
              physicalInterface.hasPrefix("en"),
              bytes.dropFirst(2).allSatisfy({ (48...57).contains($0) }),
              UInt32(physicalInterface.dropFirst(2)) != nil else {
            throw SystemAccessSettingsError.invalidCombination
        }
        self.tunnel = tunnel
        self.physicalInterface = physicalInterface
        self.tunnelYAML = try tunnel.mihomoYAMLLines()
    }
}
