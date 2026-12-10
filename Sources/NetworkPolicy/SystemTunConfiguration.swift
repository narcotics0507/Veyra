import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Separate from local-proxy compilation. The privileged controller owns utun
/// creation, addresses, explicit routes, PF and DNS. The core receives only FD 3
/// and runs as a dedicated non-login UID. Rendering does not perform any I/O.
public struct SystemTunConfiguration: Codable, Sendable, Equatable {
    public enum ValidationError: Error, Equatable, Sendable {
        case invalidInterfaceName
        case invalidDescriptor
        case invalidMTU
        case invalidIPv4Address
        case invalidIPv6Address
    }

    public let interfaceName: String
    public let fileDescriptor: Int32
    public let mtu: UInt32
    public let ipv4Address: String
    public let ipv6Address: String?

    public init(
        interfaceName: String,
        fileDescriptor: Int32 = 3,
        mtu: UInt32 = 1500,
        ipv4Address: String = "198.18.0.1/30",
        ipv6Address: String? = nil
    ) {
        self.interfaceName = interfaceName
        self.fileDescriptor = fileDescriptor
        self.mtu = mtu
        self.ipv4Address = ipv4Address
        self.ipv6Address = ipv6Address
    }

    public func validate() throws {
        let suffix = interfaceName.dropFirst(4)
        guard interfaceName.hasPrefix("utun"), !suffix.isEmpty,
              interfaceName.utf8.count < 16,
              suffix.utf8.allSatisfy({ (48...57).contains($0) }),
              UInt32(suffix) != nil else {
            throw ValidationError.invalidInterfaceName
        }
        guard fileDescriptor == 3 else { throw ValidationError.invalidDescriptor }
        guard (1280...9000).contains(mtu) else { throw ValidationError.invalidMTU }
        guard Self.isPrefix(ipv4Address, family: AF_INET, maximumPrefix: 30) else {
            throw ValidationError.invalidIPv4Address
        }
        if let ipv6Address,
           !Self.isPrefix(ipv6Address, family: AF_INET6, maximumPrefix: 126) {
            throw ValidationError.invalidIPv6Address
        }
    }

    /// Merge this object only as the `tun` member of a separately generated,
    /// root-approved Mihomo JSON configuration. Never ingest user YAML here.
    /// A supplied descriptor bypasses sing-tun's address/route/DNS setup.
    /// Missing IPv6 is NOT a leak policy: the root controller must block it.
    public func mihomoTunObject() throws -> [String: Any] {
        try validate()
        var object: [String: Any] = [
            "enable": true,
            "device": interfaceName,
            "file-descriptor": Int(fileDescriptor),
            "stack": "gvisor",
            "mtu": Int(mtu),
            "inet4-address": [ipv4Address],
            "inet6-address": [String](),
            "auto-route": false,
            "auto-redirect": false,
            "auto-detect-interface": false,
            "dns-mode": "disabled",
            "dns-hijack": ["any:53", "tcp://any:53"],
            "recvmsgx": false,
            "sendmsgx": false,
        ]
        if let ipv6Address { object["inet6-address"] = [ipv6Address] }
        return object
    }

    /// Deterministic, Sendable value-only YAML lines for the trusted compiler.
    /// Values are JSON-quoted (also valid YAML) rather than interpolated raw.
    public func mihomoYAMLLines() throws -> [String] {
        try validate()
        func quoted(_ value: String) -> String {
            // Validation limits every value here to literal interface/IP text.
            "\"" + value + "\""
        }
        let lines = [
            "tun:",
            "  enable: true",
            "  device: \(quoted(interfaceName))",
            "  file-descriptor: 3",
            "  stack: gvisor",
            "  mtu: \(mtu)",
            "  inet4-address: [\(quoted(ipv4Address))]",
            "  inet6-address: \(ipv6Address.map { "[" + quoted($0) + "]" } ?? "[]")",
            "  auto-route: false",
            "  auto-redirect: false",
            "  auto-detect-interface: false",
            "  dns-mode: disabled",
            "  dns-hijack:",
            "    - \"any:53\"",
            "    - \"tcp://any:53\"",
            "  recvmsgx: false",
            "  sendmsgx: false",
        ]
        return lines
    }

    private static func isPrefix(_ value: String, family: Int32, maximumPrefix: Int) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
              let bits = Int(parts[1]), (1...maximumPrefix).contains(bits),
              !parts[0].contains("%"), !parts[0].contains("\0") else { return false }
        var storage = in6_addr()
        return String(parts[0]).withCString { inet_pton(family, $0, &storage) == 1 }
    }
}
