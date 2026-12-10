import Foundation
import Darwin
import CryptoKit
import MachO
import NetworkPolicy
import NetworkSystemAccess
import NetworkSystemNetworking

/// Administrative operator seam, NOT a wire message. Only this fixed root-owned file is read.
/// No raw engine text, executable, controller, config path, URL, or shell fields exist.
/// Deliberately credential-free until NetworkSystemAccess offers bounded ephemeral material.
struct TrustedGuestPlan: Codable, Sendable {
    let schemaVersion: Int
    let labID: String
    let generationID: UUID
    let autoStart: Bool
    let profile: NetworkProfile
    let proxies: [ProxyEndpoint]
    let physicalInterface: String
    let physicalGatewayIPv4: String
    let dnsUpstreams: [String]

    static func load() throws -> Self? {
        try GuestAuthority.require()
        let directory = try RootFiles.openDirectory(ServicePaths.base)
        defer { close(directory) }
        guard let data = try RootFiles.readOptional(directory, "guest-plan.json", maximum: 32_768) else { return nil }
        let plan: Self = try StrictJSON.decode(data)
        try plan.validate(); return plan
    }
    func validate() throws {
        guard schemaVersion == 1, labID == VeyraDNSLabAuthority.labID, !autoStart,
              (3...15).contains(physicalInterface.utf8.count), physicalInterface.hasPrefix("en"),
              !physicalInterface.dropFirst(2).isEmpty,
              physicalInterface.dropFirst(2).utf8.allSatisfy({ (48...57).contains($0) }),
              if_nametoindex(physicalInterface) != 0,
              profile.name.utf8.count <= 128, profile.rules.count <= 64,
              (1...8).contains(profile.dnsPolicies.count), proxies.count <= 16,
              Set(proxies.map(\.id)).count == proxies.count,
              (1...8).contains(dnsUpstreams.count), Set(dnsUpstreams).count == dnsUpstreams.count else { throw ServiceFailure.invalidInput }
        try Self.routableV4(physicalGatewayIPv4)
        for ip in dnsUpstreams { try Self.routableV4(ip) }
        // No endpoint name resolution through the intercepted resolver and no local controller cycles.
        for proxy in proxies {
            try Self.routableV4(proxy.host)
            guard [.socks5, .http].contains(proxy.kind), proxy.options == nil,
                  proxy.username.isEmpty, proxy.credentialReference == nil, proxy.obfsPasswordReference == nil,
                  proxy.sourceID == nil, proxy.sourceIdentity == nil,
                  proxy.name.utf8.count <= 128, (1...65535).contains(proxy.port) else { throw ServiceFailure.invalidInput }
        }
        let allowed = Set(dnsUpstreams)
        for policy in profile.dnsPolicies {
            guard policy.name.utf8.count <= 128, policy.domains.count <= 16,
                  (policy.internalResolvers + policy.publicResolvers).allSatisfy({ allowed.contains($0) }),
                  !(policy.internalResolvers + policy.publicResolvers).isEmpty else { throw ServiceFailure.invalidInput }
        }
        guard profile.defaultProxyGroup == nil else { throw ServiceFailure.invalidInput }
        for rule in profile.rules {
            guard rule.name.utf8.count <= 128, rule.match.value.utf8.count <= 253,
                  rule.match.kind != .application else { throw ServiceFailure.invalidInput }
        }
        _ = try ConfigurationCompiler.compile(profile: profile, proxies: proxies, listeners: Self.listeners)
    }
    static let listeners = EngineListenSettings.systemTunnel

    private static func routableV4(_ text: String) throws {
        let value = try DNSLiteralAddress(validating: text)
        guard value.family == .ipv4, value.value == text else { throw ServiceFailure.invalidInput }
        let octets = text.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4, octets[0] != 0, octets[0] != 127, octets[0] < 224,
              !(octets[0] == 169 && octets[1] == 254),
              !(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)) else { throw ServiceFailure.invalidInput }
    }
}

struct NoStoredCredentials: EngineCredentialProvider {
    func password(for reference: String) async throws -> String? { throw ServiceFailure.invalidInput }
}

struct InstalledManifest: Codable {
    let schemaVersion: Int
    let labID: String
    let sha256: [String: String]
    static let binaries = ["VeyraSystemService", "VeyraPFBackend", "veyra-engine-launcher", "mihomo", "coredns"]
    func validate() throws {
        guard schemaVersion == 1, labID == VeyraDNSLabAuthority.labID,
              Set(sha256.keys) == Set(Self.binaries), sha256.values.allSatisfy({ digest in
                  digest.utf8.count == 64 && digest.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
              }) else { throw ServiceFailure.invalidInput }
    }
    static func verify() throws -> Self {
        try GuestAuthority.require()
        let directory = try RootFiles.openDirectory(ServicePaths.install)
        defer { close(directory) }
        let manifest: Self = try StrictJSON.decode(RootFiles.read(directory, "installed-manifest.json", maximum: 4096))
        try manifest.validate()
        for name in binaries {
            let bytes = try RootFiles.read(directory, name, maximum: 256 * 1024 * 1024, mode: 0o755)
            guard digest(bytes) == manifest.sha256[name] else { throw ServiceFailure.digestMismatch }
        }
        _ = try GeneratedSystemDNSApproval.validate(
            RootFiles.read(directory, GeneratedSystemDNSApproval.provenanceName, maximum: 4096),
            manifestBinarySHA256: manifest.sha256["coredns"])
        // This also refuses a daemon accidentally started from its Forge build output.
        guard try runningImagePath() == ServicePaths.daemon else { throw ServiceFailure.installRequired }
        return manifest
    }
    static func verifyStagedSelf() throws {
        try GuestAuthority.requireRootVirtualMac()
        let path = ServicePaths.lab + "/staged"
        let directory = try RootFiles.openDirectory(path); defer { close(directory) }
        let manifest: Self = try StrictJSON.decode(RootFiles.read(directory, "installed-manifest.json", maximum: 4096))
        try manifest.validate()
        let bytes = try RootFiles.read(directory, "VeyraSystemService", maximum: 256 * 1024 * 1024, mode: 0o755)
        guard digest(bytes) == manifest.sha256["VeyraSystemService"],
              try runningImagePath() == path + "/VeyraSystemService" else { throw ServiceFailure.digestMismatch }
    }
    static func verifyPhysicalStaging() throws -> Self {
        try PhysicalHostEnrollment.validateHostAdministrator()
        let path = ServicePaths.lab + "/staged"
        guard try runningImagePath() == path + "/VeyraSystemService" else { throw ServiceFailure.installRequired }
        let directory = try RootFiles.openDirectory(path); defer { close(directory) }
        try RootFiles.directory(directory, mode: 0o700, gid: 0)
        let manifest: Self = try StrictJSON.decode(RootFiles.read(directory, "installed-manifest.json", maximum: 4096))
        try manifest.validate()
        for name in binaries {
            let bytes = try RootFiles.read(directory, name, maximum: 256 * 1024 * 1024, mode: 0o755)
            guard digest(bytes) == manifest.sha256[name] else { throw ServiceFailure.digestMismatch }
        }
        _ = try GeneratedSystemDNSApproval.validate(
            RootFiles.read(directory, GeneratedSystemDNSApproval.provenanceName, maximum: 4096),
            manifestBinarySHA256: manifest.sha256["coredns"])
        return manifest
    }

    private static func runningImagePath() throws -> String {
        var imagePath = [CChar](repeating: 0, count: 4096), imageSize: UInt32 = 4096
        guard _NSGetExecutablePath(&imagePath, &imageSize) == 0,
              let executable = String(bytes: imagePath.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, encoding: .utf8) else { throw ServiceFailure.installRequired }
        // argv[0] is caller-selectable and is never executable identity proof.
        return URL(fileURLWithPath: executable).standardizedFileURL.path
    }
    static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
}

/// A small predecoder enforces depth, duplicate decoded keys, scalar and collection bounds.
/// Then a typed round trip rejects unknown fields, including nested policy fields.
enum StrictJSON {
    static func decode<T: Codable>(_ data: Data) throws -> T {
        guard !data.isEmpty, data.count <= 1_048_576 else { throw ServiceFailure.invalidInput }
        var parser = Shape(bytes: Array(data)); try parser.value(0); parser.space()
        guard parser.index == parser.bytes.count else { throw ServiceFailure.invalidInput }
        let value = try JSONDecoder().decode(T.self, from: data)
        let original = try JSONSerialization.jsonObject(with: data) as? NSDictionary
        let encoded = try JSONEncoder().encode(value)
        let roundTrip = try JSONSerialization.jsonObject(with: encoded) as? NSDictionary
        guard let original, let roundTrip, original.isEqual(roundTrip) else { throw ServiceFailure.invalidInput }
        return value
    }
    /// Telemetry is a fixed core response, not root policy input. Bound allocations/recursion/duplicates
    /// BEFORE Foundation, while allowing its documented connection array of at most one thousand rows.
    static func controllerObject(_ data: Data) throws -> [String: Any] {
        guard !data.isEmpty, data.count <= 2 * 1024 * 1024 else { throw ServiceFailure.controllerUnavailable }
        var parser = Shape(bytes: Array(data), maximumArray: 1000, maximumNodes: 80_000, maximumString: 8192)
        try parser.value(0); parser.space()
        guard parser.index == parser.bytes.count,
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw ServiceFailure.controllerUnavailable }
        return object
    }
    private struct Shape {
        let bytes: [UInt8]
        let maximumArray: Int
        let maximumNodes: Int
        let maximumString: Int
        init(bytes: [UInt8], maximumArray: Int = 256, maximumNodes: Int = 8192, maximumString: Int = 4096) {
            self.bytes = bytes; self.maximumArray = maximumArray; self.maximumNodes = maximumNodes; self.maximumString = maximumString
        }
        var index = 0
        var nodes = 0
        mutating func space() { while index < bytes.count, [UInt8(9), 10, 13, 32].contains(bytes[index]) { index += 1 } }
        mutating func take(_ byte: UInt8) -> Bool { space(); if index < bytes.count, bytes[index] == byte { index += 1; return true }; return false }
        mutating func string() throws -> String {
            space(); let start = index
            guard take(34) else { throw ServiceFailure.invalidInput }
            var escaped = false
            while index < bytes.count {
                let byte = bytes[index]; index += 1
                guard index - start <= maximumString else { throw ServiceFailure.invalidInput }
                if !escaped, byte == 34 { return try JSONDecoder().decode(String.self, from: Data(bytes[start..<index])) }
                if !escaped, byte == 92 { escaped = true } else { escaped = false }
            }
            throw ServiceFailure.invalidInput
        }
        mutating func value(_ depth: Int) throws {
            nodes += 1; space()
            guard depth <= 16, nodes <= maximumNodes, index < bytes.count else { throw ServiceFailure.invalidInput }
            switch bytes[index] {
            case 123:
                index += 1; var keys = Set<String>()
                if take(125) { return }
                repeat {
                    let key = try string()
                    guard keys.count < 64, keys.insert(key).inserted, take(58) else { throw ServiceFailure.invalidInput }
                    try value(depth + 1)
                    if take(125) { return }; guard take(44) else { throw ServiceFailure.invalidInput }
                } while true
            case 91:
                index += 1; var count = 0
                if take(93) { return }
                repeat {
                    count += 1; guard count <= maximumArray else { throw ServiceFailure.invalidInput }
                    try value(depth + 1)
                    if take(93) { return }; guard take(44) else { throw ServiceFailure.invalidInput }
                } while true
            case 34: _ = try string()
            default:
                let start = index
                while index < bytes.count, ![UInt8(9), 10, 13, 32, 44, 93, 125].contains(bytes[index]) { index += 1 }
                guard index > start, index - start <= 32 else { throw ServiceFailure.invalidInput }
            }
        }
    }
}
