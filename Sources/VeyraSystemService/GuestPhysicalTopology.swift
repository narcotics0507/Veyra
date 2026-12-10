import Foundation
import Darwin
import NetworkPolicy
import NetworkSystemNetworking
import CSystemTun

/// Root-observed physical egress, separate from imported policies and credentials.
struct GuestPhysicalTopology: Codable, Sendable {
    let schemaVersion: Int
    let interface: String
    let gatewayIPv4: String

    static func resolve() throws -> Self {
        try GuestAuthority.require()
        let result: Self
        if let explicit = try TrustedGuestPlan.load() {
            result = Self(schemaVersion: 1, interface: explicit.physicalInterface,
                          gatewayIPv4: explicit.physicalGatewayIPv4)
        } else {
            var route = veyratun_route_identity()
            guard veyratun_physical_default(AF_INET, &route) == 0, route.gateway_family == AF_INET else {
                throw ServiceFailure.backendProofUnavailable
            }
            var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
            guard if_indextoname(route.interface_index, &name) != nil else { throw ServiceFailure.backendProofUnavailable }
            result = Self(schemaVersion: 1,
                          interface: String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self),
                          gatewayIPv4: OwnedRoute.text(route.gateway))
        }
        try result.validate()
        let directory = try RootFiles.openDirectory(ServicePaths.base)
        defer { close(directory) }
        try RootFiles.replace(result, directory: directory, name: "physical-topology.json")
        return result
    }

    static func saved() throws -> Self? {
        try GuestAuthority.require()
        let directory = try RootFiles.openDirectory(ServicePaths.base)
        defer { close(directory) }
        guard let bytes = try RootFiles.readOptional(directory, "physical-topology.json", maximum: 2048) else { return nil }
        let result: Self = try StrictJSON.decode(bytes)
        try result.validate()
        return result
    }

    func plan(generationID: UUID, profile: NetworkProfile, proxies: [ProxyEndpoint]) -> TrustedGuestPlan {
        let resolverHosts = Set(profile.dnsPolicies.flatMap { $0.internalResolvers + $0.publicResolvers }
            .compactMap { value -> String? in
                if let literal = try? DNSLiteralAddress(validating: value) { return literal.value }
                guard let host = URLComponents(string: value)?.host else { return nil }
                return try? DNSLiteralAddress(validating: host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))).value
            }).sorted()
        return TrustedGuestPlan(schemaVersion: 1, labID: "VeyraLab-34qbp4i8", generationID: generationID,
            autoStart: false, profile: profile, proxies: proxies, physicalInterface: interface,
            physicalGatewayIPv4: gatewayIPv4, dnsUpstreams: resolverHosts)
    }

    private func validate() throws {
        guard schemaVersion == 1, (3...15).contains(interface.utf8.count), interface.hasPrefix("en"),
              interface.dropFirst(2).utf8.allSatisfy({ (48...57).contains($0) }),
              let index = UInt32(interface.dropFirst(2)), interface == "en\(index)",
              try DNSLiteralAddress(validating: gatewayIPv4).family == .ipv4 else {
            throw ServiceFailure.backendProofUnavailable
        }
        let octets = gatewayIPv4.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4, octets[0] > 0, octets[0] != 127, octets[0] < 224,
              !(octets[0] == 169 && octets[1] == 254),
              !(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)) else {
            throw ServiceFailure.backendProofUnavailable
        }
    }
}
