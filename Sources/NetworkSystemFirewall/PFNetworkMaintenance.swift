import Foundation
import Darwin

public struct PFPhysicalInterface: Hashable, Codable, Sendable {
    public let rawValue: String
    public init(rawValue: String) throws {
        guard rawValue.hasPrefix("en"), let index = UInt16(rawValue.dropFirst(2)), rawValue == "en\(index)" else {
            throw PFError.invalidPolicy("maintenance requires a canonical root-discovered physical enN interface")
        }
        self.rawValue = rawValue
    }
    public init(from decoder: any Decoder) throws {
        try self.init(rawValue: decoder.singleValueContainer().decode(String.self))
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer(); try c.encode(rawValue)
    }
}

public struct PFIPv4Address: Hashable, Codable, Sendable {
    public let rawValue: String
    public init(rawValue: String) throws {
        var address = in_addr()
        let pieces = rawValue.split(separator: ".", omittingEmptySubsequences: false)
        guard pieces.count == 4, let first = pieces.first.flatMap({ UInt8($0) }), first > 0, first < 224, first != 127,
              pieces.allSatisfy({ part in UInt8(part).map { String($0) == part } ?? false }),
              inet_pton(AF_INET, rawValue, &address) == 1 else {
            throw PFError.invalidPolicy("DHCP unicast endpoints must be canonical numeric unicast IPv4 addresses")
        }
        self.rawValue = rawValue
    }
    public init(from decoder: any Decoder) throws {
        try self.init(rawValue: decoder.singleValueContainer().decode(String.self))
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer(); try c.encode(rawValue)
    }
}

public struct PFIPv6Address: Hashable, Codable, Sendable {
    public let rawValue: String
    internal let bytes: [UInt8]
    public init(rawValue: String) throws {
        var address = in6_addr()
        guard !rawValue.isEmpty, rawValue.utf8.count <= 39,
              rawValue.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) || $0 == 58 }),
              inet_pton(AF_INET6, rawValue, &address) == 1 else {
            throw PFError.invalidPolicy("local IPv6 maintenance address must be a numeric literal without scope or CIDR text")
        }
        let bytes = withUnsafeBytes(of: address) { Array($0) }
        guard bytes.count == 16, (bytes[0] & 0xe0 == 0x20 || bytes[0] & 0xfe == 0xfc) else {
            throw PFError.invalidPolicy("additional local IPv6 maintenance addresses must be global-unicast or ULA; link-local is covered separately")
        }
        self.bytes = bytes
        self.rawValue = Self.format(bytes)
    }
    internal static func format(_ bytes: [UInt8]) -> String {
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        bytes.withUnsafeBytes { raw in _ = inet_ntop(AF_INET6, raw.baseAddress, &output, socklen_t(output.count)) }
        return String(decoding: output.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
    public init(from decoder: any Decoder) throws {
        try self.init(rawValue: decoder.singleValueContainer().decode(String.self))
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer(); try c.encode(rawValue)
    }
}

/// One privileged OS-owned address/netmask snapshot, not a UI-supplied subnet.
public struct PFLocalIPv6Address: Hashable, Codable, Sendable {
    public let address: PFIPv6Address
    public let prefixLength: UInt8
    public init(address: PFIPv6Address, prefixLength: UInt8) throws {
        let minimum: UInt8 = address.bytes[0] & 0xe0 == 0x20 ? 3 : 7
        guard prefixLength >= minimum, prefixLength <= 128 else {
            throw PFError.invalidPolicy("IPv6 on-link prefix must remain inside global-unicast/ULA address class")
        }
        self.address = address; self.prefixLength = prefixLength
    }
    internal var network: String {
        let bytes = address.bytes.enumerated().map { index, byte -> UInt8 in
            let remaining = Int(prefixLength) - index * 8
            return remaining >= 8 ? byte : remaining <= 0 ? 0 : byte & (UInt8.max << (8 - remaining))
        }
        let text = PFIPv6Address.format(bytes)
        return prefixLength == 128 ? text : "\(text)/\(prefixLength)"
    }
    internal var solicitedNode: String {
        var bytes: [UInt8] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0]
        bytes.replaceSubrange(13...15, with: address.bytes.suffix(3))
        return PFIPv6Address.format(bytes)
    }
    private enum CodingKeys: String, CodingKey { case address, prefixLength }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(address: c.decode(PFIPv6Address.self, forKey: .address), prefixLength: c.decode(UInt8.self, forKey: .prefixLength))
    }
}

/// Construct only from privileged network discovery, never an untrusted UI's
/// interface/address claims. DHCP renewal is enabled only for an explicit local
/// address + server pair. No arbitrary destination/port/protocol configuration.
public struct PFNetworkMaintenance: Hashable, Codable, Sendable {
    public let physicalInterface: PFPhysicalInterface
    public let ipv4Address: PFIPv4Address?
    public let dhcp4Server: PFIPv4Address?
    public let ipv6Addresses: [PFLocalIPv6Address]

    public init(physicalInterface: PFPhysicalInterface, ipv4Address: PFIPv4Address? = nil,
                dhcp4Server: PFIPv4Address? = nil, ipv6Addresses: [PFLocalIPv6Address] = []) throws {
        guard (ipv4Address == nil) == (dhcp4Server == nil), ipv4Address == nil || ipv4Address != dhcp4Server else {
            throw PFError.invalidPolicy("DHCP renewal requires distinct paired root-discovered local/server addresses")
        }
        guard ipv6Addresses.count <= 8, Set(ipv6Addresses.map(\.address)).count == ipv6Addresses.count else {
            throw PFError.invalidPolicy("maintenance accepts at most eight distinct OS-owned global/ULA IPv6 addresses")
        }
        self.physicalInterface = physicalInterface; self.ipv4Address = ipv4Address; self.dhcp4Server = dhcp4Server
        self.ipv6Addresses = ipv6Addresses
    }
    private enum CodingKeys: String, CodingKey { case physicalInterface, ipv4Address, dhcp4Server, ipv6Addresses }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(physicalInterface: c.decode(PFPhysicalInterface.self, forKey: .physicalInterface),
                      ipv4Address: c.decodeIfPresent(PFIPv4Address.self, forKey: .ipv4Address),
                      dhcp4Server: c.decodeIfPresent(PFIPv4Address.self, forKey: .dhcp4Server),
                      ipv6Addresses: c.decodeIfPresent([PFLocalIPv6Address].self, forKey: .ipv6Addresses) ?? [])
    }

    internal var rules: [PFMaintenanceRule] {
        let interface = physicalInterface.rawValue
        var result: [PFMaintenanceRule] = []
        func dhcp(_ suffix: String, _ direction: String, _ family: String, _ source: String,
                  _ sourcePort: UInt16, _ destination: String, _ destinationPort: UInt16, root: Bool = false) {
            result.append(PFMaintenanceRule(suffix: suffix, interface: interface, direction: direction, family: family,
                                           source: source, destination: destination, sourcePort: sourcePort,
                                           destinationPort: destinationPort, icmpType: nil, rootUser: root))
        }
        dhcp("d4bo", "out", "inet", "0.0.0.0", 68, "255.255.255.255", 67, root: true)
        dhcp("d4bi", "in", "inet", "any", 67, "255.255.255.255", 68)
        if let local = ipv4Address?.rawValue, let server = dhcp4Server?.rawValue {
            dhcp("d4uo", "out", "inet", local, 68, server, 67, root: true)
            dhcp("d4ui", "in", "inet", server, 67, local, 68)
        }
        dhcp("d6o", "out", "inet6", "fe80::/10", 546, "ff02::1:2", 547, root: true)
        dhcp("d6i", "in", "inet6", "fe80::/10", 547, "fe80::/10", 546)

        func ndp(_ suffix: String, _ direction: String, _ source: String, _ destination: String, _ type: UInt8) {
            result.append(PFMaintenanceRule(suffix: suffix, interface: interface, direction: direction, family: "inet6",
                                           source: source, destination: destination, sourcePort: nil,
                                           destinationPort: nil, icmpType: type, rootUser: false))
        }
        // PF does NOT match IPv6 hoplimit here and never rewrites it. XNU's
        // native nd6_{ns,na,rs,ra}_input rejects hlim != IPV6_MAXHLIM (255):
        // apple-oss-distributions/xnu ac9718fb1af618d5ce8678d0dc6e8a58f252216f,
        // bsd/netinet6/nd6_nbr.c, nd6_rtr.c; bsd/netinet/ip6.h defines 255.
        // Narrow physical-interface/type/address/code constraints are modeled
        // after the pinned Mullvad policy, with redirects intentionally omitted.
        ndp("rs0", "out", "::", "ff02::2", 133)
        ndp("rs6", "out", "fe80::/10", "ff02::2", 133)
        ndp("ram", "in", "fe80::/10", "ff02::1", 134)
        ndp("rau", "in", "fe80::/10", "fe80::/10", 134)
        ndp("ns0", "out", "::", "ff02::1:ff00:0/104", 135)
        ndp("nso", "out", "fe80::/10", "ff02::1:ff00:0/104", 135)
        ndp("nsw", "out", "fe80::/10", "fe80::/10", 135)
        ndp("nsi", "in", "fe80::/10", "ff02::1:ff00:0/104", 135)
        ndp("nsd", "in", "::", "ff02::1:ff00:0/104", 135)
        ndp("nsu", "in", "fe80::/10", "fe80::/10", 135)
        ndp("nao", "out", "fe80::/10", "fe80::/10", 136)
        ndp("nam", "out", "fe80::/10", "ff02::1", 136)
        ndp("nai", "in", "fe80::/10", "fe80::/10", 136)
        ndp("nan", "in", "fe80::/10", "ff02::1", 136)
        for (index, item) in ipv6Addresses.enumerated() {
            let local = item.address.rawValue, network = item.network
            ndp("go\(index)", "out", local, "ff02::1:ff00:0/104", 135)
            ndp("gu\(index)", "out", local, network, 135)
            ndp("gl\(index)", "out", local, "fe80::/10", 135)
            ndp("ni\(index)", "in", network, local, 135)
            ndp("nl\(index)", "in", "fe80::/10", local, 135)
            ndp("nm\(index)", "in", network, item.solicitedNode, 135)
            ndp("ao\(index)", "out", local, network, 136)
            ndp("al\(index)", "out", local, "fe80::/10", 136)
            ndp("am\(index)", "out", local, "ff02::1", 136)
            ndp("ai\(index)", "in", network, local, 136)
            ndp("il\(index)", "in", "fe80::/10", local, 136)
            ndp("im\(index)", "in", network, "ff02::1", 136)
        }
        return result
    }
}

internal struct PFMaintenanceRule: Equatable, Sendable {
    let suffix: String
    let interface: String
    let direction: String
    let family: String
    let source: String
    let destination: String
    let sourcePort: UInt16?
    let destinationPort: UInt16?
    let icmpType: UInt8?
    let rootUser: Bool

    var text: String { body(sourcePort: sourcePort.map(String.init), destinationPort: destinationPort.map(String.init), root: "0", icmp: icmpType.map(String.init)) }
    private func body(sourcePort: String?, destinationPort: String?, root: String, icmp: String?, icmpProtocol: String = "icmp6") -> String {
        var rule = "pass \(direction) quick on \(interface) \(family) proto \(icmpType == nil ? "udp" : icmpProtocol) from \(source)"
        if let sourcePort { rule += " port = \(sourcePort)" }
        rule += " to \(destination)"
        if let destinationPort { rule += " port = \(destinationPort)" }
        if rootUser { rule += " user = \(root)" }
        if let icmp { rule += " icmp6-type \(icmp) code 0" }
        rule += " no state"
        return rule
    }

    var readbackBodies: Set<String> {
        let names: [UInt16: String] = [67: "bootps", 68: "bootpc", 546: "dhcpv6-client", 547: "dhcpv6-server"]
        let types: [UInt8: String] = [133: "routersol", 134: "routeradv", 135: "neighbrsol", 136: "neighbradv"]
        let sources: [String?] = sourcePort.map { [String($0), names[$0]] } ?? [nil]
        let destinations: [String?] = destinationPort.map { [String($0), names[$0]] } ?? [nil]
        let icmps: [String?] = icmpType.map { [String($0), types[$0]] } ?? [nil]
        var bodies = Set<String>()
        for sourcePort in sources { for destinationPort in destinations { for icmp in icmps {
            for root in ["0", "root"] {
                // The Darwin printer can resolve protocol 58 to ipv6-icmp.
                for name in icmp == nil ? ["icmp6"] : ["icmp6", "ipv6-icmp"] {
                    bodies.insert(body(sourcePort: sourcePort, destinationPort: destinationPort, root: root, icmp: icmp, icmpProtocol: name))
                }
            }
        } } }
        return bodies
    }
}
