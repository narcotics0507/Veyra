import Foundation
import Darwin
import SystemConfiguration
import NetworkSystemFirewall
import CSystemTun

/// Only privileged OS snapshots supply maintenance endpoints. Nothing here comes from UI address claims.
enum GuestPhysicalFacts {
    static func mtu(interface: String) throws -> UInt32 {
        try GuestAuthority.require()
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { throw ServiceFailure.backendProofUnavailable }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first, count = 0
        while let pointer = cursor {
            count += 1; guard count <= 4096 else { throw ServiceFailure.backendProofUnavailable }
            let item = pointer.pointee; cursor = item.ifa_next
            guard String(cString: item.ifa_name) == interface, item.ifa_addr?.pointee.sa_family == sa_family_t(AF_LINK),
                  let data = item.ifa_data else { continue }
            return UnsafeRawPointer(data).assumingMemoryBound(to: if_data.self).pointee.ifi_mtu
        }
        throw ServiceFailure.backendProofUnavailable
    }
    static func maintenance(interface: String) throws -> PFNetworkMaintenance {
        try GuestAuthority.require()
        let physical = try PFPhysicalInterface(rawValue: interface)
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { throw ServiceFailure.backendProofUnavailable }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first, count = 0
        var ipv4: Set<String> = [], ipv6: [PFLocalIPv6Address] = []
        var found = false
        while let pointer = cursor {
            count += 1; guard count <= 4096 else { throw ServiceFailure.backendProofUnavailable }
            let item = pointer.pointee; cursor = item.ifa_next
            guard String(cString: item.ifa_name) == interface,
                  item.ifa_flags & UInt32(IFF_UP) != 0, item.ifa_flags & UInt32(IFF_LOOPBACK) == 0,
                  let address = item.ifa_addr else { continue }
            found = true
            if address.pointee.sa_family == AF_INET {
                var value = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                guard inet_ntop(AF_INET, &value, &text, socklen_t(text.count)) != nil else { throw ServiceFailure.backendProofUnavailable }
                ipv4.insert(String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
            } else if address.pointee.sa_family == AF_INET6 {
                var value = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                let bytes = withUnsafeBytes(of: value) { Array($0) }
                // Link-local/unspecified/multicast are covered by the fixed narrow baseline, not arbitrary subnets.
                guard bytes[0] & 0xe0 == 0x20 || bytes[0] & 0xfe == 0xfc else { continue }
                guard let mask = item.ifa_netmask, mask.pointee.sa_family == AF_INET6 else { throw ServiceFailure.backendProofUnavailable }
                let maskValue = UnsafeRawPointer(mask).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                let prefix = try maskPrefix(withUnsafeBytes(of: maskValue) { Array($0) })
                var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                guard inet_ntop(AF_INET6, &value, &text, socklen_t(text.count)) != nil else { throw ServiceFailure.backendProofUnavailable }
                let literal = String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                let entry = try PFLocalIPv6Address(address: PFIPv6Address(rawValue: literal), prefixLength: prefix)
                if !ipv6.contains(entry) { ipv6.append(entry) }
            }
        }
        guard found, if_nametoindex(interface) != 0 else { throw ServiceFailure.backendProofUnavailable }
        let dhcp = try dhcpPair(interface: interface, addresses: ipv4)
        return try PFNetworkMaintenance(physicalInterface: physical, ipv4Address: dhcp?.local,
            dhcp4Server: dhcp?.server, ipv6Addresses: ipv6)
    }
    private static func maskPrefix(_ bytes: [UInt8]) throws -> UInt8 {
        var count = 0, zero = false
        for byte in bytes {
            for offset in stride(from: 7, through: 0, by: -1) {
                if byte & (1 << offset) != 0 { guard !zero else { throw ServiceFailure.backendProofUnavailable }; count += 1 }
                else { zero = true }
            }
        }
        guard count > 0, count <= 128 else { throw ServiceFailure.backendProofUnavailable }; return UInt8(count)
    }
    private static func dhcpPair(interface: String, addresses: Set<String>) throws -> (local: PFIPv4Address, server: PFIPv4Address)? {
        guard let store = SCDynamicStoreCreate(nil, "VeyraSystemService DHCP readback" as CFString, nil, nil) else { throw ServiceFailure.backendProofUnavailable }
        guard let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String], keys.count <= 256 else { throw ServiceFailure.backendProofUnavailable }
        // The PUBLIC SDK header is re-exported by CSystemTun; retain its native ABI and CF ownership.
        var result: (local: PFIPv4Address, server: PFIPv4Address)?
        for key in keys {
            guard let value = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  value[kSCPropInterfaceName as String] as? String == interface else { continue }
            let components = key.split(separator: "/")
            guard components.count == 5 else { throw ServiceFailure.backendProofUnavailable }
            let serviceID = String(components[3])
            guard let info = CSystemTun.SCDynamicStoreCopyDHCPInfo(store, serviceID as CFString) else { continue }
            guard let raw = CSystemTun.DHCPInfoGetOptionData(info, 54) as Data?, raw.count == 4,
                  let locals = value[kSCPropNetIPv4Addresses as String] as? [String],
                  let local = locals.first(where: { addresses.contains($0) }) else { throw ServiceFailure.backendProofUnavailable }
            let server = raw.map(String.init).joined(separator: ".")
            let pair = try (PFIPv4Address(rawValue: local), PFIPv4Address(rawValue: server))
            if let result, result.local != pair.0 || result.server != pair.1 { throw ServiceFailure.backendProofUnavailable }
            result = pair
        }
        return result
    }
}
