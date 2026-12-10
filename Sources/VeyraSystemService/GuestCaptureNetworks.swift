import Foundation
import Darwin

struct GuestCaptureNetwork: Sendable, Hashable {
    let family: Int32
    let destination: String
    let prefix: UInt8
}

/// Root OS connected prefixes must be captured more specifically than the foreign connected route.
/// The original route is never changed. Engine sockets are bound to the physical interface by the compiler.
enum GuestCaptureNetworks {
    static func discover(interface: String) throws -> [GuestCaptureNetwork] {
        try GuestAuthority.require()
        var result = Set([
            GuestCaptureNetwork(family: AF_INET, destination: "0.0.0.0", prefix: 1),
            GuestCaptureNetwork(family: AF_INET, destination: "128.0.0.0", prefix: 1),
            GuestCaptureNetwork(family: AF_INET6, destination: "::", prefix: 1),
            GuestCaptureNetwork(family: AF_INET6, destination: "8000::", prefix: 1)
        ])
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { throw ServiceFailure.backendProofUnavailable }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first, count = 0
        while let pointer = cursor {
            count += 1; guard count <= 4096 else { throw ServiceFailure.backendProofUnavailable }
            let item = pointer.pointee; cursor = item.ifa_next
            guard String(cString: item.ifa_name) == interface,
                  item.ifa_flags & UInt32(IFF_UP) != 0, let address = item.ifa_addr, let mask = item.ifa_netmask else { continue }
            let family = Int32(address.pointee.sa_family)
            let bytes: [UInt8], maskBytes: [UInt8]
            if family == AF_INET {
                let ip = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                let netmask = UnsafeRawPointer(mask).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                bytes = withUnsafeBytes(of: ip) { Array($0) }; maskBytes = withUnsafeBytes(of: netmask) { Array($0) }
                guard bytes[0] > 0, bytes[0] != 127, bytes[0] < 224,
                      !(bytes[0] == 169 && bytes[1] == 254) else { continue }
            } else if family == AF_INET6 {
                let ip = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                let netmask = UnsafeRawPointer(mask).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                bytes = withUnsafeBytes(of: ip) { Array($0) }; maskBytes = withUnsafeBytes(of: netmask) { Array($0) }
                guard bytes[0] & 0xe0 == 0x20 || bytes[0] & 0xfe == 0xfc else { continue }
            } else { continue }
            let prefix = try prefixLength(maskBytes)
            guard prefix > 0, prefix < bytes.count * 8 else { throw ServiceFailure.backendProofUnavailable }
            for route in try halves(family: family, bytes: bytes, prefix: prefix) {
                result.insert(route)
            }
        }
        guard result.count <= 40 else { throw ServiceFailure.backendProofUnavailable }
        return result.sorted { ($0.family, $0.prefix, $0.destination) < ($1.family, $1.prefix, $1.destination) }
    }
    static func halves(family: Int32, bytes: [UInt8], prefix: Int) throws -> [GuestCaptureNetwork] {
        let expected = family == AF_INET ? 4 : family == AF_INET6 ? 16 : 0
        guard expected > 0, bytes.count == expected, prefix > 0, prefix < expected * 8 else { throw ServiceFailure.invalidInput }
        var low = bytes.enumerated().map { index, byte -> UInt8 in
            let remaining = prefix - index * 8
            return remaining >= 8 ? byte : remaining <= 0 ? 0 : byte & (UInt8.max << (8 - remaining))
        }
        var high = low
        high[prefix / 8] |= UInt8(1) << (7 - prefix % 8)
        // IPv4 loopback/link-local/multicast and IPv6 link-local/multicast are never derived as LAN capture
        // prefixes. Their more-specific native control routes remain untouched by split defaults too.
        if family == AF_INET {
            guard !(low[0] == 127 || low[0] == 169 && low[1] == 254 || low[0] >= 224) else { throw ServiceFailure.invalidInput }
        }
        func text(_ value: inout [UInt8]) throws -> String {
            var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard value.withUnsafeBytes({ inet_ntop(family, $0.baseAddress, &output, socklen_t(output.count)) }) != nil else { throw ServiceFailure.invalidInput }
            return String(decoding: output.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        return try [GuestCaptureNetwork(family: family, destination: text(&low), prefix: UInt8(prefix + 1)),
                    GuestCaptureNetwork(family: family, destination: text(&high), prefix: UInt8(prefix + 1))]
    }
    private static func prefixLength(_ bytes: [UInt8]) throws -> Int {
        var count = 0, zero = false
        for byte in bytes {
            for bit in stride(from: 7, through: 0, by: -1) {
                if byte & (1 << bit) != 0 { guard !zero else { throw ServiceFailure.backendProofUnavailable }; count += 1 }
                else { zero = true }
            }
        }
        return count
    }
}
