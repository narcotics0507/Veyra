import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// All parsers are local: validation and compilation must never perform DNS lookups.
enum PolicySyntax {
    static func isSafeText(_ value: String, maximum: Int = 1024) -> Bool {
        value.utf8.count <= maximum && !value.unicodeScalars.contains {
            CharacterSet.controlCharacters.contains($0)
                || CharacterSet.illegalCharacters.contains($0)
                || CharacterSet.newlines.contains($0)
                || $0.properties.generalCategory == .format
                || $0.properties.generalCategory == .lineSeparator
                || $0.properties.generalCategory == .paragraphSeparator
        }
    }

    static func nameKey(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    static func domain(_ value: String, suffix: Bool = false, root: Bool = false) -> String? {
        guard isSafeText(value, maximum: 255), !value.isEmpty else { return nil }
        if root && value == "." { return "." }
        var normalized = value.lowercased()
        if suffix && normalized.hasPrefix(".") { normalized.removeFirst() }
        if normalized.hasSuffix(".") { normalized.removeLast() }
        guard !normalized.isEmpty, normalized.utf8.count <= 253,
              IPAddress(normalized) == nil else { return nil }
        let labels = normalized.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.allSatisfy({ label in
            let bytes = Array(label.utf8)
            return !bytes.isEmpty && bytes.count <= 63
                && bytes.first != 45 && bytes.last != 45
                && bytes.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }) else { return nil }
        // Reject malformed dotted numeric addresses instead of accepting them as hostnames.
        guard !labels.allSatisfy({ $0.allSatisfy(\.isNumber) }) else { return nil }
        return normalized
    }

    static func host(_ value: String) -> String? {
        if let ip = IPAddress(value) { return ip.text }
        return domain(value)
    }

    static func domainWildcard(_ value: String) -> String? {
        guard isSafeText(value, maximum: 254), value.contains("*") || value.contains("?") else { return nil }
        var pattern = value.lowercased()
        if pattern.hasSuffix(".") { pattern.removeLast() }
        guard pattern.utf8.count <= 253 else { return nil }
        let labels = pattern.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.allSatisfy({ label in
            let bytes = label.utf8
            return !bytes.isEmpty && bytes.count <= 63 && bytes.first != 45 && bytes.last != 45 &&
                bytes.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || [42, 45, 63].contains($0) }
        }) else { return nil }
        return pattern
    }

    static func wildcardMatches(_ host: String, pattern: String) -> Bool {
        let hostBytes = Array(host.utf8), patternBytes = Array(pattern.utf8)
        var hostIndex = 0, patternIndex = 0
        var lastStar: Int?
        var starEnd = 0
        while hostIndex < hostBytes.count {
            if patternIndex < patternBytes.count && patternBytes[patternIndex] == 42 {
                lastStar = patternIndex
                patternIndex += 1
                starEnd = hostIndex
            } else if patternIndex < patternBytes.count &&
                        (patternBytes[patternIndex] == 63 || patternBytes[patternIndex] == hostBytes[hostIndex]) {
                hostIndex += 1
                patternIndex += 1
            } else if let lastStar {
                starEnd += 1
                hostIndex = starEnd
                patternIndex = lastStar + 1
            } else {
                return false
            }
        }
        return patternBytes[patternIndex...].allSatisfy { $0 == 42 }
    }

    static func application(_ value: String) -> String? {
        guard isSafeText(value, maximum: 255), value.contains("."),
              !value.hasSuffix("."), !value.hasPrefix("."),
              value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ label in
                  !label.isEmpty && label.utf8.allSatisfy {
                      (65...90).contains($0) || (97...122).contains($0)
                          || (48...57).contains($0) || $0 == 45
                  }
              }) else { return nil }
        return value.lowercased()
    }

    static func port(_ value: Int) -> Bool { (1...65535).contains(value) }

    static func isWithin(_ name: String, zone: String) -> Bool {
        zone == "." || name == zone || name.hasSuffix("." + zone)
    }

    static func applicationBundlePath(_ value: String) -> String? {
        guard isSafeText(value, maximum: 1024), value.hasPrefix("/"), value.hasSuffix(".app"),
              !value.contains(","), !value.contains("//"),
              !value.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }) else { return nil }
        return value
    }

    static func orderedRules(_ rules: [RoutingRule]) -> [RoutingRule] {
        rules.enumerated().filter { $0.element.enabled }.sorted {
            if $0.element.priority != $1.element.priority { return $0.element.priority < $1.element.priority }
            return $0.offset < $1.offset
        }.map(\.element)
    }

    static func matchKey(_ match: RuleMatch) -> String? {
        let value: String
        switch match.kind {
        case .domain:
            guard let parsed = domain(match.value) else { return nil }; value = parsed
        case .domainSuffix:
            guard let parsed = domain(match.value, suffix: true) else { return nil }; value = parsed
        case .domainWildcard:
            guard let parsed = domainWildcard(match.value) else { return nil }; value = parsed
        case .application:
            guard let parsed = application(match.value) else { return nil }
            value = match.applicationBundlePath.flatMap(applicationBundlePath) ?? parsed
        case .ipCIDR:
            guard let parsed = IPNetwork(match.value) else { return nil }; value = parsed.text
        case .mihomo:
            guard let condition = MihomoRuleCondition(match.value) else { return nil }; value = condition.text
        case .all:
            guard match.value.isEmpty || match.value == "*" else { return nil }; value = "*"
        }
        let resolution = match.kind == .ipCIDR ? "|noResolve:\(match.noResolve ?? true)" : ""
        return "\(match.kind.rawValue)|\(value)|\(match.destinationPort.map(String.init) ?? "*")|\(match.transport.rawValue)" + resolution
    }

    // JSON-compatible double-quoted scalars are also valid YAML 1.2 scalars.
    static func yaml(_ value: String) -> String {
        var result = "\""
        for scalar in value.unicodeScalars {
            switch scalar.value {
            case 34: result += "\\\""
            case 92: result += "\\\\"
            case 0...31, 127...159, 0x2028, 0x2029:
                result += String(format: "\\u%04X", scalar.value)
            default: result.unicodeScalars.append(scalar)
            }
        }
        return result + "\""
    }
}

struct IPAddress: Equatable, Sendable {
    let bytes: [UInt8]

    init?(_ value: String) {
        guard !value.isEmpty, value.utf8.count <= 45,
              value.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0)
                  || (97...102).contains($0) || $0 == 46 || $0 == 58 }) else { return nil }
        // Darwin's inet_pton may accept noncanonical dotted octets with leading zeroes.
        // Reject them explicitly, including IPv4 tails of IPv6-mapped addresses.
        if value.contains(".") {
            let dotted = value.split(separator: ":", omittingEmptySubsequences: false).last ?? ""
            let octets = dotted.split(separator: ".", omittingEmptySubsequences: false)
            guard octets.count == 4, octets.allSatisfy({ part in
                !part.isEmpty && (part.count == 1 || part.first != "0")
                    && part.utf8.allSatisfy({ (48...57).contains($0) })
                    && Int(part).map({ (0...255).contains($0) }) == true
            }) else { return nil }
        }
        var v4 = in_addr()
        if value.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            bytes = withUnsafeBytes(of: v4) { Array($0) }
            return
        }
        var v6 = in6_addr()
        guard value.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else { return nil }
        bytes = withUnsafeBytes(of: v6) { Array($0) }
    }

    init(bytes: [UInt8]) { self.bytes = bytes }

    var text: String {
        if bytes.count == 4 { return bytes.map(String.init).joined(separator: ".") }
        return stride(from: 0, to: 16, by: 2).map {
            String(UInt16(bytes[$0]) << 8 | UInt16(bytes[$0 + 1]), radix: 16)
        }.joined(separator: ":")
    }

    var isLoopback: Bool {
        if bytes.count == 4 { return bytes[0] == 127 }
        if bytes.prefix(15).allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return true }
        return isIPv4Mapped && bytes[12] == 127
    }

    var isUnspecified: Bool {
        bytes.allSatisfy { $0 == 0 } || (isIPv4Mapped && bytes.suffix(4).allSatisfy { $0 == 0 })
    }

    private var isIPv4Mapped: Bool {
        bytes.count == 16 && bytes.prefix(10).allSatisfy { $0 == 0 } && bytes[10] == 255 && bytes[11] == 255
    }

    func endpoint(port: Int) -> String { bytes.count == 16 ? "[\(text)]:\(port)" : "\(text):\(port)" }
}

struct IPNetwork: Sendable {
    let address: IPAddress
    let prefix: Int

    init?(_ value: String) {
        let pieces = value.split(separator: "/", omittingEmptySubsequences: false)
        guard pieces.count == 2, let address = IPAddress(String(pieces[0])),
              !pieces[1].isEmpty, pieces[1].utf8.allSatisfy({ (48...57).contains($0) }),
              let prefix = Int(pieces[1]), (0...(address.bytes.count * 8)).contains(prefix) else { return nil }
        self.prefix = prefix
        self.address = IPAddress(bytes: address.bytes.enumerated().map { offset, byte in
            let bits = max(0, min(8, prefix - offset * 8))
            let mask = UInt8(truncatingIfNeeded: 0xff << (8 - bits))
            return byte & mask
        })
    }

    var text: String { "\(address.text)/\(prefix)" }

    func contains(_ candidate: IPAddress) -> Bool {
        guard candidate.bytes.count == address.bytes.count else { return false }
        return zip(address.bytes, candidate.bytes).enumerated().allSatisfy { index, pair in
            let bits = max(0, min(8, prefix - index * 8))
            let mask = UInt8(truncatingIfNeeded: 0xff << (8 - bits))
            return pair.0 == pair.1 & mask
        }
    }
}

struct ResolverAddress: Sendable {
    enum Transport: String, Sendable { case dns, tls, https, tcp, udp }
    let transport: Transport
    let host: String
    let ip: IPAddress?
    let port: Int
    let path: String

    init?(_ value: String) {
        guard PolicySyntax.isSafeText(value, maximum: 1024), !value.isEmpty,
              !value.contains(where: { $0.isWhitespace }),
              !value.contains("#"), !value.contains("?"), !value.contains("%"), !value.contains("@"),
              !value.contains("\\"), !value.contains("\""), !value.contains("'") else { return nil }
        let transport: Transport
        let remainder: String
        if let separator = value.range(of: "://") {
            guard let parsed = Transport(rawValue: String(value[..<separator.lowerBound]).lowercased()) else { return nil }
            transport = parsed
            remainder = String(value[separator.upperBound...])
        } else {
            transport = .dns
            remainder = value
        }
        let pathStart = remainder.firstIndex(of: "/")
        let authority = pathStart.map { String(remainder[..<$0]) } ?? remainder
        let path = pathStart.map { String(remainder[$0...]) } ?? ""
        if transport == .https {
            guard path.isEmpty || (path.hasPrefix("/") && path.utf8.allSatisfy({
                (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0)
                    || [45, 46, 47, 95, 126].contains($0)
            })) else { return nil }
        } else if !path.isEmpty { return nil }

        let rawHost: String
        let rawPort: String?
        if authority.hasPrefix("[") {
            guard let closing = authority.firstIndex(of: "]") else { return nil }
            rawHost = String(authority[authority.index(after: authority.startIndex)..<closing])
            guard IPAddress(rawHost)?.bytes.count == 16 else { return nil }
            let rest = String(authority[authority.index(after: closing)...])
            guard rest.isEmpty || rest.hasPrefix(":") else { return nil }
            rawPort = rest.isEmpty ? nil : String(rest.dropFirst())
        } else if let ip = IPAddress(authority), ip.bytes.count == 16 {
            // Bare IPv6 is valid, but URL authorities require brackets to avoid
            // accidentally treating a written port as part of the address.
            guard !value.contains("://") else { return nil }
            rawHost = authority; rawPort = nil
        } else {
            let parts = authority.split(separator: ":", omittingEmptySubsequences: false)
            guard (1...2).contains(parts.count) else { return nil }
            rawHost = String(parts[0]); rawPort = parts.count == 2 ? String(parts[1]) : nil
        }
        guard let host = PolicySyntax.host(rawHost) else { return nil }
        let port: Int
        if let rawPort {
            guard !rawPort.isEmpty, rawPort.utf8.allSatisfy({ (48...57).contains($0) }),
                  let parsed = Int(rawPort), PolicySyntax.port(parsed) else { return nil }
            port = parsed
        } else {
            port = transport == .tls ? 853 : (transport == .https ? 443 : 53)
        }
        self.transport = transport
        self.host = host
        self.ip = IPAddress(rawHost)
        self.port = port
        self.path = path
    }

    var key: String { "\(transport.rawValue)|\(host)|\(port)|\(path)" }

    // Explicit IP-to-certificate identities, not names inferred from arbitrary user input.
    var tlsServerName: String? {
        switch ip?.text {
        case "223.5.5.5", "223.6.6.6", "2400:3200:0:0:0:0:0:1", "2400:3200:baba:0:0:0:0:1": "dns.alidns.com"
        case "1.1.1.1", "1.0.0.1", "2606:4700:4700:0:0:0:0:1111", "2606:4700:4700:0:0:0:0:1001": "cloudflare-dns.com"
        case "8.8.8.8", "8.8.4.4", "2001:4860:4860:0:0:0:0:8888", "2001:4860:4860:0:0:0:0:8844": "dns.google"
        case "9.9.9.9", "149.112.112.112", "2620:fe:0:0:0:0:0:fe", "2620:fe:0:0:0:0:0:9": "dns.quad9.net"
        default: nil
        }
    }
}
