import Foundation

/// Validates native match conditions without allowing an imported rule to set its own target or load a provider.
public struct MihomoRuleCondition: Sendable {
    public let text: String
    let requiresGeoData: Bool
    private let noResolve: Bool

    public init?(_ text: String) {
        guard PolicySyntax.isSafeText(text, maximum: 2_048), let parsed = Self.parse(text, depth: 0) else { return nil }
        self = parsed
    }

    private init(text: String, requiresGeoData: Bool = false, noResolve: Bool = false) {
        self.text = text
        self.requiresGeoData = requiresGeoData
        self.noResolve = noResolve
    }

    func rule(target: String) -> String {
        if noResolve { return String(text.dropLast(",no-resolve".count)) + "," + target + ",no-resolve" }
        return text + "," + target
    }

    /// Clash uses commas inside parenthesized operands as well as between the rule and its target.
    public static func fields(_ text: String) -> [String]? {
        var result: [String] = []
        var start = text.startIndex
        var depth = 0
        for index in text.indices {
            switch text[index] {
            case "(":
                depth += 1
                guard depth <= 18 else { return nil }
            case ")":
                depth -= 1
                guard depth >= 0 else { return nil }
            case "," where depth == 0:
                result.append(text[start..<index].trimmingCharacters(in: .whitespaces))
                start = text.index(after: index)
            default: break
            }
        }
        guard depth == 0 else { return nil }
        result.append(text[start...].trimmingCharacters(in: .whitespaces))
        return result
    }

    private static func parse(_ text: String, depth: Int) -> Self? {
        guard depth <= 8, let fields = fields(text), fields.count == 2 || fields.count == 3 else { return nil }
        let kind = fields[0], value = fields[1]
        if ["AND", "OR", "NOT"].contains(kind) {
            guard fields.count == 2, let inner = unwrapped(value), let operands = Self.fields(inner),
                  kind == "NOT" ? operands.count == 1 : (2...24).contains(operands.count) else { return nil }
            let children = operands.compactMap { unwrapped($0).flatMap { parse($0, depth: depth + 1) } }
            guard children.count == operands.count else { return nil }
            return Self(text: kind + ",(" + children.map { "(" + $0.text + ")" }.joined(separator: ",") + ")",
                        requiresGeoData: children.contains(where: \.requiresGeoData))
        }
        let noResolve = fields.count == 3
        let isIP = ["GEOIP", "IP-CIDR", "IP-CIDR6"].contains(kind)
        guard !noResolve || (isIP && fields[2] == "no-resolve") else { return nil }
        let normalized: String?
        switch kind {
        case "DOMAIN": normalized = PolicySyntax.domain(value)
        case "DOMAIN-SUFFIX": normalized = PolicySyntax.domain(value, suffix: true)
        case "DOMAIN-WILDCARD": normalized = PolicySyntax.domainWildcard(value)
        case "GEOSITE", "GEOIP", "DOMAIN-KEYWORD":
            let allowed = kind == "DOMAIN-KEYWORD" ? "-." : "-._!@"
            normalized = !value.isEmpty && value.utf8.count <= 128 && value.lowercased().utf8.allSatisfy {
                (97...122).contains($0) || (48...57).contains($0) || allowed.utf8.contains($0)
            } ? value.lowercased() : nil
        case "DST-PORT": normalized = portList(value)
        case "NETWORK": normalized = ["TCP", "UDP"].contains(value.uppercased()) ? value.uppercased() : nil
        case "IP-CIDR", "IP-CIDR6":
            normalized = IPNetwork(value).flatMap { network in
                network.address.bytes.count == (kind == "IP-CIDR" ? 4 : 16) ? network.text : nil
            }
        default: return nil
        }
        guard let normalized else { return nil }
        return Self(text: kind + "," + normalized + (noResolve ? ",no-resolve" : ""),
                    requiresGeoData: kind == "GEOSITE" || (kind == "GEOIP" && normalized != "lan"), noResolve: noResolve)
    }

    private static func unwrapped(_ value: String) -> String? {
        guard value.first == "(", value.last == ")" else { return nil }
        return String(value.dropFirst().dropLast())
    }

    private static func portList(_ value: String) -> String? {
        let entries = value.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...32).contains(entries.count) else { return nil }
        var normalized: [String] = []
        for entry in entries {
            let parts = entry.split(separator: "-", omittingEmptySubsequences: false)
            let ports = parts.compactMap { part -> Int? in
                guard !part.isEmpty, part.utf8.allSatisfy({ (48...57).contains($0) }),
                      let number = Int(part), PolicySyntax.port(number) else { return nil }
                return number
            }
            guard (1...2).contains(parts.count), ports.count == parts.count,
                  let first = ports.first, let last = ports.last, first <= last else { return nil }
            normalized.append(ports.map(String.init).joined(separator: "-"))
        }
        return normalized.joined(separator: "/")
    }
}
