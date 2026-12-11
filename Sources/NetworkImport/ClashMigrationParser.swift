import Foundation
import NetworkPolicy
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum ClashMigrationParser {
    public static let maximumBytes = 2 * 1_024 * 1_024

    /// Only call with a URL explicitly chosen by the user. No discovery, provider expansion or includes.
    public static func readSelectedFile(_ url: URL) throws -> String {
        guard url.isFileURL else { throw ClashMigrationError.invalidFile }
        let descriptor = url.path.withCString { open($0, O_RDONLY | O_NONBLOCK | O_NOFOLLOW) }
        guard descriptor >= 0 else { throw ClashMigrationError.invalidFile }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size >= 0 else { throw ClashMigrationError.invalidFile }
        guard info.st_size <= maximumBytes else { throw ClashMigrationError.inputTooLarge }
        var data = Data()
        // The second bound also handles a file growing after fstat. Never allocate the whole file.
        while data.count <= maximumBytes {
            let chunk: Data
            do { chunk = try handle.read(upToCount: min(65_536, maximumBytes + 1 - data.count)) ?? Data() }
            catch { throw ClashMigrationError.invalidFile }
            if chunk.isEmpty { break }
            data.append(chunk)
        }
        guard data.count <= maximumBytes else { throw ClashMigrationError.inputTooLarge }
        guard let text = String(data: data, encoding: .utf8) else { throw ClashMigrationError.invalidFile }
        return text
    }

    public static func preview(text: String) throws -> ClashMigrationPreview {
        guard text.utf8.count <= maximumBytes else { throw ClashMigrationError.inputTooLarge }
        let root = try SafeYAML.parse(text)
        guard let document = root.object,
              document["rules"] != nil || document["proxies"] != nil || document["proxy-groups"] != nil else { throw ClashMigrationError.invalidDocument }
        let sourceNodes = try list(document["proxies"])
        let sourceGroups = try list(document["proxy-groups"])
        let sourceRules = try list(document["rules"])
        guard sourceNodes.count <= 2_000, sourceGroups.count <= 512, sourceRules.count <= 5_000 else { throw NodeImportError.excessiveComplexity }

        var nodes: [ClashMigrationNode] = []
        var references: [String: ClashMigrationTarget] = [:]
        var ambiguous = Set<String>()
        func register(_ name: String?, target: ClashMigrationTarget) {
            guard let name, !name.isEmpty else { return }
            if references[name] != nil || name == "DIRECT" || name == "REJECT" { ambiguous.insert(name) }
            references[name] = target
        }
        // Register exact raw source names BEFORE display sanitization. Do not deduplicate endpoints.
        for (index, value) in sourceNodes.enumerated() {
            let rawName = sourceString(value.object?["name"])
            var imported = rawName == nil || rawName?.isEmpty == true ? nil : try? NodeDecoder.decode(value, isLink: false)
            if let decoded = imported {
                let credential = decoded.credentialValue()
                if credential?.isEmpty == true || ([.http, .https, .socks5].contains(decoded.proxy.kind) && decoded.proxy.username.isEmpty != (credential == nil)) {
                    imported = nil // The ordinary importer permits editable incomplete drafts; migration must not.
                }
            }
            let row = ClashMigrationNode(id: UUID(), name: safeLabel(rawName ?? "", fallback: "节点 \(index + 1)"), imported: imported)
            nodes.append(row)
            register(rawName, target: .node(row.id))
        }
        let groupIDs = sourceGroups.map { _ in UUID() }
        for (index, value) in sourceGroups.enumerated() {
            register(sourceString(value.object?["name"]), target: .group(groupIDs[index]))
        }
        func lookup(_ raw: String) -> ClashMigrationTarget {
            if ambiguous.contains(raw) { return .unresolved }
            if raw == "DIRECT" { return .direct }
            if raw == "REJECT" { return .reject }
            return references[raw] ?? .unresolved
        }
        var groups: [ClashMigrationGroup] = []
        for (index, value) in sourceGroups.enumerated() {
            let fields = value.object ?? [:]
            let rawName = sourceString(fields["name"])
            let select = sourceString(fields["type"]) == "select"
            let members = fields["proxies"]?.array ?? []
            let allowed: Set<String> = ["name", "type", "proxies"]
            var issue: ClashMigrationIssue? = select ? nil : .unsupportedGroup
            if select && (!Set(fields.keys).isSubset(of: allowed) || members.isEmpty || members.count > 2_000) { issue = .missingMember }
            if rawName == nil || rawName?.isEmpty == true { issue = .missingMember }
            if let rawName, ambiguous.contains(rawName) { issue = .ambiguousReference }
            let parsedMembers = members.enumerated().map { memberIndex, member -> ClashMigrationMember in
                let raw = sourceString(member)
                let target = raw.map(lookup) ?? .unresolved
                if target == .unresolved && issue == nil { issue = .missingMember }
                return .init(id: UUID(), name: safeLabel(raw ?? "", fallback: "成员 \(memberIndex + 1)"), target: target)
            }
            groups.append(.init(id: groupIDs[index], name: safeLabel(rawName ?? "", fallback: "策略组 \(index + 1)"), isSelect: select, members: parsedMembers, issue: issue))
        }
        // Validate the complete group graph, not only the chosen branch. Bounded DFS + memoization.
        let graph = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0) })
        var validated: [UUID: ClashMigrationIssue] = [:]
        var clean = Set<UUID>()
        func groupIssue(_ id: UUID, path: Set<UUID>) -> ClashMigrationIssue? {
            if path.contains(id) || path.count >= 32 { return .groupCycle }
            if let issue = validated[id] { return issue }
            if clean.contains(id) { return nil }
            guard let group = graph[id] else { return .missingMember }
            if let issue = group.issue { validated[id] = issue; return issue }
            var next = path; next.insert(id)
            for member in group.members {
                if case let .group(child) = member.target, let issue = groupIssue(child, path: next) {
                    // An unsupported dynamic member must not poison an otherwise usable select.
                    // Its branch still fails in resolve if explicitly selected; never flatten it.
                    if issue == .unsupportedGroup { continue }
                    validated[id] = issue; return issue
                }
                if member.target == .unresolved { validated[id] = .missingMember; return .missingMember }
            }
            clean.insert(id)
            return nil
        }
        for index in groups.indices { groups[index].issue = groupIssue(groups[index].id, path: []) }

        let rules = sourceRules.enumerated().map { index, value -> ClashMigrationRule in
            guard value.isStringScalar, let text = value.text, text.utf8.count <= 8_192 else {
                return .init(id: UUID(), ordinal: index + 1, kind: "UNSUPPORTED", match: nil, target: .unresolved, targetName: "未解析目标", issue: .invalidRule)
            }
            return parseRule(text, ordinal: index + 1, lookup: lookup, ambiguous: ambiguous)
        }
        return .init(id: UUID(), nodes: nodes, groups: groups, rules: rules,
                     ignoredSettingCount: document.keys.filter { !["proxies", "proxy-groups", "rules"].contains($0) }.count)
    }

    private static func sourceString(_ value: SafeValue?) -> String? {
        guard let value, value.isStringScalar, let text = value.text, text.utf8.count <= 8_192,
              !text.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { return nil }
        return text
    }

    private static func list(_ value: SafeValue?) throws -> [SafeValue] {
        guard let value else { return [] }
        guard let list = value.array else { throw ClashMigrationError.invalidDocument }
        return list
    }

    private static func parseRule(_ text: String, ordinal: Int, lookup: (String) -> ClashMigrationTarget, ambiguous: Set<String>) -> ClashMigrationRule {
        let token = text.split(separator: ",", maxSplits: 1, omittingEmptySubsequences: false)
            .first?.trimmingCharacters(in: .whitespaces) ?? ""
        let native = ["DOMAIN-KEYWORD", "GEOSITE", "GEOIP", "AND", "OR", "NOT"].contains(token)
        let supported = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "DST-PORT", "NETWORK", "MATCH"]
        let kind = native || supported.contains(token) ? token : "UNSUPPORTED"
        func row(_ match: RuleMatch?, _ target: ClashMigrationTarget = .unresolved, _ targetName: String = "未解析目标", _ issue: ClashMigrationIssue? = nil) -> ClashMigrationRule {
            .init(id: UUID(), ordinal: ordinal, kind: kind, match: match, target: target, targetName: targetName, issue: issue)
        }
        guard kind != "UNSUPPORTED" else { return row(nil, .unresolved, "未支持目标", .unsupportedRule) }
        guard let pieces = MihomoRuleCondition.fields(text) else { return row(nil, .unresolved, "未解析目标", .invalidRule) }
        let expected = token == "MATCH" ? 2 : 3
        let isIP = token == "IP-CIDR" || token == "IP-CIDR6" || token == "GEOIP"
        guard pieces.count == expected || (isIP && pieces.count == expected + 1 && pieces.last == "no-resolve") else { return row(nil, .unresolved, "未解析目标", .invalidRule) }
        let rawTarget = pieces[expected - 1]
        guard !rawTarget.isEmpty else { return row(nil, .unresolved, "未解析目标", .missingTarget) }
        let target = lookup(rawTarget)
        let display = safeLabel(rawTarget, fallback: "源目标")
        let targetIssue: ClashMigrationIssue? = target == .unresolved ? (ambiguous.contains(rawTarget) ? .ambiguousReference : .missingTarget) : nil
        let match: RuleMatch
        switch token {
        case _ where native:
            let text = pieces.prefix(2).joined(separator: ",") + (pieces.count == 4 ? ",no-resolve" : "")
            guard let condition = MihomoRuleCondition(text) else { return row(nil, target, display, .invalidRule) }
            match = .init(kind: .mihomo, value: condition.text)
        case "DOMAIN": match = .init(kind: .domain, value: pieces[1])
        case "DOMAIN-SUFFIX": match = .init(kind: .domainSuffix, value: pieces[1])
        case "DOMAIN-WILDCARD": match = .init(kind: .domainWildcard, value: pieces[1])
        case "IP-CIDR", "IP-CIDR6":
            guard validCIDR(pieces[1], ipv6: token == "IP-CIDR6") else { return row(nil, target, display, .invalidRule) }
            match = .init(kind: .ipCIDR, value: pieces[1], noResolve: pieces.count == expected + 1)
        case "DST-PORT":
            guard !pieces[1].isEmpty, pieces[1].utf8.allSatisfy({ (48...57).contains($0) }), let port = Int(pieces[1]), (1...65535).contains(port) else { return row(nil, target, display, .invalidRule) }
            match = .init(kind: .all, value: "*", destinationPort: port)
        case "NETWORK":
            guard ["TCP", "UDP"].contains(pieces[1]) else { return row(nil, target, display, .invalidRule) }
            match = .init(kind: .all, value: "*", transport: pieces[1] == "TCP" ? .tcp : .udp)
        default: match = .init(kind: .all, value: "*")
        }
        // The policy validator is the syntax authority for domains and all modeled match fields.
        let validation = RoutingRule(name: "迁移规则 \(ordinal)", priority: ordinal, match: match)
        let profile = NetworkProfile(name: "迁移语法检查", defaultAction: .block, rules: [validation])
        if PolicyValidator.validate(configuration: .init(profiles: [profile])).contains(where: { $0.severity == .error }) { return row(nil, target, display, .invalidRule) }
        return row(match, target, display, targetIssue)
    }

    private static func validCIDR(_ value: String, ipv6: Bool) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[1].isEmpty, parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
              let prefix = Int(parts[1]), (0...(ipv6 ? 128 : 32)).contains(prefix) else { return false }
        let host = String(parts[0])
        if ipv6 {
            var address = in6_addr()
            return host.withCString { inet_pton(AF_INET6, $0, &address) } == 1
        }
        var address = in_addr()
        return host.withCString { inet_pton(AF_INET, $0, &address) } == 1
    }
}
