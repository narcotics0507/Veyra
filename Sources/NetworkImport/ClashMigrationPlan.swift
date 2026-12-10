import Foundation
import NetworkPolicy

extension ClashMigrationParser {
    /// Issues follow source row IDs so exclusions never shift or silently change another rule.
    public static func ruleIssues(preview: ClashMigrationPreview, review: ClashMigrationReview) -> [UUID: ClashMigrationIssue] {
        var issues: [UUID: ClashMigrationIssue] = [:]
        var checked: [ClashMigrationRule] = []
        for rule in preview.rules where !review.excludedRuleIDs.contains(rule.id) {
            if let issue = rule.issue { issues[rule.id] = issue; continue }
            guard rule.match != nil else { issues[rule.id] = .invalidRule; continue }
            do {
                let target = try resolve(rule.target, preview: preview, review: review, path: [])
                if case let .node(id) = target, let node = preview.nodes.first(where: { $0.id == id })?.imported?.proxy,
                   [.http, .https].contains(node.kind), rule.match?.transport != .tcp {
                    issues[rule.id] = .policyConflict; continue
                }
            }
            catch let ClashMigrationError.blocked(issue) { issues[rule.id] = issue; continue }
            catch { issues[rule.id] = .missingTarget; continue }
            checked.append(rule)
        }
        // Keep duplicate Clash rows intact. Report the existing active-rule validator's conflict.
        let rules = checked.compactMap { row -> RoutingRule? in
            guard let match = row.match else { return nil }
            return .init(name: "迁移规则 \(row.ordinal)", priority: row.ordinal, match: match)
        }
        let validation = PolicyValidator.validate(configuration: .init(profiles: [.init(name: "迁移检查", defaultAction: .block, rules: rules)]))
        let invalidFields = Set(validation.filter { $0.severity == .error }.map(\.id))
        for (index, row) in checked.enumerated() where invalidFields.contains("profiles[0].rules[\(index)].duplicateMatch") {
            issues[row.id] = .duplicateActiveMatch
        }
        return issues
    }

    public static func needsDefaultBlockAcknowledgement(preview: ClashMigrationPreview, review: ClashMigrationReview) -> Bool {
        !preview.rules.contains { row in
            guard !review.excludedRuleIDs.contains(row.id), let match = row.match else { return false }
            return row.kind == "MATCH" && match.kind == .all && match.destinationPort == nil && match.transport == .any
        }
    }

    public static func plan(preview: ClashMigrationPreview, review: ClashMigrationReview,
                            profileName: String, dnsResolvers: [String]) throws -> ClashMigrationPlan {
        let name = profileName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw ClashMigrationError.blocked(.invalidScene) }
        guard review.acknowledgeDNSChange, !dnsResolvers.isEmpty else { throw ClashMigrationError.blocked(.dnsReviewRequired) }
        guard review.excludedRuleIDs.isSubset(of: Set(preview.rules.map(\.id))),
              (review.excludedRuleIDs.isEmpty && review.nodeMappings.isEmpty) || review.acknowledgeRoutingChanges else { throw ClashMigrationError.blocked(.exclusionReviewRequired) }
        guard preview.rejectedNodeCount == 0 || review.acknowledgeRejectedNodes else { throw ClashMigrationError.blocked(.rejectedNodesReviewRequired) }
        let kept = preview.rules.filter { !review.excludedRuleIDs.contains($0.id) }
        guard !kept.isEmpty else { throw ClashMigrationError.blocked(.noRules) }
        if needsDefaultBlockAcknowledgement(preview: preview, review: review), !review.acknowledgeDefaultBlock { throw ClashMigrationError.blocked(.defaultBlockReviewRequired) }
        let issues = ruleIssues(preview: preview, review: review)
        if let first = kept.first(where: { issues[$0.id] != nil }), let issue = issues[first.id] { throw ClashMigrationError.blocked(issue) }

        var nodes: [ProxyEndpoint] = []
        var finalIDs: [UUID: UUID] = [:]
        var secrets: [String: String] = [:]
        for row in preview.nodes {
            guard let imported = row.imported else { continue }
            var node = imported.proxy
            node.id = UUID()
            node.sourceID = nil
            node.sourceIdentity = nil
            node.credentialReference = nil
            node.obfsPasswordReference = nil
            if let credential = imported.credentialValue() {
                let reference = "migration-node-\(UUID().uuidString)"
                node.credentialReference = reference
                secrets[reference] = credential
            }
            if let credential = imported.obfsCredentialValue() {
                let reference = "migration-obfs-\(UUID().uuidString)"
                node.obfsPasswordReference = reference
                secrets[reference] = credential
            }
            finalIDs[row.id] = node.id
            nodes.append(node)
        }
        var rules: [RoutingRule] = []
        for row in kept {
            guard let match = row.match else { throw ClashMigrationError.blocked(.invalidRule) }
            let target = try resolve(row.target, preview: preview, review: review, path: [])
            let action: RouteAction
            var proxyID: UUID?
            switch target {
            case .direct: action = .direct
            case .reject: action = .block
            case let .node(id):
                guard let finalID = finalIDs[id] else { throw ClashMigrationError.blocked(.unavailableNode) }
                action = .proxy; proxyID = finalID
            default: throw ClashMigrationError.blocked(.missingTarget)
            }
            rules.append(.init(name: "迁移规则 \(row.ordinal) · \(row.kind)", priority: row.ordinal,
                               match: match, action: action, proxyID: proxyID))
        }
        let dns = DNSPolicy(name: "迁移后默认 DNS", domains: ["."], mode: .publicOnly, publicResolvers: dnsResolvers)
        // MATCH remains an ordered rule, even in the middle. Never convert it to a reordered default.
        let profile = NetworkProfile(name: name, defaultAction: .block, rules: rules, dnsPolicies: [dns], icon: "arrow.triangle.branch", tint: "blue")
        let failures = PolicyValidator.validate(configuration: .init(proxies: nodes, profiles: [profile])).filter { $0.severity == .error }
        guard failures.isEmpty else {
            if failures.contains(where: { $0.id.contains(".dnsPolicies") }) { throw ClashMigrationError.blocked(.dnsReviewRequired) }
            if failures.contains(where: { $0.id == "profiles[0].name" }) { throw ClashMigrationError.blocked(.invalidScene) }
            throw ClashMigrationError.blocked(.policyConflict)
        }
        // A model-valid scene can still be impossible to compile (for example DoH or hostname
        // bootstrap DNS). Reject it now, before a user can persist an unusable migration.
        do {
            let dnsOnly = NetworkProfile(name: "迁移 DNS 检查", defaultAction: .block, dnsPolicies: [dns])
            _ = try ConfigurationCompiler.compile(profile: dnsOnly, proxies: [])
        } catch { throw ClashMigrationError.blocked(.dnsReviewRequired) }
        do { _ = try ConfigurationCompiler.compile(profile: profile, proxies: nodes) }
        catch { throw ClashMigrationError.blocked(.policyConflict) }
        return .init(nodes: nodes, profile: profile, secrets: secrets)
    }

    private static func resolve(_ target: ClashMigrationTarget, preview: ClashMigrationPreview, review: ClashMigrationReview,
                                path: Set<UUID>) throws -> ClashMigrationTarget {
        switch target {
        case .direct, .reject: return target
        case let .node(id):
            guard let node = preview.nodes.first(where: { $0.id == id }) else { throw ClashMigrationError.blocked(.missingTarget) }
            if node.imported != nil { return target }
            guard let mappedID = review.nodeMappings[id], mappedID != id,
                  let mapped = preview.nodes.first(where: { $0.id == mappedID }), mapped.imported != nil else { throw ClashMigrationError.blocked(.unavailableNode) }
            return .node(mappedID)
        case let .group(id):
            guard !path.contains(id), path.count < 32 else { throw ClashMigrationError.blocked(.groupCycle) }
            guard let group = preview.groups.first(where: { $0.id == id }) else { throw ClashMigrationError.blocked(.missingMember) }
            if let issue = group.issue { throw ClashMigrationError.blocked(issue) }
            guard group.isSelect else { throw ClashMigrationError.blocked(.unsupportedGroup) }
            guard let selected = review.groupSelections[id], let member = group.members.first(where: { $0.id == selected }) else { throw ClashMigrationError.blocked(.groupSelectionRequired) }
            var next = path; next.insert(id)
            return try resolve(member.target, preview: preview, review: review, path: next)
        case .unresolved: throw ClashMigrationError.blocked(.missingTarget)
        }
    }
}
