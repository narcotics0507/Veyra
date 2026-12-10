import Foundation
import NetworkPolicy

/// Closed diagnostics only. Source strings, paths, parser excerpts and credentials never enter reports.
public enum ClashMigrationIssue: String, Sendable, CaseIterable {
    case unsupportedRule, invalidRule, missingTarget, unavailableNode, groupSelectionRequired
    case unsupportedGroup, groupCycle, missingMember, ambiguousReference, duplicateActiveMatch
    case dnsReviewRequired, defaultBlockReviewRequired, exclusionReviewRequired, rejectedNodesReviewRequired
    case noRules, invalidScene, policyConflict

    public var message: String {
        switch self {
        case .unsupportedRule: "此规则语法尚不能忠实迁移；必须明确排除并确认路由变化。"
        case .invalidRule: "规则字段、地址族或选项无效；不会猜测或忽略条件。"
        case .missingTarget: "规则目标不在此独立文件中；不会读取提供商、缓存或其他客户端。"
        case .unavailableNode: "目标节点不受支持或缺少有效凭据；请明确映射至可用节点，或排除此规则。"
        case .groupSelectionRequired: "选择组没有可确认的当前选择；请明确选择成员，不会默认使用第一个。"
        case .unsupportedGroup: "动态测速、回退、负载均衡和链式组不能忠实转换为静态出口；相关规则必须排除。"
        case .groupCycle: "策略组存在循环或嵌套过深；相关规则不能迁移。"
        case .missingMember: "策略组包含缺失成员、提供商或未支持的关键选项。"
        case .ambiguousReference: "源名称重复或与内置目标冲突，无法唯一解析引用。"
        case .duplicateActiveMatch: "现有规则校验器不接受重复匹配；源顺序与重复项已保留，请明确排除冲突行。"
        case .dnsReviewRequired: "源 DNS 不会应用；请选择并明确确认新场景的默认 DNS。"
        case .defaultBlockReviewRequired: "保留规则没有无条件 MATCH；请确认未命中流量默认阻断。"
        case .exclusionReviewRequired: "排除规则或替换节点会改变路由；请明确确认这一变化。"
        case .rejectedNodesReviewRequired: "部分源节点不能迁移；请确认未迁移节点，不会保留其凭据。"
        case .noRules: "至少保留一条可迁移的启用规则，不能创建全部禁用的伪迁移。"
        case .invalidScene: "请填写有效且不与现有场景重复的新场景名称。"
        case .policyConflict: "迁移结果与当前策略校验约束冲突；尚未保存任何内容。"
        }
    }
}

public enum ClashMigrationError: Error, LocalizedError, Sendable {
    case invalidDocument, invalidFile, inputTooLarge, blocked(ClashMigrationIssue)
    public var errorDescription: String? {
        switch self {
        case .invalidDocument: "请选择独立的 Clash / Mihomo YAML 配置；不会加载外部引用。"
        case .invalidFile: "无法读取此文件；请选择不超过 2 MiB 的本地 UTF-8 普通文件。"
        case .inputTooLarge: "迁移文件超过 2 MiB 限制。"
        case let .blocked(issue): issue.message
        }
    }
}

public enum ClashMigrationTarget: Hashable, Sendable {
    case direct, reject, node(UUID), group(UUID), unresolved
}

public struct ClashMigrationNode: Identifiable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let id: UUID
    public let name: String
    public let imported: ImportedNode?
    public var description: String { "ClashMigrationNode(redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["value": "redacted"]) }
}

public struct ClashMigrationMember: Identifiable, Sendable {
    public let id: UUID
    public let name: String
    public let target: ClashMigrationTarget
}

public struct ClashMigrationGroup: Identifiable, Sendable {
    public let id: UUID
    public let name: String
    public let isSelect: Bool
    public let members: [ClashMigrationMember]
    public internal(set) var issue: ClashMigrationIssue?
}

public struct ClashMigrationRule: Identifiable, Sendable {
    public let id: UUID
    public let ordinal: Int
    /// Only an allowlisted rule kind; never an unknown source token.
    public let kind: String
    /// Actual domain/CIDR is visible only in the private review UI, never copyable diagnostics.
    public let match: RuleMatch?
    public let target: ClashMigrationTarget
    public let targetName: String
    public let issue: ClashMigrationIssue?
}

/// Ephemeral, deliberately not Codable. Raw reference names are discarded after exact lookup.
public struct ClashMigrationPreview: Identifiable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let id: UUID
    public let nodes: [ClashMigrationNode]
    public let groups: [ClashMigrationGroup]
    public let rules: [ClashMigrationRule]
    public let ignoredSettingCount: Int
    public var rejectedNodeCount: Int { nodes.filter { $0.imported == nil }.count }
    public var unsupportedRuleCount: Int { rules.filter { $0.issue != nil }.count }
    public var description: String { "ClashMigrationPreview(redacted)" }
    public var debugDescription: String { description }
    public var redactedDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["value": "redacted"]) }
    public var safeDiagnosticText: String {
        ["Veyra/0.5.0 Clash migration", "nodes=\(nodes.count)", "nodes.rejected=\(rejectedNodeCount)",
         "groups=\(groups.count)", "rules=\(rules.count)", "rules.unresolved=\(unsupportedRuleCount)",
         "settings.notApplied=\(ignoredSettingCount)"].joined(separator: "\n")
    }
}

public struct ClashMigrationReview: Sendable, CustomStringConvertible, CustomReflectable {
    /// Group UUID -> explicit member UUID, never an inferred first member.
    public var groupSelections: [UUID: UUID] = [:]
    /// Rejected source node UUID -> valid source node UUID. No existing endpoint is mutated.
    public var nodeMappings: [UUID: UUID] = [:]
    public var excludedRuleIDs: Set<UUID> = []
    public var acknowledgeRoutingChanges = false
    public var acknowledgeDNSChange = false
    public var acknowledgeDefaultBlock = false
    public var acknowledgeRejectedNodes = false
    public init() {}
    public var description: String { "ClashMigrationReview(redacted)" }
    public var redactedDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["value": "redacted"]) }
}

public struct ClashMigrationPlan: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let nodes: [ProxyEndpoint]
    public let profile: NetworkProfile
    private let secrets: [String: String]
    init(nodes: [ProxyEndpoint], profile: NetworkProfile, secrets: [String: String]) {
        self.nodes = nodes; self.profile = profile; self.secrets = secrets
    }
    public func secretValues() -> [String: String] { secrets }
    public var description: String { "ClashMigrationPlan(redacted)" }
    public var debugDescription: String { description }
    public var redactedDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["value": "redacted"]) }
}
