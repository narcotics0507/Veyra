import Foundation

/// Pure tri-state matching. A non-selected result always means retain the current profile.
public enum AutomationMatcher {
    public static func evaluate(rule: AutomationRule, facts: NetworkFacts) -> AutomationEvaluation {
        guard rule.enabled else { return .init(result: .notMatched, reasons: ["规则已停用。"] ) }
        guard !rule.requiresReview, let group = rule.conditions, !group.conditions.isEmpty else {
            return .init(result: .unknown, reasons: ["条件为空或旧规则尚待确认；不会自动切换。"])
        }
        guard group.conditions.count <= 32 else {
            return .init(result: .unknown, reasons: ["条件数量超出安全上限。"])
        }
        let evaluations: [AutomationEvaluation] = group.conditions.map { condition in
            switch condition {
            case .interface(let expected):
                guard let actual = facts.interface else { return .init(result: .unknown, reasons: ["网络接口信息不可用。"]) }
                return .init(result: actual == expected ? .matched : .notMatched, reasons: ["已比较网络接口类型。"])
            case .ssid(let expected), .otherSSID(let expected):
                guard !expected.isEmpty, expected.utf8.count <= 32,
                      PolicySyntax.isSafeText(expected, maximum: 32),
                      facts.interface != .offline, let actual = facts.ssid, !actual.isEmpty else {
                    return .init(result: .unknown, reasons: ["Wi-Fi 名称不可用或条件无效；不会猜测位置。"])
                }
                let equal = actual.utf8.elementsEqual(expected.utf8)
                let matches = if case .otherSSID = condition { !equal } else { equal }
                return .init(result: matches ? .matched : .notMatched, reasons: ["已比较 Wi-Fi 名称。"])
            case .reachable(let host, let port):
                guard PolicySyntax.host(host) != nil, PolicySyntax.port(port) else {
                    return .init(result: .unknown, reasons: ["连通性条件无效。"])
                }
                return .init(result: facts.probeResults[NetworkFacts.probeKey(host: host, port: port)] ?? .unknown,
                             reasons: ["仅使用已提供的连通性观测；本函数不发起探测。"])
            }
        }
        let truths = evaluations.map(\.result)
        let truth: ConditionTruth
        switch group.mode {
        case .all:
            truth = truths.contains(.notMatched) ? .notMatched : (truths.contains(.unknown) ? .unknown : .matched)
        case .any:
            truth = truths.contains(.matched) ? .matched : (truths.contains(.unknown) ? .unknown : .notMatched)
        }
        return .init(result: truth, reasons: evaluations.flatMap(\.reasons))
    }

    public static func select(rules: [AutomationRule], profiles: [NetworkProfile], facts: NetworkFacts) -> AutomationSelection {
        let enabled = rules.filter(\.enabled)
        guard !enabled.isEmpty else {
            return .init(state: rules.isEmpty ? .noMatch : .disabled, reason: "暂无启用的自动化规则。")
        }
        let profileIDs = Set(profiles.map(\.id))
        guard profileIDs.count == profiles.count, Set(rules.map(\.id)).count == rules.count,
              enabled.count <= 1_000 else {
            return .init(state: .unknown, reason: "标识重复或规则数量超限；保留当前方案。")
        }
        let configured = enabled.filter { !$0.requiresReview && $0.conditions?.conditions.isEmpty == false }
        guard !configured.isEmpty else {
            return .init(state: .noMatch, reason: "设置好 Wi-Fi 或其他条件后会自动切换。")
        }
        let evaluated = configured.map { rule in
            (rule, profileIDs.contains(rule.profileID) ? evaluate(rule: rule, facts: facts).result : .unknown)
        }
        let matched = evaluated.filter { $0.1 == .matched }.map(\.0)
        guard let priority = matched.map(\.priority).min() else {
            return evaluated.contains { $0.1 == .unknown }
                ? .init(state: .unknown, reason: "等待识别当前网络。")
                : .init(state: .noMatch, reason: "当前网络没有匹配的场景。")
        }
        let winning = matched.filter { $0.priority == priority }
        let ids = winning.map(\.id)
        guard Set(winning.map(\.profileID)).count == 1 else {
            return .init(state: .conflict, matchingRuleIDs: ids, reason: "多条同优先级规则指向不同场景。")
        }
        // An unknown higher-priority candidate may supersede the apparent winner.
        guard !evaluated.contains(where: { $0.1 == .unknown && $0.0.priority <= priority }) else {
            return .init(state: .unknown, matchingRuleIDs: ids, reason: "正在确认其他可能匹配的网络条件。")
        }
        return .init(state: .selected, profileID: winning[0].profileID, matchingRuleIDs: ids,
                     reason: "当前网络已匹配场景。")
    }
}
