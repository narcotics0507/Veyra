import Foundation

/// Local simulation only. Application values are bundle identities, never process names.
public enum PolicyMatcher {
    public static func evaluate(request: RequestContext, profile: NetworkProfile) -> PolicyDecision {
        guard PolicySyntax.port(request.port) else {
            return blocked("请求目标端口无效，已在本地模拟中拒绝。")
        }
        let domain = PolicySyntax.domain(request.domain)
        let application = PolicySyntax.application(request.application)
        let ip = IPAddress(request.destinationIP)
        let defaultDNS = dnsPolicy(for: domain, profile: profile)
        for rule in PolicySyntax.orderedRules(profile.rules) {
            guard rule.match.destinationPort == nil || rule.match.destinationPort == request.port,
                  rule.match.transport == .any || rule.match.transport == request.transport else { continue }
            let matched: Bool
            switch rule.match.kind {
            case .mihomo:
                return PolicyDecision(ruleID: rule.id, ruleName: rule.name, action: .block, proxyID: nil, dnsPolicyID: defaultDNS,
                                      explanation: "这条条件由 Mihomo 判断，本地规则检查无法确认最终走向。",
                                      requiresEngine: true)
            case .domain:
                matched = domain != nil && domain == PolicySyntax.domain(rule.match.value)
            case .domainSuffix:
                if let domain, let suffix = PolicySyntax.domain(rule.match.value, suffix: true) {
                    matched = PolicySyntax.isWithin(domain, zone: suffix)
                } else { matched = false }
            case .domainWildcard:
                if let domain, let pattern = PolicySyntax.domainWildcard(rule.match.value) {
                    matched = PolicySyntax.wildcardMatches(domain, pattern: pattern)
                } else { matched = false }
            case .application:
                matched = application != nil && application == PolicySyntax.application(rule.match.value)
            case .ipCIDR:
                if let ip, let network = IPNetwork(rule.match.value) { matched = network.contains(ip) }
                else { matched = false }
            case .all:
                matched = rule.match.value.isEmpty || rule.match.value == "*"
            }
            guard matched else { continue }
            if rule.action == .proxy && rule.proxyID == nil {
                return blocked("命中代理规则但未指定代理，拒绝隐式降级直连。", rule: rule)
            }
            if let dnsID = rule.dnsPolicyID, !profile.dnsPolicies.contains(where: { $0.id == dnsID }) {
                return blocked("命中规则引用的 DNS 策略不存在，已拒绝。", rule: rule)
            }
            return PolicyDecision(
                ruleID: rule.id, ruleName: rule.name, action: rule.action,
                proxyID: rule.action == .proxy ? rule.proxyID : nil,
                dnsPolicyID: rule.dnsPolicyID ?? defaultDNS,
                explanation: "本地模拟命中规则“\(rule.name)”；优先级 \(rule.priority)，同值保持列表顺序。"
                    + (rule.match.kind == .application ? "应用身份仅为输入值模拟，未验证真实进程归属。" : "")
            )
        }
        if profile.defaultAction == .proxy && profile.defaultProxyID == nil {
            return blocked("默认路由要求代理但未指定代理，拒绝隐式降级直连。")
        }
        if profile.defaultAction == .proxy && profile.defaultProxyTCPOnly && request.transport != .tcp {
            return blocked("默认代理仅允许 TCP，其他协议明确拒绝；未降级直连。")
        }
        return PolicyDecision(
            ruleID: nil, ruleName: "默认路由", action: profile.defaultAction,
            proxyID: profile.defaultAction == .proxy ? profile.defaultProxyID : nil,
            dnsPolicyID: defaultDNS,
            explanation: "本地模拟未命中已启用规则，使用明确配置的默认路由；未改变系统网络。"
        )
    }

    private static func blocked(_ message: String, rule: RoutingRule? = nil) -> PolicyDecision {
        PolicyDecision(ruleID: rule?.id, ruleName: rule?.name ?? "安全拒绝", action: .block,
                       proxyID: nil, dnsPolicyID: nil, explanation: message)
    }

    private static func dnsPolicy(for domain: String?, profile: NetworkProfile) -> UUID? {
        guard let domain else { return nil }
        var best: (id: UUID, length: Int)?
        for policy in profile.dnsPolicies {
            for value in policy.domains {
                guard let zone = PolicySyntax.domain(value, root: true),
                      PolicySyntax.isWithin(domain, zone: zone) else { continue }
                let length = zone == "." ? 0 : zone.utf8.count
                if best == nil || length > best!.length { best = (policy.id, length) }
            }
        }
        return best?.id
    }
}
