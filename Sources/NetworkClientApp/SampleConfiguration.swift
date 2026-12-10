import Foundation
import NetworkPolicy

extension AppConfiguration {
    static var example: AppConfiguration {
        let proxy = ProxyEndpoint(name: "示例出口", host: "127.0.0.1", port: 1080)
        let company = DNSPolicy(
            name: "办公域名 · 内网优先",
            domains: ["example.corp"],
            internalResolvers: ["192.0.2.53", "192.0.2.54"],
            publicResolvers: ["tls://223.5.5.5"]
        )
        let privateDNS = DNSPolicy(
            name: "内部服务 · 禁止公网查询",
            domains: ["internal.example"], mode: .internalOnly,
            internalResolvers: ["192.0.2.53"], publicResolvers: []
        )
        let publicDNS = DNSPolicy(
            name: "公开服务 · 公网解析",
            domains: ["status.example.corp"], mode: .publicOnly,
            publicResolvers: ["tls://223.5.5.5"]
        )
        let defaultDNS = DNSPolicy(
            name: "默认解析 · 公网上游", domains: ["."], mode: .publicOnly,
            publicResolvers: ["tls://223.5.5.5"]
        )
        let office = NetworkProfile(
            name: "办公网络", context: .office,
            rules: [
                RoutingRule(name: "公开状态页", priority: 10, match: RuleMatch(kind: .domainSuffix, value: "status.example.corp"), dnsPolicyID: publicDNS.id),
                RoutingRule(name: "公司服务", priority: 20, match: RuleMatch(value: "example.corp"), dnsPolicyID: company.id),
                RoutingRule(name: "内部服务", priority: 30, match: RuleMatch(value: "internal.example"), dnsPolicyID: privateDNS.id),
                RoutingRule(name: "开发工具", enabled: false, priority: 40, match: RuleMatch(kind: .application, value: "com.example.editor"), action: .proxy, proxyID: proxy.id),
                RoutingRule(name: "外部文档", priority: 50, match: RuleMatch(value: "docs.example.net"), action: .proxy, proxyID: proxy.id),
                RoutingRule(name: "私有地址", priority: 60, match: RuleMatch(kind: .ipCIDR, value: "10.0.0.0/8")),
                RoutingRule(name: "阻止追踪", priority: 70, match: RuleMatch(value: "tracker.example.net"), action: .block)
            ],
            dnsPolicies: [company, privateDNS, publicDNS, defaultDNS]
        )
        var external = office
        external.id = UUID()
        external.name = "外出网络"
        external.context = .external
        external.dnsPolicies = office.dnsPolicies.map { policy in
            var copy = policy
            if copy.mode == .internalFirst {
                copy.mode = .publicOnly
                copy.name = "办公域名 · 公网解析"
                copy.internalResolvers = []
            }
            return copy
        }
        return AppConfiguration(
            proxies: [proxy], profiles: [office, external],
            automations: [
                AutomationRule(name: "进入办公网络", context: .office, wifiSSID: "Example Office", profileID: office.id),
                AutomationRule(name: "离开办公网络", context: .external, profileID: external.id)
            ],
            selectedProfileID: office.id
        )
    }
}
