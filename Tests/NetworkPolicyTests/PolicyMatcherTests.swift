import Foundation
import XCTest
@testable import NetworkPolicy

final class PolicyMatcherTests: XCTestCase {
    func testPriorityWinsOverInputPositionAndSpecificity() {
        let suffix = RoutingRule(name: "通用拒绝", priority: 20, match: RuleMatch(value: "example.com"), action: .block)
        let exception = RoutingRule(name: "例外直连", priority: 10, match: RuleMatch(kind: .domain, value: "safe.example.com"))
        let profile = NetworkProfile(name: "测试", rules: [suffix, exception])
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "safe.example.com"), profile: profile).ruleID, exception.id)
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "other.example.com"), profile: profile).ruleID, suffix.id)
        var reversedPriority = exception
        reversedPriority.priority = 30
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "safe.example.com"), profile: NetworkProfile(name: "测试", rules: [suffix, reversedPriority])).ruleID, suffix.id)
    }

    func testEqualPrioritiesRetainOriginalArrayOrder() {
        let a = RoutingRule(name: "后缀", priority: 1, match: RuleMatch(value: "example.com"), action: .block)
        let b = RoutingRule(name: "精确", priority: 1, match: RuleMatch(kind: .domain, value: "safe.example.com"))
        let request = RequestContext(domain: "safe.example.com")
        XCTAssertEqual(PolicyMatcher.evaluate(request: request, profile: NetworkProfile(name: "测试", rules: [a, b])).ruleID, a.id)
        XCTAssertEqual(PolicyMatcher.evaluate(request: request, profile: NetworkProfile(name: "测试", rules: [b, a])).ruleID, b.id)
    }

    func testSuffixUsesLabelBoundaryAndCaseAndRootDotNormalization() {
        let rule = RoutingRule(name: "后缀", priority: 1, match: RuleMatch(value: ".Example.COM."), action: .block)
        let profile = NetworkProfile(name: "测试", rules: [rule])
        for domain in ["example.com", "EXAMPLE.COM.", "a.example.com", "a.b.example.com."] {
            XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: domain), profile: profile).ruleID, rule.id, domain)
        }
        for domain in ["notexample.com", "example.com.evil", "aexample.com", "example..com", "", " example.com", "例子.example.com"] {
            XCTAssertNil(PolicyMatcher.evaluate(request: RequestContext(domain: domain), profile: profile).ruleID, domain)
        }
    }

    func testExactDomainDoesNotMatchSubdomains() {
        let rule = RoutingRule(name: "精确", priority: 1, match: RuleMatch(kind: .domain, value: "EXAMPLE.com."), action: .block)
        let profile = NetworkProfile(name: "测试", rules: [rule])
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "example.COM"), profile: profile).ruleID, rule.id)
        XCTAssertNil(PolicyMatcher.evaluate(request: RequestContext(domain: "a.example.com"), profile: profile).ruleID)
    }

    func testPortAndTransportAreConjunctionsNotAlternatives() {
        let rule = RoutingRule(name: "限制", priority: 1,
                               match: RuleMatch(value: "example.com", destinationPort: 443, transport: .tcp), action: .block)
        let profile = NetworkProfile(name: "测试", rules: [rule])
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "a.example.com"), profile: profile).ruleID, rule.id)
        for request in [RequestContext(domain: "a.example.com", port: 80),
                        RequestContext(domain: "a.example.com", transport: .udp),
                        RequestContext(domain: "other.com"),
                        RequestContext(domain: "a.example.com", transport: .any)] {
            XCTAssertNil(PolicyMatcher.evaluate(request: request, profile: profile).ruleID)
        }
    }

    func testIPv4CIDRBoundariesAndHostBitCanonicalization() {
        let rule = RoutingRule(name: "网段", priority: 1, match: RuleMatch(kind: .ipCIDR, value: "192.0.2.123/24"), action: .block)
        let profile = NetworkProfile(name: "测试", rules: [rule])
        for ip in ["192.0.2.0", "192.0.2.1", "192.0.2.255"] {
            XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(destinationIP: ip), profile: profile).ruleID, rule.id, ip)
        }
        for ip in ["192.0.1.255", "192.0.3.0", "192.0.2.256", "::ffff:192.0.2.1", ""] {
            XCTAssertNil(PolicyMatcher.evaluate(request: RequestContext(destinationIP: ip), profile: profile).ruleID, ip)
        }
    }

    func testIPv6CIDRAndZeroAndFullWidthPrefixes() {
        let tests: [(String, String, Bool)] = [
            ("2001:db8::1/32", "2001:DB8:ffff::1", true),
            ("2001:db8::/32", "2001:db9::1", false),
            ("2001:db8::/32", "192.0.2.1", false),
            ("::/0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("::1/128", "::1", true), ("::1/128", "::2", false),
            ("0.0.0.0/0", "255.255.255.255", true),
            ("192.0.2.1/32", "192.0.2.1", true), ("192.0.2.1/32", "192.0.2.2", false)
        ]
        for (network, ip, expected) in tests {
            let rule = RoutingRule(name: "IP", priority: 1, match: RuleMatch(kind: .ipCIDR, value: network), action: .block)
            let decision = PolicyMatcher.evaluate(request: RequestContext(destinationIP: ip), profile: NetworkProfile(name: "测试", rules: [rule]))
            XCTAssertEqual(decision.ruleID == rule.id, expected, "\(network) / \(ip)")
        }
    }

    func testDisabledRulesAreSkippedAndDefaultsAreExplicit() {
        let rule = RoutingRule(name: "停用", enabled: false, priority: Int.min,
                               match: RuleMatch(kind: .all, value: "*"), action: .block)
        let proxy = UUID()
        let profile = NetworkProfile(name: "测试", defaultAction: .proxy, defaultProxyID: proxy, rules: [rule])
        let decision = PolicyMatcher.evaluate(request: RequestContext(domain: "example.com"), profile: profile)
        XCTAssertNil(decision.ruleID)
        XCTAssertEqual(decision.action, .proxy)
        XCTAssertEqual(decision.proxyID, proxy)
        XCTAssertTrue(decision.explanation.contains("本地模拟"))
    }

    func testMissingProxyAndDNSReferencesFailClosed() {
        let request = RequestContext(domain: "example.com")
        XCTAssertEqual(PolicyMatcher.evaluate(request: request, profile: NetworkProfile(name: "测试", defaultAction: .proxy)).action, .block)
        let rule = RoutingRule(name: "缺少代理", priority: 1, match: RuleMatch(value: "example.com"), action: .proxy)
        let decision = PolicyMatcher.evaluate(request: request, profile: NetworkProfile(name: "测试", rules: [rule]))
        XCTAssertEqual(decision.action, .block)
        XCTAssertEqual(decision.ruleID, rule.id)
        XCTAssertNil(decision.proxyID)
        var missingDNS = rule
        missingDNS.action = .direct
        missingDNS.dnsPolicyID = UUID()
        XCTAssertEqual(PolicyMatcher.evaluate(request: request, profile: NetworkProfile(name: "测试", rules: [missingDNS])).action, .block)
    }

    func testDNSUsesMostSpecificZoneIndependentlyOfListOrder() {
        let root = DNSPolicy(name: "根", domains: ["."], mode: .publicOnly)
        let parent = DNSPolicy(name: "父", domains: ["example.com"], mode: .publicOnly)
        let child = DNSPolicy(name: "子", domains: ["CORP.EXAMPLE.COM."], mode: .internalOnly, internalResolvers: ["192.0.2.53"], publicResolvers: [])
        let profile = NetworkProfile(name: "测试", dnsPolicies: [root, child, parent])
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "a.corp.example.com"), profile: profile).dnsPolicyID, child.id)
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "example.com"), profile: profile).dnsPolicyID, parent.id)
        XCTAssertEqual(PolicyMatcher.evaluate(request: RequestContext(domain: "notexample.com"), profile: profile).dnsPolicyID, root.id)
    }

    func testApplicationIdentitySimulationIsNotProcessNameOrPath() {
        let rule = RoutingRule(name: "应用", priority: 1,
                               match: RuleMatch(kind: .application, value: "com.apple.Safari"), action: .block)
        let profile = NetworkProfile(name: "测试", rules: [rule])
        let decision = PolicyMatcher.evaluate(request: RequestContext(application: "COM.APPLE.SAFARI"), profile: profile)
        XCTAssertEqual(decision.ruleID, rule.id)
        XCTAssertTrue(decision.explanation.contains("未验证真实进程"))
        for application in ["Safari", "/Applications/Safari.app", "com.apple.Safari.evil"] {
            XCTAssertNil(PolicyMatcher.evaluate(request: RequestContext(application: application), profile: profile).ruleID)
        }
    }

    func testInvalidRequestPortIsRejectedInsteadOfDefaultingDirect() {
        let decision = PolicyMatcher.evaluate(request: RequestContext(port: 0), profile: NetworkProfile(name: "测试"))
        XCTAssertEqual(decision.action, .block)
    }

    func testDNSFallbackPermitsOnlyNetworkUnreachable() {
        for mode in DNSMode.allCases {
            let policy = DNSPolicy(name: "DNS", domains: ["example.com"], mode: mode, internalResolvers: ["192.0.2.53"])
            for outcome in [DNSOutcome.answer, .unreachable, .nxdomain, .refused, .servfail] {
                XCTAssertEqual(policy.permitsPublicFallback(after: outcome), mode == .internalFirst && outcome == .unreachable)
            }
        }
        let noPublic = DNSPolicy(name: "无回退", domains: ["example.com"], internalResolvers: ["192.0.2.53"], publicResolvers: [])
        XCTAssertFalse(noPublic.permitsPublicFallback(after: .unreachable))
    }
}
