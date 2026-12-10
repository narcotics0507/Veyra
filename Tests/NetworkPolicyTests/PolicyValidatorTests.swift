import Foundation
import XCTest
@testable import NetworkPolicy

final class PolicyValidatorTests: XCTestCase {
    private func errors(_ profile: NetworkProfile, proxies: [ProxyEndpoint] = []) -> [ValidationIssue] {
        PolicyValidator.validate(profile: profile, proxies: proxies).filter { $0.severity == .error }
    }

    func testPublicContractAndStableIssueIDs() {
        let issue = ValidationIssue(id: "test", severity: .warning, message: "测试")
        XCTAssertEqual(issue.severity.rawValue, "warning")
        XCTAssertEqual(ValidationSeverity.error.rawValue, "error")
        XCTAssertEqual(issue, ValidationIssue(id: "test", severity: .warning, message: "测试"))
        let profile = NetworkProfile(name: "", defaultAction: .proxy)
        let first = PolicyValidator.validate(profile: profile, proxies: [])
        XCTAssertEqual(first, PolicyValidator.validate(profile: profile, proxies: []))
        XCTAssertEqual(Set(first.map(\.id)).count, first.count)
        let all = RoutingRule(name: "全部", priority: 1, match: RuleMatch(kind: .all, value: "*"))
        let broken = NetworkProfile(name: "", rules: [all, all, all])
        let configurationIssues = PolicyValidator.validate(configuration: AppConfiguration(profiles: [broken]))
        XCTAssertEqual(Set(configurationIssues.map(\.id)).count, configurationIssues.count)
    }

    func testDefaultDirectAndAnonymousProxyAreValid() {
        let proxy = ProxyEndpoint(name: "匿名代理", host: "127.0.0.1")
        XCTAssertTrue(errors(NetworkProfile(name: "默认"), proxies: [proxy]).isEmpty)
        XCTAssertTrue(errors(NetworkProfile(name: "拒绝", defaultAction: .block)).isEmpty)
    }

    func testPortsAndHostsAreStrictlyValidated() {
        for port in [Int.min, -1, 0, 65536, Int.max] {
            XCTAssertFalse(errors(NetworkProfile(name: "测试"), proxies: [ProxyEndpoint(name: "代理", host: "localhost", port: port)]).isEmpty)
        }
        for host in ["", "256.1.1.1", "127.01.1.1", "https://example.com", "example.com:80", "a..com", "-a.com", "a_.com", "例子.中国", "a\nmode: global", "a\u{0}b", "a\u{202E}b"] {
            XCTAssertFalse(errors(NetworkProfile(name: "测试"), proxies: [ProxyEndpoint(name: "代理", host: host)]).isEmpty, host)
        }
        for host in ["EXAMPLE.com.", "localhost", "xn--fsqu00a.xn--fiqs8s", "::1", "2001:db8::1", "192.0.2.1"] {
            XCTAssertTrue(errors(NetworkProfile(name: "测试"), proxies: [ProxyEndpoint(name: "代理", host: host)]).isEmpty, host)
        }
    }

    func testDuplicateIdentifiersAndNames() {
        let id = UUID()
        let proxies = [ProxyEndpoint(id: id, name: "Proxy", host: "localhost"),
                       ProxyEndpoint(id: id, name: " proxy ", host: "localhost")]
        let issues = PolicyValidator.validate(profile: NetworkProfile(name: "测试"), proxies: proxies)
        XCTAssertTrue(issues.contains { $0.id.hasSuffix(".id") && $0.severity == .error })
        XCTAssertTrue(issues.contains { $0.id.hasSuffix("name.duplicate") && $0.severity == .warning })
        let rule = RoutingRule(name: "规则", priority: 1, match: RuleMatch(value: "example.com"))
        XCTAssertTrue(errors(NetworkProfile(name: "测试", rules: [rule, rule])).contains { $0.id.hasSuffix(".id") })
        let dns = DNSPolicy(name: "DNS", domains: ["example.com"], mode: .publicOnly)
        XCTAssertTrue(errors(NetworkProfile(name: "测试", dnsPolicies: [dns, dns])).contains { $0.id.hasSuffix(".id") })
    }

    func testEveryReferenceIsCheckedEvenWhenDisabled() {
        let rule = RoutingRule(name: "停用规则", enabled: false, priority: 1,
                               match: RuleMatch(value: "example.com"), action: .proxy,
                               proxyID: UUID(), dnsPolicyID: UUID())
        let issues = errors(NetworkProfile(name: "测试", defaultAction: .proxy, defaultProxyID: UUID(), rules: [rule]))
        XCTAssertTrue(issues.contains { $0.id.hasSuffix(".defaultProxyID") })
        XCTAssertTrue(issues.contains { $0.id.hasSuffix(".proxyID") })
        XCTAssertTrue(issues.contains { $0.id.hasSuffix(".dnsPolicyID") })
    }

    func testProxyActionsRequireExplicitReferences() {
        XCTAssertFalse(errors(NetworkProfile(name: "测试", defaultAction: .proxy)).isEmpty)
        let rule = RoutingRule(name: "代理", priority: 1, match: RuleMatch(value: "example.com"), action: .proxy)
        XCTAssertTrue(errors(NetworkProfile(name: "测试", rules: [rule])).contains { $0.id.hasSuffix("proxyID.required") })
    }

    func testDNSOverlapAllowsSpecificZonesButRejectsExactNormalizedDuplicates() {
        let parent = DNSPolicy(name: "父域", domains: ["Example.com."], mode: .publicOnly)
        let child = DNSPolicy(name: "子域", domains: ["corp.example.com"], mode: .internalOnly,
                              internalResolvers: ["192.0.2.53"], publicResolvers: [])
        XCTAssertTrue(errors(NetworkProfile(name: "测试", dnsPolicies: [parent, child])).isEmpty)
        var duplicate = child
        duplicate.domains = ["example.COM"]
        XCTAssertTrue(errors(NetworkProfile(name: "测试", dnsPolicies: [parent, duplicate])).contains { $0.id.hasSuffix(".duplicate") })
        var repeated = parent
        repeated.domains = ["example.com", "example.com."]
        XCTAssertFalse(errors(NetworkProfile(name: "测试", dnsPolicies: [repeated])).isEmpty)
    }

    func testTTLLimitsAndOrdering() {
        for (minimum, maximum) in [(-1, 60), (61, 60), (0, 0), (0, -1), (1, 2_147_483_648)] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, minimumTTL: minimum, maximumTTL: maximum)
            XCTAssertTrue(errors(NetworkProfile(name: "测试", dnsPolicies: [dns])).contains { $0.id.hasSuffix(".ttl") })
        }
        for (minimum, maximum) in [(0, 1), (1, 60), (60, 60), (0, 2_147_483_647)] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, minimumTTL: minimum, maximumTTL: maximum)
            XCTAssertTrue(errors(NetworkProfile(name: "测试", dnsPolicies: [dns])).isEmpty)
        }
    }

    func testResolverSyntaxAndDuplicateNormalization() {
        for resolver in ["192.0.2.53", "192.0.2.53:5353", "dns://192.0.2.53", "tls://223.5.5.5", "tls://[2606:4700:4700::1111]:853", "2001:db8::53", "https://dns.example/dns-query", "tcp://192.0.2.53", "dns.example"] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: [resolver])
            XCTAssertTrue(errors(NetworkProfile(name: "测试", dnsPolicies: [dns])).isEmpty, resolver)
        }
        for resolver in ["", "tls://", "tls://1.1.1.1:0", "1.1.1.1:65536", "tls://[::1", "tls://::1:853", "dns://a b", "dns://a\n}", "https://dns.example/dns-query?token=secret", "tls://u:p@1.1.1.1", "tls://1.1.1.1#sni", "udp://1.1.1.1/path", "tls://1.1.1.1\u{0}", "ftp://1.1.1.1"] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: [resolver])
            XCTAssertFalse(errors(NetworkProfile(name: "测试", dnsPolicies: [dns])).isEmpty, resolver)
        }
        let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly,
                            publicResolvers: ["1.1.1.1", "dns://1.1.1.1:53"])
        XCTAssertTrue(errors(NetworkProfile(name: "测试", dnsPolicies: [dns])).contains { $0.id.hasSuffix(".duplicate") })
    }

    func testResolverModeRequirementsAndExplicitUnusedWarnings() {
        for mode in [DNSMode.internalFirst, .internalOnly, .publicOnly] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: mode, internalResolvers: [], publicResolvers: [])
            XCTAssertFalse(errors(NetworkProfile(name: "测试", dnsPolicies: [dns])).isEmpty)
        }
        let dns = DNSPolicy(name: "DNS", domains: ["corp"], mode: .internalOnly, internalResolvers: ["192.0.2.53"])
        let issues = PolicyValidator.validate(profile: NetworkProfile(name: "测试", dnsPolicies: [dns]), proxies: [])
        XCTAssertTrue(issues.contains { $0.severity == .warning && $0.message.contains("绝不使用") })
        XCTAssertFalse(issues.contains { $0.severity == .error })
    }

    func testMatchSyntaxAndInjection() {
        let cases: [(MatchKind, String)] = [(.domain, "*.example.com"), (.domainSuffix, "*example.com"),
            (.domain, "a\nMATCH,DIRECT"), (.application, "/Applications/App.app"),
            (.ipCIDR, "192.0.2.0/33"), (.ipCIDR, "2001:db8::/129"), (.ipCIDR, "10.0.0.1"),
            (.ipCIDR, "10.0.0.1/+8"), (.all, "example.com")]
        for (kind, value) in cases {
            let rule = RoutingRule(name: "规则", priority: 1, match: RuleMatch(kind: kind, value: value))
            XCTAssertTrue(errors(NetworkProfile(name: "测试", rules: [rule])).contains { $0.id.hasSuffix(".match") }, value)
        }
        let rule = RoutingRule(name: "规则", priority: 1, match: RuleMatch(value: "example.com", destinationPort: 0))
        XCTAssertTrue(errors(NetworkProfile(name: "测试", rules: [rule])).contains { $0.id.hasSuffix(".port") })
    }

    func testDuplicateSemanticRulesAndStablePriorityWarnings() {
        let a = RoutingRule(name: "前", priority: 10, match: RuleMatch(value: ".Example.com."))
        let b = RoutingRule(name: "后", priority: 10, match: RuleMatch(value: "example.COM"), action: .block)
        let issues = PolicyValidator.validate(profile: NetworkProfile(name: "测试", rules: [a, b]), proxies: [])
        XCTAssertTrue(issues.contains { $0.id.hasSuffix("duplicateMatch") && $0.severity == .error })
        XCTAssertTrue(issues.contains { $0.id.hasSuffix("priority") && $0.severity == .warning })
        var disabled = b
        disabled.enabled = false
        XCTAssertTrue(errors(NetworkProfile(name: "测试", rules: [a, disabled])).isEmpty)
        let ipA = RoutingRule(name: "网段一", priority: 1, match: RuleMatch(kind: .ipCIDR, value: "192.0.2.23/24"))
        let ipB = RoutingRule(name: "网段二", priority: 2, match: RuleMatch(kind: .ipCIDR, value: "192.0.2.0/24"))
        XCTAssertFalse(errors(NetworkProfile(name: "测试", rules: [ipA, ipB])).isEmpty)
    }

    func testApplicationRulesAndCredentialsHaveExplicitWarnings() {
        let rule = RoutingRule(name: "应用", enabled: false, priority: 1,
                               match: RuleMatch(kind: .application, value: "com.apple.Safari"))
        let proxy = ProxyEndpoint(name: "代理", host: "localhost", credentialReference: "keychain:private-secret")
        let issues = PolicyValidator.validate(profile: NetworkProfile(name: "测试", rules: [rule]), proxies: [proxy])
        XCTAssertFalse(issues.contains { $0.severity == .error })
        XCTAssertTrue(issues.contains { $0.id.hasSuffix(".application") })
        XCTAssertTrue(issues.contains { $0.message.contains("不包含密码") })
        XCTAssertFalse(issues.map(\.message).joined().contains("private-secret"))
    }

    func testSchemaSelectionAutomationAndDefaults() {
        let empty = PolicyValidator.validate(configuration: AppConfiguration())
        XCTAssertFalse(empty.contains { $0.severity == .error })
        XCTAssertTrue(empty.contains { $0.id == "profiles.empty" })
        let profile = NetworkProfile(name: "默认")
        let automation = AutomationRule(name: "自动", context: .office, wifiSSID: "办公室", profileID: UUID())
        let config = AppConfiguration(schemaVersion: 3, profiles: [profile, profile],
                                      automations: [automation, automation], selectedProfileID: UUID())
        let issues = PolicyValidator.validate(configuration: config)
        for id in ["schemaVersion", "selectedProfileID", "profiles[1].id", "automations[1].id", "automations[0].profileID", "automations[1].ambiguous"] {
            XCTAssertTrue(issues.contains { $0.id == id && $0.severity == .error }, id)
        }
        let valid = AppConfiguration(profiles: [profile], selectedProfileID: profile.id)
        XCTAssertFalse(PolicyValidator.validate(configuration: valid).contains { $0.severity == .error })
        let badSSID = AutomationRule(name: "自动", context: .office, wifiSSID: String(repeating: "中", count: 11), profileID: profile.id)
        XCTAssertTrue(PolicyValidator.validate(configuration: AppConfiguration(profiles: [profile], automations: [badSSID])).contains { $0.id.hasSuffix("wifiSSID") })
    }

    func testUnsafeMetadataIsRejectedButQuotedNamesAreAllowed() {
        for name in ["", " ", "a\n{}", "a\u{2028}b", "a\u{202E}b"] {
            XCTAssertFalse(errors(NetworkProfile(name: name)).isEmpty)
        }
        XCTAssertTrue(errors(NetworkProfile(name: "方案 \"引号\" : {} # 注释")).isEmpty)
    }
}
