import Foundation
import XCTest
@testable import NetworkPolicy

final class ConfigurationCompilerTests: XCTestCase {
    private let proxyID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!

    private func proxy(kind: ProxyKind = .socks5, credential: String? = nil) -> ProxyEndpoint {
        ProxyEndpoint(id: proxyID, name: "代理", kind: kind, host: "127.0.0.1", port: 1080, credentialReference: credential)
    }

    private func internalFirst(domains: [String] = ["example.corp"]) -> DNSPolicy {
        DNSPolicy(name: "内网优先", domains: domains, internalResolvers: ["192.0.2.53", "192.0.2.54"],
                  publicResolvers: ["tls://223.5.5.5"], minimumTTL: 1, maximumTTL: 60)
    }

    private func assertUnsupported(_ profile: NetworkProfile, proxies: [ProxyEndpoint] = [], contains: String,
                                   file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: profile, proxies: proxies), file: file, line: line) { error in
            guard let error = error as? CompilerError else {
                XCTFail("不是公开编译错误", file: file, line: line); return
            }
            guard case .unsupported = error else {
                XCTFail("预期不支持错误，实际为 \(error)", file: file, line: line); return
            }
            if !contains.isEmpty {
                XCTAssertTrue(error.localizedDescription.contains(contains), error.localizedDescription, file: file, line: line)
            }
        }
    }

    func testPublicCompiledConfigurationIsEquatableAndSendable() {
        let value = CompiledConfiguration(mihomo: "a", coreDNS: "b", warnings: ["预览"])
        func acceptSendable<T: Sendable>(_ value: T) -> T { value }
        XCTAssertEqual(acceptSendable(value), value)
    }

    func testSafeLocalListenersAndFailClosedDNSDefaults() throws {
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试"), proxies: [])
        for required in ["mixed-port: 17890", "allow-lan: false", "bind-address: \"127.0.0.1\"",
                         "external-controller: \"\"", "enable: false", "auto-route: false",
                         "listen: \"127.0.0.1:11053\"", "\"127.0.0.1:15353\"", "fallback: []", "\"MATCH,DIRECT\""] {
            XCTAssertTrue(value.mihomo.contains(required), required)
        }
        for forbidden in ["0.0.0.0", "9090", "8.8.8.8", "system://", "password:", "process-name", "PROCESS-NAME"] {
            XCTAssertFalse(value.mihomo.contains(forbidden), forbidden)
        }
        XCTAssertTrue(value.coreDNS.contains(".:15353"))
        XCTAssertTrue(value.coreDNS.contains("bind 127.0.0.1"))
        XCTAssertTrue(value.coreDNS.contains("rcode REFUSED"))
        XCTAssertFalse(value.coreDNS.contains("forward ."))
        XCTAssertTrue(value.warnings.contains { $0.contains("未通过实际") })
    }

    func testDefaultProxyAndRejectRoutesDoNotFallBackDirect() throws {
        let proxied = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", defaultAction: .proxy, defaultProxyID: proxyID), proxies: [proxy()])
        XCTAssertTrue(proxied.mihomo.hasSuffix("  - \"MATCH,proxy-00000000-0000-0000-0000-000000000001\"\n"))
        XCTAssertFalse(proxied.mihomo.contains("MATCH,DIRECT"))
        let blocked = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", defaultAction: .block), proxies: [])
        XCTAssertTrue(blocked.mihomo.hasSuffix("  - \"MATCH,REJECT\"\n"))
        XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", defaultAction: .proxy), proxies: [])) { error in
            guard case CompilerError.validationFailed = error else { return XCTFail("缺失代理必须校验失败") }
        }
    }

    func testSequentialInternalFirstTransportFailureOnlyFallbackAndTTL() throws {
        let profile = NetworkProfile(name: "测试", dnsPolicies: [internalFirst()])
        let value = try ConfigurationCompiler.compile(profile: profile, proxies: [])
        XCTAssertTrue(value.coreDNS.contains("forward . dns://192.0.2.53:53 dns://192.0.2.54:53 tls://223.5.5.5:853"))
        XCTAssertTrue(value.coreDNS.contains("policy sequential"))
        XCTAssertTrue(value.coreDNS.contains("max_fails 0"))
        XCTAssertTrue(value.coreDNS.contains("tls_servername dns.alidns.com"))
        XCTAssertTrue(value.coreDNS.contains("rewrite ttl regex .* 1-60"))
        XCTAssertTrue(value.coreDNS.contains("success 9984 60 1"))
        XCTAssertTrue(value.coreDNS.contains("denial 9984 60 1"))
        XCTAssertTrue(value.coreDNS.contains("servfail 0"))
        for forbidden in ["failover", "next ", "policy random", "tls_servername 223.5.5.5", "tls insecure"] {
            XCTAssertFalse(value.coreDNS.contains(forbidden), forbidden)
        }
        XCTAssertTrue(value.mihomo.contains("\"+.example.corp\": [\"127.0.0.1:15353\"]"))
        XCTAssertFalse(value.mihomo.contains("223.5.5.5"))
    }

    func testInternalOnlyNeverIncludesPublicResolvers() throws {
        let policy = DNSPolicy(name: "内网专用", domains: ["secret.corp"], mode: .internalOnly,
                               internalResolvers: ["192.0.2.53"], publicResolvers: ["tls://223.5.5.5"])
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", dnsPolicies: [policy]), proxies: [])
        XCTAssertTrue(value.coreDNS.contains("forward . dns://192.0.2.53:53"))
        XCTAssertFalse(value.coreDNS.contains("223.5.5.5"))
        XCTAssertFalse(value.coreDNS.contains("tls_servername"))
        XCTAssertTrue(value.warnings.contains { $0.contains("绝不使用") })
    }

    func testPublicOnlyDoesNotIncludeInternalResolvers() throws {
        let policy = DNSPolicy(name: "公共", domains: ["."], mode: .publicOnly,
                               internalResolvers: ["192.0.2.53"], publicResolvers: ["tls://1.1.1.1", "tls://1.0.0.1"])
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", dnsPolicies: [policy]), proxies: [])
        XCTAssertTrue(value.coreDNS.contains("tls://1.1.1.1:853 tls://1.0.0.1:853"))
        XCTAssertTrue(value.coreDNS.contains("tls_servername cloudflare-dns.com"))
        XCTAssertFalse(value.coreDNS.contains("192.0.2.53"))
        XCTAssertFalse(value.coreDNS.contains("rcode REFUSED"))
        XCTAssertFalse(value.mihomo.contains("\"+.\":"))
    }

    func testDNSMoreSpecificExceptionGetsIndependentServerBlock() throws {
        let publicPolicy = DNSPolicy(name: "外部", domains: ["example.com"], mode: .publicOnly)
        let privatePolicy = DNSPolicy(name: "例外", domains: ["corp.example.com"], mode: .internalOnly,
                                      internalResolvers: ["192.0.2.53"], publicResolvers: [])
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", dnsPolicies: [publicPolicy, privatePolicy]), proxies: [])
        XCTAssertTrue(value.coreDNS.contains("example.com:15353 {"))
        XCTAssertTrue(value.coreDNS.contains("corp.example.com:15353 {"))
        let privateBlock = try XCTUnwrap(value.coreDNS.components(separatedBy: "\n\n").first { $0.hasPrefix("corp.example.com:15353") })
        XCTAssertFalse(privateBlock.contains("tls://"))
        XCTAssertTrue(privateBlock.contains("192.0.2.53"))
    }

    func testPriorityAndEqualOrderAndConjunctionsArePreserved() throws {
        let suffix = RoutingRule(name: "后缀", priority: 20, match: RuleMatch(value: "example.com"), action: .block)
        let exception = RoutingRule(name: "例外", priority: 10, match: RuleMatch(kind: .domain, value: "Safe.Example.COM.", destinationPort: 443, transport: .tcp))
        let peer = RoutingRule(name: "同优先级", priority: 10, match: RuleMatch(kind: .domain, value: "other.example.com"))
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", rules: [suffix, exception, peer]), proxies: [])
        let rules = value.mihomo.components(separatedBy: "rules:\n").last!
        let a = try XCTUnwrap(rules.range(of: "AND,((DOMAIN,safe.example.com),(DST-PORT,443),(NETWORK,TCP)),DIRECT"))
        let b = try XCTUnwrap(rules.range(of: "DOMAIN,other.example.com,DIRECT"))
        let c = try XCTUnwrap(rules.range(of: "DOMAIN-SUFFIX,example.com,REJECT"))
        XCTAssertLessThan(a.lowerBound, b.lowerBound)
        XCTAssertLessThan(b.lowerBound, c.lowerBound)
    }

    func testIPAndAllConditionsCompileWithoutDroppingConstraints() throws {
        let rules = [
            RoutingRule(name: "IPv4", priority: 1, match: RuleMatch(kind: .ipCIDR, value: "192.0.2.23/24")),
            RoutingRule(name: "IPv6", priority: 2, match: RuleMatch(kind: .ipCIDR, value: "2001:db8::/32", destinationPort: 443, transport: .udp), action: .block),
            RoutingRule(name: "端口", priority: 3, match: RuleMatch(kind: .all, value: "", destinationPort: 80, transport: .tcp))
        ]
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", rules: rules), proxies: [])
        XCTAssertTrue(value.mihomo.contains("IP-CIDR,192.0.2.0/24,DIRECT,no-resolve"))
        XCTAssertTrue(value.mihomo.contains("AND,((IP-CIDR6,2001:db8:0:0:0:0:0:0/32,no-resolve),(DST-PORT,443),(NETWORK,UDP)),REJECT"))
        XCTAssertTrue(value.mihomo.contains("AND,((DST-PORT,80),(NETWORK,TCP)),DIRECT"))
    }

    func testEnabledApplicationIdentityRejectedDisabledAllowed() throws {
        var app = RoutingRule(name: "应用", priority: 1, match: RuleMatch(kind: .application, value: "com.apple.Safari"))
        assertUnsupported(NetworkProfile(name: "测试", rules: [app]), contains: "process-name")
        app.enabled = false
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", rules: [app]), proxies: [])
        XCTAssertFalse(value.mihomo.contains("com.apple.Safari"))
        XCTAssertFalse(value.mihomo.contains("PROCESS-NAME"))
        XCTAssertTrue(value.warnings.contains { $0.contains("应用身份") })
    }

    func testUnsupportedResolverFeaturesRejectInsteadOfDowngrading() {
        for resolver in ["https://dns.example/dns-query", "tcp://192.0.2.53", "udp://192.0.2.53", "tls://dns.example", "dns.example", "tls://192.0.2.53"] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: [resolver])
            assertUnsupported(NetworkProfile(name: "测试", dnsPolicies: [dns]), contains: resolver == "tls://192.0.2.53" ? "证书名称映射" : "仅支持")
        }
        let differentNames = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: ["tls://1.1.1.1", "tls://8.8.8.8"])
        assertUnsupported(NetworkProfile(name: "测试", dnsPolicies: [differentNames]), contains: "不同 TLS servername")
    }

    func testDNSLoopbackCycleAndUpstreamLimitRejected() {
        for resolver in ["127.0.0.1:15353", "dns://127.0.0.1:11053", "[::1]:15353", "[::ffff:127.0.0.1]:15353"] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: [resolver])
            assertUnsupported(NetworkProfile(name: "测试", dnsPolicies: [dns]), contains: "解析循环")
        }
        for resolver in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
            let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: [resolver])
            assertUnsupported(NetworkProfile(name: "测试", dnsPolicies: [dns]), contains: "未指定地址")
        }
        let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: (1...16).map { "192.0.2.\($0)" })
        assertUnsupported(NetworkProfile(name: "测试", dnsPolicies: [dns]), contains: "15 个上游")
    }

    func testIPv6ResolverAndKnownTLSName() throws {
        let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, publicResolvers: ["tls://[2606:4700:4700::1111]:853"])
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", dnsPolicies: [dns]), proxies: [])
        XCTAssertTrue(value.coreDNS.contains("tls://[2606:4700:4700:0:0:0:0:1111]:853"))
        XCTAssertTrue(value.coreDNS.contains("tls_servername cloudflare-dns.com"))
    }

    func testCredentialsAreNotResolvedSerializedOrEchoed() throws {
        var endpoint = proxy(credential: "secret://PRIVATE_REFERENCE_DO_NOT_LEAK")
        endpoint.username = "a\" : [b] # c\\d"
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", defaultAction: .proxy, defaultProxyID: endpoint.id), proxies: [endpoint])
        let output = value.mihomo + value.coreDNS + value.warnings.joined()
        XCTAssertFalse(output.contains("PRIVATE_REFERENCE_DO_NOT_LEAK"))
        XCTAssertFalse(output.contains("password:"))
        XCTAssertFalse(output.contains("credentialReference"))
        XCTAssertTrue(value.mihomo.contains("username: \"a\\\" : [b] # c\\\\d\""))
        XCTAssertTrue(value.warnings.contains { $0.contains("不包含密码") && $0.contains("验证待完成") })
    }

    func testInjectionFailsValidationBeforeRendering() {
        let endpoint = ProxyEndpoint(name: "代理", host: "127.0.0.1\nexternal-controller: 0.0.0.0:9090")
        XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", defaultAction: .proxy, defaultProxyID: endpoint.id), proxies: [endpoint]))
        let dns = DNSPolicy(name: "DNS", domains: ["example.com\n.:53 {"], mode: .publicOnly)
        XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", dnsPolicies: [dns]), proxies: []))
    }

    func testDNSReferencesCannotSilentlyBroadenPortOrIPRules() throws {
        let dns = internalFirst()
        let exact = RoutingRule(name: "域名", priority: 1, match: RuleMatch(kind: .domain, value: "a.example.corp"), dnsPolicyID: dns.id)
        XCTAssertNoThrow(try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", rules: [exact], dnsPolicies: [dns]), proxies: []))
        var port = exact
        port.match.destinationPort = 443
        assertUnsupported(NetworkProfile(name: "测试", rules: [port], dnsPolicies: [dns]), contains: "端口或协议")
        var ip = exact
        ip.match = RuleMatch(kind: .ipCIDR, value: "192.0.2.0/24")
        assertUnsupported(NetworkProfile(name: "测试", rules: [ip], dnsPolicies: [dns]), contains: "目标 IP")
        var mismatch = exact
        mismatch.match.value = "outside.example.com"
        assertUnsupported(NetworkProfile(name: "测试", rules: [mismatch], dnsPolicies: [dns]), contains: "不一致")
    }

    func testDNSRuleAssociationDoesNotSwallowSubdomainException() {
        let parent = internalFirst(domains: ["example.com"])
        let child = DNSPolicy(name: "子域", domains: ["secret.example.com"], mode: .internalOnly, internalResolvers: ["192.0.2.55"], publicResolvers: [])
        let rule = RoutingRule(name: "后缀关联", priority: 1, match: RuleMatch(value: "example.com"), dnsPolicyID: parent.id)
        assertUnsupported(NetworkProfile(name: "测试", rules: [rule], dnsPolicies: [parent, child]), contains: "覆盖其他子域")
    }

    func testHigherPriorityWholeSubtreeDNSExceptionIsRepresentable() throws {
        let company = internalFirst()
        let outside = DNSPolicy(name: "公共默认及例外", domains: [".", "status.example.corp"], mode: .publicOnly)
        let parent = RoutingRule(name: "公司域", priority: 20, match: RuleMatch(value: "example.corp"), dnsPolicyID: company.id)
        let exception = RoutingRule(name: "状态子树", priority: 10, match: RuleMatch(value: "status.example.corp"), dnsPolicyID: outside.id)
        let profile = NetworkProfile(name: "测试", rules: [parent, exception], dnsPolicies: [outside, company])
        let value = try ConfigurationCompiler.compile(profile: profile, proxies: [])
        XCTAssertTrue(value.coreDNS.contains(".:15353 status.example.corp:15353 {"))
        XCTAssertTrue(value.coreDNS.contains("example.corp:15353 {"))
        XCTAssertFalse(value.coreDNS.contains("rcode REFUSED"))
        let outputRules = value.mihomo.components(separatedBy: "rules:\n").last!
        let childPosition = try XCTUnwrap(outputRules.range(of: "DOMAIN-SUFFIX,status.example.corp,DIRECT"))
        let parentPosition = try XCTUnwrap(outputRules.range(of: "DOMAIN-SUFFIX,example.corp,DIRECT"))
        XCTAssertLessThan(childPosition.lowerBound, parentPosition.lowerBound)
        let request = RequestContext(domain: "child.status.example.corp")
        XCTAssertEqual(PolicyMatcher.evaluate(request: request, profile: profile).dnsPolicyID, outside.id)
    }

    func testIncompleteDNSExceptionsCannotOverrideParentAssociation() {
        let company = internalFirst()
        let outside = DNSPolicy(name: "公共例外", domains: [".", "status.example.corp"], mode: .publicOnly)
        let parent = RoutingRule(name: "公司域", priority: 20, match: RuleMatch(value: "example.corp"), dnsPolicyID: company.id)
        let safe = RoutingRule(name: "例外", priority: 10, match: RuleMatch(value: "status.example.corp"), dnsPolicyID: outside.id)
        var exact = safe; exact.match.kind = .domain
        var later = safe; later.priority = 30
        var tied = safe; tied.priority = 20
        var disabled = safe; disabled.enabled = false
        var wrongDNS = safe; wrongDNS.dnsPolicyID = company.id
        var noDNS = safe; noDNS.dnsPolicyID = nil
        var port = safe; port.match.destinationPort = 443
        var transport = safe; transport.match.transport = .tcp
        for exception in [exact, later, tied, disabled, wrongDNS, noDNS, port, transport] {
            assertUnsupported(NetworkProfile(name: "测试", rules: [parent, exception], dnsPolicies: [outside, company]), contains: "")
        }
    }

    func testSingleLabelZoneIsMoreSpecificThanRoot() throws {
        let root = DNSPolicy(name: "根", domains: ["."], mode: .publicOnly)
        let local = DNSPolicy(name: "本地", domains: ["x"], mode: .internalOnly, internalResolvers: ["192.0.2.53"], publicResolvers: [])
        let rule = RoutingRule(name: "单标签", priority: 1, match: RuleMatch(kind: .domain, value: "x"), dnsPolicyID: local.id)
        XCTAssertNoThrow(try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", rules: [rule], dnsPolicies: [root, local]), proxies: []))
    }

    func testHTTPProxyRequiresExplicitTCPNotUDPOrDefaultAny() throws {
        let http = proxy(kind: .https)
        let rule = RoutingRule(name: "TCP", priority: 1, match: RuleMatch(value: "example.com", transport: .tcp), action: .proxy, proxyID: http.id)
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", rules: [rule]), proxies: [http])
        XCTAssertTrue(value.mihomo.contains("tls: true"))
        XCTAssertTrue(value.mihomo.contains("skip-cert-verify: false"))
        var udp = rule
        udp.match.transport = .udp
        assertUnsupported(NetworkProfile(name: "测试", rules: [udp]), proxies: [http], contains: "HTTP/HTTPS")
        assertUnsupported(NetworkProfile(name: "测试", defaultAction: .proxy, defaultProxyID: http.id), proxies: [http], contains: "HTTP/HTTPS")
    }

    func testCompilationIsDeterministicAndDoesNotMutateInputs() throws {
        let profile = NetworkProfile(name: "测试", dnsPolicies: [internalFirst()])
        let endpoints = [proxy(credential: "private")]
        let originalProfile = profile
        let originalEndpoints = endpoints
        let first = try ConfigurationCompiler.compile(profile: profile, proxies: endpoints)
        XCTAssertEqual(first, try ConfigurationCompiler.compile(profile: profile, proxies: endpoints))
        XCTAssertEqual(profile, originalProfile)
        XCTAssertEqual(endpoints, originalEndpoints)
    }

    func testZeroTTLIsRenderedWithoutDefaultCacheFloor() throws {
        let dns = DNSPolicy(name: "DNS", domains: ["."], mode: .publicOnly, minimumTTL: 0, maximumTTL: 1)
        let value = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "测试", dnsPolicies: [dns]), proxies: [])
        XCTAssertTrue(value.coreDNS.contains("rewrite ttl regex .* 0-1"))
        XCTAssertTrue(value.coreDNS.contains("success 9984 1 0"))
        XCTAssertTrue(value.coreDNS.contains("denial 9984 1 0"))
    }

    func testAllListenersAndWarningsUseInjectedSettings() throws {
        let listeners = EngineListenSettings.isolated
        let profile = NetworkProfile(name: "隔离", dnsPolicies: [internalFirst()])
        let compiled = try ConfigurationCompiler.compile(profile: profile, proxies: [], listeners: listeners)
        let text = compiled.mihomo + compiled.coreDNS + compiled.warnings.joined()
        for port in [17890, 11053, 15353] { XCTAssertFalse(text.contains(String(port))) }
        XCTAssertTrue(compiled.mihomo.contains("mixed-port: 27890"))
        XCTAssertTrue(compiled.mihomo.contains("listen: \"127.0.0.1:21053\""))
        XCTAssertTrue(compiled.mihomo.contains("\"+.example.corp\": [\"127.0.0.1:25353\"]"))
        XCTAssertTrue(compiled.coreDNS.contains("example.corp:25353"))
        XCTAssertTrue(compiled.coreDNS.contains(".:25353"))
        XCTAssertTrue(compiled.warnings.contains { $0.contains("27890 / 21053 / 25353") })
        XCTAssertEqual(try ConfigurationCompiler.compile(profile: profile, proxies: []),
                       try ConfigurationCompiler.compile(profile: profile, proxies: [], listeners: .preview))
    }

    func testInjectedListenerCyclesIncludeMixedAndMappedIPv6() throws {
        for port in [27890, 21053, 25353] {
            for host in ["127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"] {
                let dns = DNSPolicy(name: "循环", domains: ["."], mode: .publicOnly, publicResolvers: ["\(host):\(port)"])
                XCTAssertThrowsError(try ConfigurationCompiler.compile(
                    profile: NetworkProfile(name: "隔离", dnsPolicies: [dns]), proxies: [], listeners: .isolated))
            }
        }
        let noCycle = DNSPolicy(name: "其他本地服务", domains: ["."], mode: .publicOnly, publicResolvers: ["127.0.0.1:15353"])
        XCTAssertNoThrow(try ConfigurationCompiler.compile(profile: NetworkProfile(name: "隔离", dnsPolicies: [noCycle]), proxies: [], listeners: .isolated))
    }

    func testListenerPortsMustBeDistinctAndNonprivileged() throws {
        for settings in [EngineListenSettings(mixedPort: 1023, mihomoDNSPort: 11053, coreDNSPort: 15353),
                         EngineListenSettings(mixedPort: 65536, mihomoDNSPort: 11053, coreDNSPort: 15353),
                         EngineListenSettings(mixedPort: 11053, mihomoDNSPort: 11053, coreDNSPort: 15353),
                         EngineListenSettings(mixedPort: 17890, mihomoDNSPort: 15353, coreDNSPort: 15353)] {
            XCTAssertThrowsError(try settings.validate())
            XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: NetworkProfile(name: "端口"), proxies: [], listeners: settings))
        }
        XCTAssertNoThrow(try EngineListenSettings(mixedPort: 1024, mihomoDNSPort: 65535, coreDNSPort: 40000).validate())
    }

    func testEngineSideEffectsAndGeoFallbackAreExplicitlyDisabled() throws {
        let compiled = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "安全"), proxies: [])
        for required in ["geo-auto-update: false", "auto-redirect: false", "find-process-mode: \"off\"",
                         "sniffer:\n  enable: false", "proxy-providers: {}", "rule-providers: {}",
                         "external-ui: \"\"", "external-ui-url: \"\"", "geoip: false", "geosite: []"] {
            XCTAssertTrue(compiled.mihomo.contains(required), required)
        }
        for forbidden in ["GEOIP,", "GEOSITE,", "RULE-SET,", "http://", "https://"] {
            XCTAssertFalse(compiled.mihomo.contains(forbidden), forbidden)
        }
    }
}
