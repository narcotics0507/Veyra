import Foundation
import XCTest
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
@testable import NetworkPolicy

private actor ProductCredentials: EngineCredentialProvider {
    private(set) var references: [String] = []
    let values: [String: String]
    init(_ values: [String: String]) { self.values = values }
    func password(for reference: String) async throws -> String? {
        references.append(reference)
        return values[reference]
    }
    func count() -> Int { references.count }
}

final class ProductPolicyTests: XCTestCase {
    func testFrameworkIndependentAPIRegression() async throws {
        let count = try await ProductPolicyRegression.run()
        XCTAssertTrue(count >= 140)
    }

    func testVersionTwoDefaultsAndLegacyDecode() throws {
        XCTAssertEqual(AppConfiguration().schemaVersion, 2)
        let id = UUID()
        let legacy = "{\"schemaVersion\":1,\"proxies\":[],\"profiles\":[{\"id\":\"\(id)\",\"name\":\"旧方案\"}],\"automations\":[]}"
        let config = try JSONDecoder().decode(AppConfiguration.self, from: Data(legacy.utf8))
        XCTAssertEqual(config.schemaVersion, 1)
        XCTAssertEqual(config.preferences, ProductPreferences())
        XCTAssertEqual(config.subscriptions, [])
        XCTAssertEqual(config.profiles.first?.context, .unknown)
        XCTAssertEqual(config.profiles.first?.defaultProxyTCPOnly, false)
        XCTAssertFalse(PolicyValidator.validate(configuration: config).contains { $0.severity == .error })
        XCTAssertFalse(PolicyValidator.validate(configuration: AppConfiguration(schemaVersion: 2)).contains { $0.id == "schemaVersion" })
        XCTAssertTrue(PolicyValidator.validate(configuration: AppConfiguration(schemaVersion: 3)).contains { $0.id == "schemaVersion" })
        XCTAssertEqual(try JSONDecoder().decode(ProxyOptions.self, from: Data("{}".utf8)), ProxyOptions())
        XCTAssertThrowsError(try JSONDecoder().decode(ProxyOptions.self, from: Data("{\"uuid\":\"secret\"}".utf8)))
        XCTAssertThrowsError(try JSONDecoder().decode(ProxyOptions.self, from: Data("{\"transport\":\"quic\"}".utf8)))
    }

    func testTriStateConditionAlgebraAndLegacyReview() {
        let profile = NetworkProfile(name: "方案")
        let ssid = NetworkCondition.ssid("Office")
        var rule = AutomationRule(name: "规则", profileID: profile.id, conditions: .init(conditions: [ssid]))
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wifi)).result, .unknown)
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init(ssid: "Office")).result, .matched)
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init(ssid: "Elsewhere")).result, .notMatched)
        rule.conditions = .init(mode: .all, conditions: [.interface(.wired), ssid])
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wifi)).result, .notMatched)
        rule.conditions?.mode = .any
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wired)).result, .matched)
        rule.conditions = .init(conditions: [])
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init()).result, .unknown)
        rule.conditions = .init(conditions: [.reachable(host: "EXAMPLE.com", port: 443)])
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init()).result, .unknown)
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init(probeResults: [NetworkFacts.probeKey(host: "example.com", port: 443): .matched])).result, .matched)
        rule.requiresReview = true
        XCTAssertEqual(AutomationMatcher.evaluate(rule: rule, facts: .init()).result, .unknown)
        let legacy = AutomationRule(name: "旧规则", context: .office, wifiSSID: "Office", profileID: profile.id)
        XCTAssertEqual(AutomationMatcher.evaluate(rule: legacy, facts: .init(ssid: "Office")).result, .unknown)
    }

    func testAutomationPriorityConflictAndUnknownRetainCurrent() {
        let a = NetworkProfile(name: "A"), b = NetworkProfile(name: "B")
        let conditions = NetworkConditionGroup(conditions: [.interface(.wifi)])
        let first = AutomationRule(name: "A", profileID: a.id, conditions: conditions, priority: 10)
        var second = AutomationRule(name: "B", profileID: b.id, conditions: conditions, priority: 100)
        let facts = NetworkFacts(interface: .wifi)
        XCTAssertEqual(AutomationMatcher.select(rules: [second, first], profiles: [a, b], facts: facts).profileID, a.id)
        second.priority = 10
        let conflict = AutomationMatcher.select(rules: [first, second], profiles: [a, b], facts: facts)
        XCTAssertEqual(conflict.state, .conflict)
        XCTAssertEqual(conflict.profileID, nil)
        second.profileID = a.id
        XCTAssertEqual(AutomationMatcher.select(rules: [first, second], profiles: [a, b], facts: facts).state, .selected)
        second.conditions = .init(conditions: [.ssid("Unknown")])
        second.priority = 0
        XCTAssertEqual(AutomationMatcher.select(rules: [first, second], profiles: [a, b], facts: facts).state, .unknown)
    }

    func testTypedNodesAndStrictTransportOptions() throws {
        let cases: [(ProxyKind, ProxyOptions)] = [
            (.shadowsocks, .init(cipher: "aes-256-gcm")),
            (.vmess, .init(cipher: "auto", alterID: 0, tls: true, serverName: "sni.example", transport: .ws, wsPath: "/a\"b", wsHost: "ws.example")),
            (.vless, .init(tls: true, serverName: "sni.example", transport: .tcp, flow: "xtls-rprx-vision", clientFingerprint: "chrome", realityPublicKey: String(repeating: "A", count: 43), realityShortID: "abcd")),
            (.trojan, .init(tls: true, serverName: "sni.example", transport: .grpc, grpcServiceName: "grpc-service"))
        ]
        for (kind, options) in cases {
            let proxy = ProxyEndpoint(name: kind.rawValue, kind: kind, host: "node.example", port: 443, credentialReference: "PRIVATE_REF", options: options)
            let profile = NetworkProfile(name: "方案", defaultAction: .proxy, defaultProxyID: proxy.id)
            let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [proxy])
            XCTAssertTrue(preview.mihomo.contains("type: \"\(kind.rawValue)\""))
            XCTAssertFalse(preview.mihomo.contains("password:"))
            XCTAssertFalse(preview.mihomo.contains("uuid:"))
            XCTAssertFalse(preview.mihomo.contains("PRIVATE_REF"))
            if kind != .shadowsocks { XCTAssertTrue(preview.mihomo.contains("skip-cert-verify: false")) }
            var unsupported = proxy
            unsupported.options?.skipCertificateVerify = true
            XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: profile, proxies: [unsupported]))
            unsupported = proxy
            unsupported.options?.transport = .tcp
            unsupported.options?.wsPath = "/ignored"
            XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: profile, proxies: [unsupported]))
        }
    }

    func testOnlyReferencedNodesAndTCPOnlyDefaultCompile() throws {
        let http = ProxyEndpoint(name: "HTTPS", kind: .https, host: "node.example", port: 443)
        let bad = ProxyEndpoint(name: "unused", kind: .vless, host: "bad host", credentialReference: "https://secret.example/?token=secret")
        var profile = NetworkProfile(name: "方案", defaultAction: .proxy, defaultProxyID: http.id)
        XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: profile, proxies: [http, bad]))
        profile.defaultProxyTCPOnly = true
        let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [http, bad])
        XCTAssertTrue(preview.mihomo.contains("NETWORK,TCP,proxy-"))
        XCTAssertTrue(preview.mihomo.hasSuffix("  - \"MATCH,REJECT\"\n"))
        XCTAssertFalse(preview.mihomo.contains("bad host"))
        XCTAssertEqual(PolicyMatcher.evaluate(request: .init(transport: .udp), profile: profile).action, .block)
        XCTAssertEqual(PolicyMatcher.evaluate(request: .init(transport: .tcp), profile: profile).action, .proxy)
    }

    func testRuntimeUUIDOnlyInPrivateFileAndControllerAccess() async throws {
        // Resolve /var symlinks before testing the strict private writer.
        guard let resolved = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw RuntimePreparationError.unsafeLocation }
        defer { free(resolved) }
        let root = URL(fileURLWithPath: String(cString: resolved), isDirectory: true).appendingPathComponent("VeyraPolicy-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let uuid = UUID().uuidString
        let provider = ProductCredentials(["uuid-ref": uuid])
        let proxy = ProxyEndpoint(name: "VLESS", kind: .vless, host: "node.example", port: 443, credentialReference: "uuid-ref", options: .init(tls: true))
        let unused = ProxyEndpoint(name: "unused", host: "bad host", username: "incomplete")
        let profile = NetworkProfile(name: "方案", defaultAction: .proxy, defaultProxyID: proxy.id)
        let settings = EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353, controllerPort: 29090)
        let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [proxy, unused], listeners: settings)
        XCTAssertTrue(preview.mihomo.contains("external-controller: \"\""))
        XCTAssertFalse(preview.mihomo.contains("secret:"))
        let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [proxy, unused], listeners: settings, credentialProvider: provider)
        let reads = await provider.count()
        XCTAssertEqual(reads, 1)
        XCTAssertEqual(Mirror(reflecting: material).children.count, 0)
        let first = try material.write(to: root)
        let path = try XCTUnwrap(first.controlAccessPath)
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let control = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(control.keys), ["port", "secret"])
        XCTAssertEqual(control["port"] as? Int, 29090)
        let secret = try XCTUnwrap(control["secret"] as? String)
        XCTAssertEqual(secret.count, 64)
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let yaml = try String(contentsOfFile: first.mihomoConfigPath, encoding: .utf8)
        XCTAssertTrue(yaml.contains("external-controller: \"127.0.0.1:29090\""))
        XCTAssertTrue(yaml.contains("secret: \"\(secret)\""))
        XCTAssertTrue(yaml.contains("uuid: \"\(uuid)\""))
        XCTAssertFalse(yaml.contains("uuid-ref"))
        XCTAssertFalse(String(reflecting: material).contains(secret))
        let metadata = String(decoding: try JSONEncoder().encode(first), as: UTF8.self)
        XCTAssertFalse(metadata.contains(secret))
        XCTAssertFalse(metadata.contains(uuid))
        let second = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [proxy], listeners: settings, credentialProvider: provider).write(to: root)
        let next = try Data(contentsOf: URL(fileURLWithPath: try XCTUnwrap(second.controlAccessPath)))
        XCTAssertNotEqual(data, next)
    }

    func testControllerCyclesAndPublicMetadataBounds() throws {
        let settings = EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353, controllerPort: 29090)
        let dns = DNSPolicy(name: "loop", domains: ["."], mode: .publicOnly, publicResolvers: ["[::ffff:127.0.0.1]:29090"])
        XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: .init(name: "方案", dnsPolicies: [dns]), proxies: [], listeners: settings))
        let proxy = ProxyEndpoint(name: "loop", host: "localhost", port: 29090)
        XCTAssertThrowsError(try ConfigurationCompiler.compile(profile: .init(name: "方案", defaultAction: .proxy, defaultProxyID: proxy.id), proxies: [proxy], listeners: settings))
        let source = SubscriptionSource(name: "source", displayHost: "https://secret.example/token", urlReference: "https://secret.example/token")
        let invalid = AppConfiguration(profiles: [.init(name: "方案", icon: "bad\nicon", tint: String(repeating: "x", count: 200))], subscriptions: [source])
        let issues = PolicyValidator.validate(configuration: invalid)
        for suffix in [".displayHost", ".urlReference", ".icon", ".tint"] {
            XCTAssertTrue(issues.contains { $0.id.hasSuffix(suffix) && $0.severity == .error })
        }
        XCTAssertFalse(issues.map(\.message).joined().contains("secret.example"))
    }
}
