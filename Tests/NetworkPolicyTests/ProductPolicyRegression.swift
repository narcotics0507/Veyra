import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if !VEYRA_POLICY_CHECKS_STANDALONE
import NetworkPolicy
#endif

/// Framework-independent API checks. Compile this file with policy sources and
/// -D VEYRA_POLICY_CHECKS_STANDALONE to run on a Command Line Tools-only machine.
enum ProductPolicyRegression {
    struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    private actor Credentials: EngineCredentialProvider {
        let values: [String: String]
        private var reads: [String] = []
        init(_ values: [String: String]) { self.values = values }
        func password(for reference: String) async throws -> String? {
            reads.append(reference)
            return values[reference]
        }
        func references() -> [String] { reads }
    }

    private actor FailingCredentials: EngineCredentialProvider {
        let values: [String: String]
        private var reads: [String] = []
        init(_ values: [String: String] = [:]) { self.values = values }
        func password(for reference: String) async throws -> String? {
            reads.append(reference)
            if let value = values[reference] { return value }
            throw Failure(description: "provider-private-primary provider-private-obfs " + reference)
        }
        func references() -> [String] { reads }
    }

    static func run(mihomoExecutable: URL? = nil) async throws -> Int {
        var count = 0
        func check(_ predicate: @autoclosure () throws -> Bool, _ name: String) throws {
            count += 1
            if try !predicate() { throw Failure(description: name) }
        }
        func rejects(_ name: String, _ operation: () throws -> Void) throws {
            count += 1
            do { try operation() } catch { return }
            throw Failure(description: name)
        }

        try check(AppConfiguration().schemaVersion == 2, "default schema is 2")
        let oldID = UUID()
        let legacyJSON = "{\"schemaVersion\":1,\"profiles\":[{\"id\":\"\(oldID)\",\"name\":\"legacy\",\"context\":\"office\"}]}"
        let legacy = try JSONDecoder().decode(AppConfiguration.self, from: Data(legacyJSON.utf8))
        try check(legacy.schemaVersion == 1 && legacy.subscriptions.isEmpty, "backward schema retains migration provenance")
        try check(legacy.preferences == ProductPreferences(), "backward product preferences")
        try check(legacy.profiles[0].context == .office && !legacy.profiles[0].defaultProxyTCPOnly, "legacy profile metadata and new defaults")
        try check(!PolicyValidator.validate(configuration: legacy).contains { $0.severity == .error }, "legacy fixture validation")
        try check(PolicyValidator.validate(configuration: .init(schemaVersion: 3)).contains { $0.id == "schemaVersion" }, "future schemas rejected")
        let legacyProxy = "{\"id\":\"\(UUID())\",\"name\":\"old\",\"kind\":\"socks5\",\"host\":\"node.example\",\"port\":1080}"
        let decodedProxy = try JSONDecoder().decode(ProxyEndpoint.self, from: Data(legacyProxy.utf8))
        try check(decodedProxy.options == nil && decodedProxy.sourceID == nil && decodedProxy.sourceIdentity == nil && decodedProxy.username.isEmpty, "old proxy compatibility")
        try check(try JSONDecoder().decode(ProxyOptions.self, from: Data("{}".utf8)) == .init(), "option defaults")
        try rejects("secret options rejected") { _ = try JSONDecoder().decode(ProxyOptions.self, from: Data("{\"password\":\"not-allowed\"}".utf8)) }
        try rejects("unsupported transport rejected") { _ = try JSONDecoder().decode(ProxyOptions.self, from: Data("{\"transport\":\"quic\"}".utf8)) }

        let a = NetworkProfile(name: "A"), b = NetworkProfile(name: "B")
        let wifi = NetworkConditionGroup(conditions: [.interface(.wifi)])
        var rule = AutomationRule(name: "wifi", profileID: a.id, conditions: wifi, priority: 10)
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init()).result == .unknown, "unavailable interface is unknown")
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wifi)).result == .matched, "interface match")
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wired)).result == .notMatched, "interface mismatch")
        rule.conditions = .init(conditions: [.ssid("Office")])
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wifi)).result == .unknown, "missing SSID is unknown")
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init(ssid: "Office")).result == .matched, "SSID match")
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init(ssid: "Home")).result == .notMatched, "SSID mismatch")
        rule.conditions = .init(conditions: [])
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init()).result == .unknown, "empty group is not wildcard")
        rule.conditions = .init(mode: .all, conditions: [.interface(.wired), .ssid("Office")])
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wifi)).result == .notMatched, "all false dominates unknown")
        rule.conditions?.mode = .any
        try check(AutomationMatcher.evaluate(rule: rule, facts: .init(interface: .wired)).result == .matched, "any true dominates unknown")
        rule.conditions = .init(conditions: [.reachable(host: "EXAMPLE.com", port: 443)])
        let probeFacts = NetworkFacts(probeResults: [NetworkFacts.probeKey(host: "example.com", port: 443): .matched])
        try check(AutomationMatcher.evaluate(rule: rule, facts: probeFacts).result == .matched, "provided probe fact")
        rule.requiresReview = true
        try check(AutomationMatcher.evaluate(rule: rule, facts: probeFacts).result == .unknown, "review gate")
        let legacyRule = AutomationRule(name: "legacy", context: .office, wifiSSID: "Office", profileID: a.id)
        try check(AutomationMatcher.evaluate(rule: legacyRule, facts: .init(ssid: "Office")).result == .unknown, "legacy metadata never activates automation")
        let first = AutomationRule(name: "first", profileID: a.id, conditions: wifi, priority: 10)
        var second = AutomationRule(name: "second", profileID: b.id, conditions: wifi, priority: 100)
        let facts = NetworkFacts(interface: .wifi)
        try check(AutomationMatcher.select(rules: [second, first], profiles: [a, b], facts: facts).profileID == a.id, "lowest priority wins")
        second.priority = 10
        let conflict = AutomationMatcher.select(rules: [first, second], profiles: [a, b], facts: facts)
        try check(conflict.state == .conflict && conflict.profileID == nil, "ties across profiles retain current")
        second.profileID = a.id
        try check(AutomationMatcher.select(rules: [first, second], profiles: [a, b], facts: facts).state == .selected, "ties same profile are unambiguous")
        second.conditions = .init(conditions: [.ssid("Office")]); second.priority = 0
        try check(AutomationMatcher.select(rules: [first, second], profiles: [a, b], facts: facts).state == .unknown, "unknown higher priority retains current")

        let uuid = UUID().uuidString
        let definitions: [(ProxyKind, ProxyOptions?, String)] = [
            (.socks5, nil, "quoted-password\n\"value"),
            (.http, nil, "http-password"),
            (.https, .init(serverName: "sni.example"), "https-password"),
            (.shadowsocks, .init(cipher: "aes-256-gcm"), "ss-password"),
            (.vmess, .init(cipher: "auto", alterID: 42, tls: true, serverName: "sni.example", transport: .ws, wsPath: "/quoted\"path", wsHost: "ws.example"), uuid),
            (.vless, .init(tls: true, serverName: "sni.example", flow: "xtls-rprx-vision", clientFingerprint: "chrome", realityPublicKey: String(repeating: "A", count: 43), realityShortID: "a1b2"), uuid),
            (.trojan, .init(serverName: "sni.example", transport: .grpc, grpcServiceName: "service"), "trojan-password")
        ]
        guard let path = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw Failure(description: "temporary root") }
        defer { free(path) }
        let root = URL(fileURLWithPath: String(cString: path), isDirectory: true).appendingPathComponent("VeyraAPI-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let listeners = EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353, controllerPort: 29090)
        for (kind, options, value) in definitions {
            let tcpOnly = kind == .http || kind == .https
            let reference = "ref-" + kind.rawValue
            let node = ProxyEndpoint(name: "same display name", kind: kind, host: "node.example", port: 443,
                                     username: [.socks5, .http, .https].contains(kind) ? "user\"name" : "",
                                     credentialReference: reference, options: options)
            let unused = ProxyEndpoint(name: "bad unused", kind: .vless, host: "bad host", credentialReference: "bad-ref", options: .init(skipCertificateVerify: true))
            let profile = NetworkProfile(name: "profile", defaultAction: .proxy, defaultProxyID: node.id, defaultProxyTCPOnly: tcpOnly)
            let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [node, unused], listeners: listeners)
            try check(preview.mihomo.contains("type: \"\(kind == .https ? "http" : kind.rawValue)\""), "typed node kind")
            try check(!preview.mihomo.contains("uuid:") && !preview.mihomo.contains("password:") && !preview.mihomo.contains("secret:"), "preview secret-free")
            try check(preview.mihomo.contains("external-controller: \"\""), "preview controller disabled")
            try check(!preview.mihomo.contains("bad host") && !preview.mihomo.contains(reference), "unused nodes and references absent")
            try check(preview.coreDNS.contains("rewrite ttl") == false && preview.coreDNS.contains("rcode REFUSED"), "root DNS fail-closed")
            if tcpOnly {
                try check(preview.mihomo.contains("NETWORK,TCP,proxy-") && preview.mihomo.hasSuffix("  - \"MATCH,REJECT\"\n"), "HTTP TCP default rejects other traffic")
                try check(PolicyMatcher.evaluate(request: .init(transport: .udp), profile: profile).action == .block, "TCP default simulation")
                var noFlag = profile; noFlag.defaultProxyTCPOnly = false
                try rejects("HTTP any default rejected") { _ = try ConfigurationCompiler.compile(profile: noFlag, proxies: [node]) }
            }
            if kind == .vmess { try check(preview.mihomo.contains("alterId: 42") && preview.mihomo.contains("ws-opts:") && preview.mihomo.contains("/quoted\\\"path"), "VMess ws/cipher/alterId") }
            if kind == .vless { try check(preview.mihomo.contains("reality-opts:") && preview.mihomo.contains("flow: \"xtls-rprx-vision\""), "VLESS REALITY/flow") }
            if kind == .trojan { try check(preview.mihomo.contains("grpc-opts:") && preview.mihomo.contains("skip-cert-verify: false"), "Trojan gRPC with verified TLS") }
            let provider = Credentials([reference: value])
            let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [node, unused], listeners: listeners, credentialProvider: provider)
            let reads = await provider.references()
            try check(reads == [reference], "only active credential resolved")
            try check(Mirror(reflecting: material).children.isEmpty, "runtime reflection opaque")
            let prepared = try material.write(to: root)
            let runtime = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
            if let serverName = options?.serverName {
                let nameKey = kind == .vmess || kind == .vless ? "servername" : "sni"
                let wrongKey = nameKey == "servername" ? "sni" : "servername"
                for yaml in [preview.mihomo, runtime] {
                    try check(yaml.contains("    \(nameKey): \"\(serverName)\"\n"), "pinned \(kind.rawValue) TLS server name field is preserved")
                    try check(!yaml.contains("    \(wrongKey):"), "pinned \(kind.rawValue) does not receive the other protocol's TLS name key")
                }
            }
            let key = kind == .vmess || kind == .vless ? "uuid" : "password"
            try check(runtime.contains("    \(key): ") && !runtime.contains(reference), "runtime-only credential rendering")
            try check(runtime.contains("external-controller: \"127.0.0.1:29090\""), "authenticated loopback controller")
            guard let controlPath = prepared.controlAccessPath else { throw Failure(description: "control path") }
            let json = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: controlPath))) as? [String: Any]
            guard let json, let secret = json["secret"] as? String else { throw Failure(description: "control schema") }
            try check(Set(json.keys) == ["port", "secret"] && json["port"] as? Int == 29090 && secret.count == 64, "exact private control schema")
            try check(runtime.contains("secret: \"\(secret)\""), "matching runtime authentication")
            let permissions = try FileManager.default.attributesOfItem(atPath: controlPath)[.posixPermissions] as? NSNumber
            try check(permissions?.intValue == 0o600, "control file mode 0600")
            let metadata = String(decoding: try JSONEncoder().encode(prepared), as: UTF8.self)
            try check(!metadata.contains(secret) && !metadata.contains(value), "prepared metadata contains no credentials")
            try check(!String(reflecting: material).contains(secret), "runtime description opaque")
        }
        let duplicateNames = [ProxyEndpoint(name: "same", host: "node.example"), ProxyEndpoint(name: "same", host: "other.example")]
        try check(!PolicyValidator.validate(profile: a, proxies: duplicateNames).contains { $0.severity == .error }, "duplicate display names allowed")
        let noControl = try await ConfigurationCompiler.runtimeMaterial(profile: a, proxies: [], listeners: .isolated, credentialProvider: NoEngineCredentials()).write(to: root)
        try check(noControl.controlAccessPath == nil, "no default controller")
        let plainRuntime = try String(contentsOfFile: noControl.mihomoConfigPath, encoding: .utf8)
        try check(!plainRuntime.contains("secret:"), "no default control secret")
        let loopDNS = DNSPolicy(name: "loop", domains: ["."], mode: .publicOnly, publicResolvers: ["[::ffff:127.0.0.1]:29090"])
        try rejects("controller DNS cycle") { _ = try ConfigurationCompiler.compile(profile: .init(name: "loop", dnsPolicies: [loopDNS]), proxies: [], listeners: listeners) }
        try rejects("controller port collision") { try EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353, controllerPort: 27890).validate() }
        let unsafeSource = SubscriptionSource(name: "source", displayHost: "https://secret.example/path", urlReference: "https://secret.example/?token=x")
        try check(PolicyValidator.validate(configuration: .init(subscriptions: [unsafeSource])).filter { $0.severity == .error }.count >= 2, "subscription URLs never public metadata")
        let ttl = DNSPolicy(name: "root", domains: ["."], mode: .publicOnly, publicResolvers: ["tls://223.5.5.5"], minimumTTL: 1, maximumTTL: 60)
        let dns = try ConfigurationCompiler.compile(profile: .init(name: "dns", dnsPolicies: [ttl]), proxies: [])
        try check(dns.coreDNS.contains("rewrite ttl regex .* 1-60") && dns.coreDNS.contains("policy sequential") && dns.coreDNS.contains("max_fails 0"), "TTL/forward invariants")
        try check(!dns.coreDNS.contains("failover") && !dns.coreDNS.contains("next "), "DNS RCODEs remain terminal")
        return count + (try await compatibilityChecks(mihomoExecutable: mihomoExecutable))
            + (try await hy2AnyTLSChecks(mihomoExecutable: mihomoExecutable))
            + (try await ipResolutionChecks(mihomoExecutable: mihomoExecutable))
    }

    /// HY2/AnyTLS public API, fail-closed validation and runtime-only two-role credentials.
    /// Run with the same standalone command above; optional -t receives synthetic loopback nodes only.
    private static func hy2AnyTLSChecks(mihomoExecutable: URL?) async throws -> Int {
        var count = 0
        func check(_ predicate: @autoclosure () throws -> Bool, _ name: String) throws {
            count += 1
            if try !predicate() { throw Failure(description: name) }
        }
        func rejects(_ name: String, _ operation: () throws -> Void) throws {
            count += 1
            do { try operation() } catch { return }
            throw Failure(description: name)
        }
        let decoder = JSONDecoder(), encoder = JSONEncoder()
        let oldEndpoint = Data("{\"id\":\"\(UUID())\",\"name\":\"old\",\"kind\":\"socks5\",\"host\":\"127.0.0.1\",\"port\":9}".utf8)
        let old = try decoder.decode(ProxyEndpoint.self, from: oldEndpoint)
        try check(old.obfsPasswordReference == nil && old.secretReferences.isEmpty, "old endpoint decodes absent obfs reference")
        let defaults = try decoder.decode(ProxyOptions.self, from: Data("{}".utf8))
        try check(defaults.hysteria2Obfs == nil && defaults.hysteria2Up == nil && defaults.hysteria2Down == nil && defaults.hysteria2Ports == nil && defaults.hysteria2HopInterval == nil, "old options have no HY2 fields")
        try check(defaults.anyTLSIdleSessionCheckInterval == nil && defaults.anyTLSIdleSessionTimeout == nil && defaults.anyTLSMinIdleSession == nil && defaults.anyTLSDisableReuse == nil && defaults.certificateFingerprint == nil, "old options have no AnyTLS or certificate pin fields")
        try check(ProxyKind.allCases.map(\.rawValue) == ["socks5", "http", "https", "ss", "vmess", "vless", "trojan", "hysteria2", "anytls"], "exact nine canonical proxy kinds retain old order")
        try check(Hysteria2Obfuscation.allCases == [.salamander], "only salamander obfuscation is public")
        for kind in ["hy2", "HY2", "Hysteria2", "AnyTLS", "any-tls"] {
            try rejects("noncanonical persisted kind fails closed") { _ = try decoder.decode(ProxyKind.self, from: encoder.encode(kind)) }
        }
        for obfs in ["", "gecko", "Salamander", "none", "unknown"] {
            try rejects("unknown or empty HY2 obfuscation fails closed") { _ = try decoder.decode(ProxyOptions.self, from: encoder.encode(["hysteria2Obfs": obfs])) }
        }
        for key in ["password", "obfs-password", "obfsPassword", "hysteria2ObfsPassword", "auth", "fingerprint"] {
            try rejects("secret or nonpublic option key fails closed") { _ = try decoder.decode(ProxyOptions.self, from: encoder.encode([key: "private-test-secret"])) }
        }
        let pin = String(repeating: "ab", count: 32)
        let colonPin = Array(repeating: "AB", count: 32).joined(separator: ":")
        let fullHY2 = ProxyOptions(serverName: "tls.example.invalid", udp: true, alpn: ["h3", "h3"], hysteria2Obfs: .salamander, hysteria2Up: "12 Mbps", hysteria2Down: "2 MBps", hysteria2Ports: "30001-30003,30005/30007", hysteria2HopInterval: "5-10", certificateFingerprint: pin)
        let fullAnyTLS = ProxyOptions(serverName: "tls.example.invalid", clientFingerprint: "chrome", udp: false, alpn: ["http/1.1", "h2", "http/1.1"], anyTLSIdleSessionCheckInterval: 0, anyTLSIdleSessionTimeout: 0, anyTLSMinIdleSession: 0, anyTLSDisableReuse: false, certificateFingerprint: colonPin)
        for options in [fullHY2, fullAnyTLS, ProxyOptions(anyTLSIdleSessionCheckInterval: 6, anyTLSIdleSessionTimeout: 30, anyTLSMinIdleSession: 2, anyTLSDisableReuse: true)] {
            try check(try decoder.decode(ProxyOptions.self, from: encoder.encode(options)) == options, "new public options round trip exactly including zero and false")
        }
        var endpoint = ProxyEndpoint(name: "two roles", kind: .hysteria2, host: "127.0.0.1", port: 9, credentialReference: "primary-ref", options: fullHY2, obfsPasswordReference: "obfs-ref")
        try check(endpoint.secretReferences == ["primary-ref", "obfs-ref"], "endpoint role reference union")
        try check(try decoder.decode(ProxyEndpoint.self, from: encoder.encode(endpoint)) == endpoint, "endpoint two references round trip")
        endpoint.obfsPasswordReference = "primary-ref"
        try check(endpoint.secretReferences == ["primary-ref"], "endpoint role references deduplicate")
        endpoint.credentialReference = nil
        try check(endpoint.secretReferences == ["primary-ref"], "secondary-only union stays endpoint-owned")
        endpoint.obfsPasswordReference = nil
        try check(endpoint.secretReferences.isEmpty, "nil role union is empty")

        func compileNode(_ kind: ProxyKind, _ options: ProxyOptions = .init(), obfsReference: String? = nil) throws {
            let node = ProxyEndpoint(name: "synthetic-invalid", kind: kind, host: "127.0.0.1", port: 9, options: options, obfsPasswordReference: obfsReference)
            _ = try ConfigurationCompiler.compile(profile: .init(name: "reject", defaultAction: .proxy, defaultProxyID: node.id, defaultProxyTCPOnly: kind == .http || kind == .https), proxies: [node])
        }
        for kind in ProxyKind.allCases where kind != .hysteria2 {
            for options in [ProxyOptions(hysteria2Obfs: .salamander), .init(hysteria2Up: "1"), .init(hysteria2Down: "1"), .init(hysteria2Ports: "443"), .init(hysteria2HopInterval: "0")] {
                try rejects("HY2 fields rejected on every other kind") { try compileNode(kind, options) }
            }
            try rejects("obfs reference rejected on every other kind") { try compileNode(kind, obfsReference: "secondary-ref") }
        }
        for kind in ProxyKind.allCases where kind != .anytls {
            for options in [ProxyOptions(anyTLSIdleSessionCheckInterval: 0), .init(anyTLSIdleSessionTimeout: 0), .init(anyTLSMinIdleSession: 0), .init(anyTLSDisableReuse: false)] {
                try rejects("AnyTLS zero and false fields rejected on every other kind") { try compileNode(kind, options) }
            }
        }
        for kind in ProxyKind.allCases where kind != .hysteria2 && kind != .anytls {
            try rejects("certificate pin not silently applied to legacy kinds") { try compileNode(kind, .init(certificateFingerprint: pin)) }
        }
        for kind: ProxyKind in [.hysteria2, .anytls] {
            for options in [ProxyOptions(cipher: "auto"), .init(alterID: 0), .init(transport: .ws), .init(transport: .grpc), .init(wsPath: "/"), .init(wsHost: "ws.example.invalid"), .init(grpcServiceName: ""), .init(flow: ""), .init(flow: "xtls-rprx-vision"), .init(realityPublicKey: String(repeating: "A", count: 43)), .init(realityShortID: ""), .init(packetEncoding: .xudp), .init(skipCertificateVerify: true)] {
                try rejects("intrinsic TLS protocols reject unrelated or insecure fields") { try compileNode(kind, options) }
            }
            for badPin in ["", "chrome", "sha256/" + pin, String(repeating: "a", count: 63), String(repeating: "g", count: 64), " " + pin, pin + "\n", pin + ":", "a:b" + String(repeating: "a", count: 62)] {
                try rejects("invalid certificate pin fails closed") { try compileNode(kind, .init(certificateFingerprint: badPin)) }
            }
            for alpn in [[""], ["h3\n"], ["h3 h2"], [String(repeating: "a", count: 256)], Array(repeating: "h3", count: 33)] {
                try rejects("new protocol ALPN validation unchanged") { try compileNode(kind, .init(alpn: alpn)) }
            }
        }
        try rejects("HY2 explicit UDP false rejected instead of ignored") { try compileNode(.hysteria2, .init(udp: false)) }
        try rejects("HY2 has no uTLS client fingerprint") { try compileNode(.hysteria2, .init(clientFingerprint: "chrome")) }
        try rejects("AnyTLS unknown client fingerprint rejected") { try compileNode(.anytls, .init(clientFingerprint: "bogus")) }
        try rejects("HY2 obfs mode requires secret reference") { try compileNode(.hysteria2, .init(hysteria2Obfs: .salamander)) }
        try rejects("HY2 orphan obfs secret reference rejected") { try compileNode(.hysteria2, obfsReference: "secondary-ref") }
        for reference in ["", " ", "bad\nreference", String(repeating: "a", count: 1_025)] {
            try rejects("HY2 empty or unsafe obfs references rejected") { try compileNode(.hysteria2, .init(hysteria2Obfs: .salamander), obfsReference: reference) }
        }
        for value in ["", "0", "65536", "-1", "65535-65536", "20-10", "1,,2", "1/", "*", "1-2-3", "1\n", String(repeating: "1", count: 1_025), Array(repeating: "1", count: 29).joined(separator: ",")] {
            try rejects("HY2 invalid port list rejected without uint16 wrapping") { try compileNode(.hysteria2, .init(hysteria2Ports: value)) }
        }
        for value in ["", "1", "4", "-5", "10-5", "0-5", "4-10", "5s", "2147483648", "5\n", String(repeating: "5", count: 65)] {
            try rejects("HY2 hop rejects clamp overflow unit and invalid ranges") { try compileNode(.hysteria2, .init(hysteria2Ports: "443", hysteria2HopInterval: value)) }
        }
        try rejects("HY2 hop cannot be silently unused without ports") { try compileNode(.hysteria2, .init(hysteria2HopInterval: "0")) }
        for value in ["", "-1", "1.5 Mbps", "1 mbps", "1 MiBps", "1 Gbps ", "1\nMbps", "18446744073709551615 TBps", String(repeating: "1", count: 65)] {
            for down in [false, true] {
                try rejects("HY2 malformed or overflowing bandwidth rejected") { try compileNode(.hysteria2, .init(hysteria2Up: down ? nil : value, hysteria2Down: down ? value : nil)) }
            }
        }
        for value in [-1, 2_147_483_648, Int.max] {
            for options in [ProxyOptions(anyTLSIdleSessionCheckInterval: value), .init(anyTLSIdleSessionTimeout: value), .init(anyTLSMinIdleSession: value)] {
                try rejects("AnyTLS session negatives and overflow rejected") { try compileNode(.anytls, options) }
            }
        }
        // Accepted input is also checked without rewriting units, explicit zeros, ALPN order or empty arrays.
        for value in ["0", "1", "12 Mbps", "1 bps", "2 Bps", "3Kbps", "4 KBps", "5 MBps", "6Gbps", "7 GBps", "8 Tbps", "9TBps"] {
            try compileNode(.hysteria2, .init(hysteria2Up: value, hysteria2Down: value)); count += 1
        }
        for value in ["0", "5", "5-10", "2147483647"] {
            try compileNode(.hysteria2, .init(hysteria2Ports: "1,443-445/65535", hysteria2HopInterval: value)); count += 1
        }
        try compileNode(.hysteria2, .init(hysteria2Ports: Array(repeating: "1", count: 28).joined(separator: ","))); count += 1
        try compileNode(.anytls, .init(anyTLSIdleSessionCheckInterval: 2_147_483_647, anyTLSIdleSessionTimeout: 2_147_483_647, anyTLSMinIdleSession: 2_147_483_647)); count += 1

        guard let resolved = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw Failure(description: "HY2 temporary root") }
        defer { free(resolved) }
        let root = URL(fileURLWithPath: String(cString: resolved), isDirectory: true).appendingPathComponent("VeyraHY2AnyTLS-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let listeners = EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353)
        let primary = "runtime-primary-canary-\"quoted\"\nvalue"
        let secondary = "runtime-secondary-canary-\"quoted\"\nvalue"
        let base: Set<String> = ["type", "server", "port"]
        func keys(_ yaml: String) -> [String] {
            guard let start = yaml.range(of: "\nproxies:\n"), let end = yaml.range(of: "\nrules:\n", range: start.upperBound..<yaml.endIndex) else { return [] }
            return yaml[start.upperBound..<end.lowerBound].components(separatedBy: "\n").filter { $0.hasPrefix("    ") && !$0.hasPrefix("      ") }.map { String($0.dropFirst(4).prefix { $0 != ":" }) }
        }
        let minimal: [(ProxyKind, ProxyOptions?, Set<String>)] = [
            (.socks5, nil, ["udp"]), (.http, nil, []), (.https, nil, ["tls", "skip-cert-verify"]),
            (.shadowsocks, .init(cipher: "aes-256-gcm"), ["udp", "cipher"]),
            (.vmess, nil, ["udp", "cipher", "alterId", "network"]), (.vless, nil, ["udp", "network"]),
            (.trojan, nil, ["udp", "skip-cert-verify", "network"]), (.hysteria2, nil, ["skip-cert-verify"]),
            (.anytls, nil, ["udp", "skip-cert-verify"])
        ]
        var fixtures = minimal
        fixtures.append((.hysteria2, fullHY2, ["skip-cert-verify", "sni", "alpn", "fingerprint", "obfs", "up", "down", "ports", "hop-interval"]))
        fixtures.append((.anytls, fullAnyTLS, ["udp", "skip-cert-verify", "sni", "alpn", "client-fingerprint", "fingerprint", "idle-session-check-interval", "idle-session-timeout", "min-idle-session", "disable-reuse"]))
        fixtures.append((.hysteria2, .init(udp: true, alpn: [], hysteria2Ports: "1,65535", hysteria2HopInterval: "0"), ["skip-cert-verify", "alpn", "ports", "hop-interval"]))
        fixtures.append((.anytls, .init(udp: true, alpn: [], anyTLSIdleSessionCheckInterval: 6, anyTLSIdleSessionTimeout: 30, anyTLSMinIdleSession: 2, anyTLSDisableReuse: true), ["udp", "skip-cert-verify", "alpn", "idle-session-check-interval", "idle-session-timeout", "min-idle-session", "disable-reuse"]))
        fixtures.append((.anytls, .init(udp: false), ["udp", "skip-cert-verify"]))
        for version in NodeIPVersion.allCases {
            fixtures.append((.hysteria2, .init(ipVersion: version), ["skip-cert-verify", "ip-version"]))
            fixtures.append((.anytls, .init(ipVersion: version), ["udp", "skip-cert-verify", "ip-version"]))
        }
        var engineChecks = 0
        for (index, fixture) in fixtures.enumerated() {
            let (kind, options, additional) = fixture
            let requiredPassword = ![.socks5, .http, .https].contains(kind)
            let hasObfs = options?.hysteria2Obfs != nil
            let node = ProxyEndpoint(name: "synthetic-\(index)", kind: kind, host: "127.0.0.1", port: 9,
                                     credentialReference: requiredPassword ? "private-primary-ref" : nil,
                                     options: options, obfsPasswordReference: hasObfs ? "private-secondary-ref" : nil)
            let profile = NetworkProfile(name: "synthetic", defaultAction: .proxy, defaultProxyID: node.id, defaultProxyTCPOnly: kind == .http || kind == .https)
            let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [node], listeners: listeners)
            let provider = Credentials(["private-primary-ref": kind == .vmess || kind == .vless ? "00000000-0000-4000-8000-000000000001" : primary, "private-secondary-ref": secondary])
            let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [node], listeners: listeners, credentialProvider: provider)
            let reads = await provider.references()
            try check(reads == (requiredPassword ? ["private-primary-ref"] + (hasObfs ? ["private-secondary-ref"] : []) : []), "only required active role secrets read")
            try check(Mirror(reflecting: material).children.isEmpty, "HY2/AnyTLS runtime material has no reflected children")
            for value in [primary, secondary, "private-primary-ref", "private-secondary-ref"] {
                try check(!preview.mihomo.contains(value) && !preview.coreDNS.contains(value) && !preview.warnings.joined().contains(value), "preview exposes no role secret or reference")
                try check(!String(describing: material).contains(value) && !String(reflecting: material).contains(value), "opaque material descriptions expose no role data")
            }
            try check(!preview.mihomo.contains("    password:") && !preview.mihomo.contains("    uuid:") && !preview.mihomo.contains("    obfs-password:"), "preview contains no authentication fields for either role")
            let expectedPreview = base.union(additional)
            try check(Set(keys(preview.mihomo)) == expectedPreview && keys(preview.mihomo).count == expectedPreview.count, "exact preview field keys for \(kind.rawValue) fixture \(index)")
            let prepared = try material.write(to: root)
            let runtime = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
            var expectedRuntime = expectedPreview
            if requiredPassword { expectedRuntime.insert(kind == .vmess || kind == .vless ? "uuid" : "password") }
            if hasObfs { expectedRuntime.insert("obfs-password") }
            try check(Set(keys(runtime)) == expectedRuntime && keys(runtime).count == expectedRuntime.count, "exact runtime field keys for \(kind.rawValue) fixture \(index)")
            let publicJSON = String(decoding: try encoder.encode(AppConfiguration(proxies: [node], profiles: [profile])), as: UTF8.self)
            let preparedJSON = String(decoding: try encoder.encode(prepared), as: UTF8.self)
            for value in ["runtime-primary-canary", "runtime-secondary-canary"] {
                try check(!publicJSON.contains(value) && !preparedJSON.contains(value), "public and prepared JSON never carry either secret")
            }
            for reference in node.secretReferences { try check(!runtime.contains(reference), "runtime contains secret values not references") }
            if kind == .hysteria2 || kind == .anytls {
                for yaml in [preview.mihomo, runtime] {
                    try check(!yaml.contains("    tls:") && !yaml.contains("    network:") && !yaml.contains("    servername:"), "intrinsic TLS new protocols omit unsupported legacy keys")
                    try check(yaml.contains("    skip-cert-verify: false\n") && !yaml.contains("skip-cert-verify: true"), "new protocols always emit certificate verification enabled")
                    if let version = options?.ipVersion {
                        try check(yaml.contains("    ip-version: \"\(version.rawValue)\"\n"), "explicit IP-family choice including dual is retained exactly in preview and runtime")
                    } else { try check(!yaml.contains("    ip-version:"), "absent IP-family choice preserves pinned adapter default") }
                    for field in ["tfo", "mptcp", "routing-mark", "interface-name", "dialer-proxy"] {
                        try check(!yaml.contains("    \(field):"), "unmodeled active BasicOption is never claimed honored")
                    }
                    if kind == .hysteria2 { try check(!yaml.contains("    udp:") && !yaml.contains("    client-fingerprint:"), "HY2 emits neither unsupported UDP nor uTLS field") }
                    else { try check(yaml.contains("    udp: \(options?.udp ?? true)\n"), "AnyTLS real UDP value and nil enabled default") }
                    if let pin = options?.certificateFingerprint { try check(yaml.contains("    fingerprint: \"\(pin)\"\n"), "server certificate pin uses fingerprint not client-fingerprint") }
                    if let alpn = options?.alpn { try check(yaml.contains("    alpn: [" + alpn.map { "\"" + $0 + "\"" }.joined(separator: ", ") + "]\n"), "intrinsic TLS ALPN order duplicates and explicit empty retained") }
                }
                try check(runtime.contains("    password: \"runtime-primary-canary-\\\"quoted\\\"\\u000Avalue\"\n"), "new protocol primary password escaped only in private runtime")
                if hasObfs { try check(runtime.contains("    obfs-password: \"runtime-secondary-canary-\\\"quoted\\\"\\u000Avalue\"\n"), "obfs password escaped only in private runtime") }
            }
            if options == fullHY2 {
                for field in ["up: \"12 Mbps\"", "down: \"2 MBps\"", "ports: \"30001-30003,30005/30007\"", "hop-interval: \"5-10\""] { try check(runtime.contains("    " + field + "\n"), "HY2 exact core string field survives") }
            }
            if options == fullAnyTLS {
                for field in ["idle-session-check-interval: 0", "idle-session-timeout: 0", "min-idle-session: 0", "disable-reuse: false"] { try check(runtime.contains("    " + field + "\n"), "AnyTLS zero and false remain actual values") }
            }
            if let mihomoExecutable {
                let engineRoot = root.appendingPathComponent("engine-\(index)", isDirectory: true)
                try check(try mihomoSyntaxAccepted(mihomoExecutable, configurationPath: prepared.mihomoConfigPath, root: engineRoot), "pinned HY2/AnyTLS synthetic loopback syntax fixture \(index)")
                engineChecks += 1
            }
        }
        let same = ProxyEndpoint(name: "same role ref", kind: .hysteria2, host: "127.0.0.1", port: 9, credentialReference: "shared-ref", options: .init(hysteria2Obfs: .salamander), obfsPasswordReference: "shared-ref")
        let other = ProxyEndpoint(name: "other role ref", kind: .anytls, host: "127.0.0.1", port: 9, credentialReference: "shared-ref")
        let profile = NetworkProfile(name: "dedupe", defaultAction: .proxy, defaultProxyID: same.id, rules: [.init(name: "other", priority: 1, match: .init(kind: .domain, value: "example.invalid"), action: .proxy, proxyID: other.id)])
        let cached = Credentials(["shared-ref": primary])
        let shared = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [same, other], listeners: listeners, credentialProvider: cached)
        let cacheReads = await cached.references()
        try check(cacheReads == ["shared-ref"], "one shared cache deduplicates primary secondary and multiple endpoints")
        let sharedPrepared = try shared.write(to: root)
        let sharedRuntime = try String(contentsOfFile: sharedPrepared.mihomoConfigPath, encoding: .utf8)
        try check(sharedRuntime.components(separatedBy: "    password:").count == 3 && sharedRuntime.contains("    obfs-password:"), "shared role secret rendered for every required role")

        let secured = ProxyEndpoint(name: "fail closed", kind: .hysteria2, host: "127.0.0.1", port: 9, credentialReference: "primary-ref", options: .init(hysteria2Obfs: .salamander), obfsPasswordReference: "secondary-ref")
        let securedProfile = NetworkProfile(name: "fail closed", defaultAction: .proxy, defaultProxyID: secured.id)
        let entriesBeforeFailures = try FileManager.default.contentsOfDirectory(atPath: root.path).sorted()
        for values in [[String: String](), ["primary-ref": primary], ["primary-ref": primary, "secondary-ref": ""], ["primary-ref": "", "secondary-ref": secondary], ["primary-ref": primary, "secondary-ref": String(repeating: "x", count: 4_097)]] {
            let provider = Credentials(values)
            do {
                _ = try await ConfigurationCompiler.runtimeMaterial(profile: securedProfile, proxies: [secured], listeners: listeners, credentialProvider: provider)
                throw Failure(description: "missing or empty role secret must not create an unobfuscated connection")
            } catch let error as RuntimePreparationError {
                try check(error == .credentialsUnavailable, "missing empty oversized primary or secondary produces generic failure")
                let descriptions = String(describing: error) + String(reflecting: error) + error.localizedDescription
                for value in ["primary-ref", "secondary-ref", "runtime-primary-canary", "runtime-secondary-canary"] { try check(!descriptions.contains(value), "credential failure has zero role/reference leaks") }
                try check(Mirror(reflecting: error).children.isEmpty, "credential error has no secret payload")
            }
        }
        for values in [[String: String](), ["primary-ref": primary]] {
            let failing = FailingCredentials(values)
            do {
                _ = try await ConfigurationCompiler.runtimeMaterial(profile: securedProfile, proxies: [secured], listeners: listeners, credentialProvider: failing)
                throw Failure(description: "provider error must not escape")
            } catch let error as RuntimePreparationError {
                try check(error == .credentialsUnavailable, "both-role provider errors normalized")
                let descriptions = String(describing: error) + String(reflecting: error) + error.localizedDescription
                for value in ["provider-private-primary", "provider-private-obfs", "primary-ref", "secondary-ref"] { try check(!descriptions.contains(value), "provider error private payload never leaks") }
            }
            let failedReads = await failing.references()
            try check(failedReads == (values.isEmpty ? ["primary-ref"] : ["primary-ref", "secondary-ref"]), "provider failure tested for each credential role")
        }
        var invalid = secured; invalid.obfsPasswordReference = nil
        let untouched = Credentials(["primary-ref": primary])
        do {
            _ = try await ConfigurationCompiler.runtimeMaterial(profile: securedProfile, proxies: [invalid], listeners: listeners, credentialProvider: untouched)
            throw Failure(description: "incomplete obfs role must fail before reading provider")
        } catch let error as RuntimePreparationError { try check(error == .invalidConfiguration, "incomplete obfs combination rejected before credentials") }
        let untouchedReads = await untouched.references()
        try check(untouchedReads.isEmpty, "invalid obfs reads zero provider secrets")
        invalid = secured; invalid.credentialReference = nil
        do {
            _ = try await ConfigurationCompiler.runtimeMaterial(profile: securedProfile, proxies: [invalid], listeners: listeners, credentialProvider: untouched)
            throw Failure(description: "primary remains required with obfs configured")
        } catch let error as RuntimePreparationError { try check(error == .incompleteAuthentication, "missing primary cannot borrow obfs password") }
        let stillUntouched = await untouched.references()
        try check(stillUntouched.isEmpty, "missing primary fails before resolving secondary")
        try check(try FileManager.default.contentsOfDirectory(atPath: root.path).sorted() == entriesBeforeFailures, "failed preparation leaves no runtime generations or secret files")
        for host in ["127.0.0.1", "::ffff:127.0.0.1", "localhost"] {
            var cycle = secured; cycle.host = host
            cycle.options?.hysteria2Ports = "\(listeners.mixedPort - 1)-\(listeners.mixedPort + 1)"
            try rejects("HY2 hopping ports cannot bypass loopback listener-cycle protection") {
                _ = try ConfigurationCompiler.compile(profile: securedProfile, proxies: [cycle], listeners: listeners)
            }
        }
        if mihomoExecutable != nil { print("Pinned Mihomo HY2/AnyTLS -t: \(engineChecks) synthetic loopback configurations passed; syntax only, no outbound probes") }
        return count
    }

    /// Public persistence and code-generation contracts; the simulator remains destinationIP-only.
    private static func ipResolutionChecks(mihomoExecutable: URL?) async throws -> Int {
        var count = 0
        func check(_ predicate: @autoclosure () throws -> Bool, _ name: String) throws {
            count += 1
            if try !predicate() { throw Failure(description: name) }
        }
        func rejects(_ name: String, _ operation: () throws -> Void) throws {
            count += 1
            do { try operation() } catch { return }
            throw Failure(description: name)
        }
        let decoder = JSONDecoder(), encoder = JSONEncoder()
        let rawVersions = ["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"]
        try check(NodeIPVersion.allCases == [.dual, .ipv4, .ipv6, .ipv4Prefer, .ipv6Prefer], "IP-family public cases and order are bounded")
        try check(NodeIPVersion.allCases.map(\.rawValue) == rawVersions, "exact pinned IP-family raw strings")
        for (version, raw) in zip(NodeIPVersion.allCases, rawVersions) {
            try check(try encoder.encode(version) == encoder.encode(raw), "IP-family enum encodes a plain canonical string")
            try check(try decoder.decode(NodeIPVersion.self, from: encoder.encode(raw)) == version, "IP-family enum decodes canonical string")
            let options = ProxyOptions(ipVersion: version)
            try check(try decoder.decode(ProxyOptions.self, from: encoder.encode(options)) == options, "explicit IP-family model round trip")
            let json = try JSONSerialization.jsonObject(with: encoder.encode(options)) as? [String: Any]
            try check(json?["ipVersion"] as? String == raw, "public JSON uses ipVersion and never the engine key")
            try check(json?["ip-version"] == nil, "public model does not acquire engine aliases")
            let node = ProxyEndpoint(name: "round trip", kind: .hysteria2, host: "127.0.0.1", port: 9, options: options)
            let config = AppConfiguration(proxies: [node])
            try check(try decoder.decode(AppConfiguration.self, from: encoder.encode(config)) == config, "schema 2 preserves all explicit IP-family values")
        }
        for raw in ["", "4", "6", "auto", "IPv4", "DUAL", "ipv4Prefer", "prefer-ipv6", "ipv4-only", " ipv4", "ipv6\n", String(repeating: "a", count: 257)] {
            try rejects("unknown or noncanonical IP-family cannot silently default to dual") {
                _ = try decoder.decode(ProxyOptions.self, from: encoder.encode(["ipVersion": raw]))
            }
        }
        for literal in ["0", "4", "true", "[]", "{}"] {
            try rejects("IP-family requires string type") { _ = try decoder.decode(ProxyOptions.self, from: Data("{\"ipVersion\":\(literal)}".utf8)) }
        }
        for literal in ["{}", "{\"ipVersion\":null}", "{\"tls\":false,\"transport\":\"tcp\"}"] {
            let old = try decoder.decode(ProxyOptions.self, from: Data(literal.utf8))
            try check(old.ipVersion == nil && old == .init(), "literal legacy options decode with no IP-family override")
            let json = try JSONSerialization.jsonObject(with: encoder.encode(old)) as? [String: Any]
            try check(json?["ipVersion"] == nil, "nil IP-family stays absent when re-encoded")
        }
        for kind in ProxyKind.allCases where kind != .hysteria2 && kind != .anytls {
            for version in NodeIPVersion.allCases {
                let node = ProxyEndpoint(name: "unsupported", kind: kind, host: "127.0.0.1", port: 9,
                                         options: .init(cipher: kind == .shadowsocks ? "aes-256-gcm" : nil, ipVersion: version))
                let profile = NetworkProfile(name: "unsupported", defaultAction: .proxy, defaultProxyID: node.id, defaultProxyTCPOnly: kind == .http || kind == .https)
                try check(PolicyValidator.validate(profile: profile, proxies: [node]).contains { $0.severity == .error && $0.id.hasSuffix(".ipVersion") }, "other kinds have no unverified IP-family support claim")
                try rejects("unsupported-kind explicit dual is not silently ignored either") { _ = try ConfigurationCompiler.compile(profile: profile, proxies: [node]) }
            }
        }
        for (key, value) in [("tfo", "false"), ("tfo", "true"), ("mptcp", "false"), ("mptcp", "true"), ("routing-mark", "0"), ("routing-mark", "1"), ("interface-name", "\"\""), ("dialer-proxy", "\"\"")] {
            try rejects("unmodeled BasicOption must not silently survive public-model decoding") {
                _ = try decoder.decode(ProxyOptions.self, from: Data("{\"\(key)\":\(value)}".utf8))
            }
        }

        let legacyLiteral = Data("{\"kind\":\"ipCIDR\",\"value\":\"10.1.2.3/8\",\"destinationPort\":443,\"transport\":\"tcp\"}".utf8)
        let legacy = try decoder.decode(RuleMatch.self, from: legacyLiteral)
        try check(legacy.noResolve == nil && legacy == .init(kind: .ipCIDR, value: "10.1.2.3/8", destinationPort: 443, transport: .tcp), "literal legacy rule decodes with nil resolution option")
        let nullLiteral = Data("{\"kind\":\"ipCIDR\",\"value\":\"10.1.2.3/8\",\"transport\":\"any\",\"noResolve\":null}".utf8)
        try check(try decoder.decode(RuleMatch.self, from: nullLiteral).noResolve == nil, "explicit null preserves legacy IP behavior")
        for literal in ["0", "1", "\"true\"", "\"false\"", "[]", "{}"] {
            try rejects("noResolve requires a real JSON boolean") {
                _ = try decoder.decode(RuleMatch.self, from: Data("{\"kind\":\"ipCIDR\",\"value\":\"10.0.0.0/8\",\"transport\":\"any\",\"noResolve\":\(literal)}".utf8))
            }
        }
        let states: [Bool?] = [nil, true, false]
        for flag in states {
            let match = RuleMatch(kind: .ipCIDR, value: "10.1.2.3/8", destinationPort: 65535, transport: .udp, noResolve: flag)
            try check(try decoder.decode(RuleMatch.self, from: encoder.encode(match)) == match, "noResolve nil true and false round trip exactly")
            let json = try JSONSerialization.jsonObject(with: encoder.encode(match)) as? [String: Any]
            try check((json?["noResolve"] as? Bool) == flag, "nil is absent and explicit booleans remain explicit")
            let rule = RoutingRule(name: "round trip", priority: 1, match: match)
            let config = AppConfiguration(profiles: [.init(name: "round trip", rules: [rule])])
            try check(try decoder.decode(AppConfiguration.self, from: encoder.encode(config)) == config, "whole configuration preserves optional resolution intent")
        }
        try check(RuleMatch(kind: .ipCIDR, value: "10.0.0.0/8") != .init(kind: .ipCIDR, value: "10.0.0.0/8", noResolve: true), "stored nil remains distinct from explicit true despite semantic duplicate identity")
        for kind in MatchKind.allCases where kind != .ipCIDR {
            let value: String
            switch kind {
            case .domain, .domainSuffix: value = "example.invalid"
            case .application: value = "com.example.Fixture"
            case .all: value = "*"
            case .ipCIDR: preconditionFailure("excluded")
            }
            for flag in [true, false] {
                for enabled in [true, false] {
                    let rule = RoutingRule(name: "invalid", enabled: enabled, priority: 1, match: .init(kind: kind, value: value, noResolve: flag))
                    let profile = NetworkProfile(name: "invalid", rules: [rule])
                    try check(PolicyValidator.validate(profile: profile, proxies: []).contains { $0.severity == .error && $0.id.hasSuffix(".noResolve") }, "every non-IP kind rejects both explicit booleans even when disabled")
                    try rejects("non-IP noResolve is never dropped by compiler") { _ = try ConfigurationCompiler.compile(profile: profile, proxies: []) }
                }
            }
        }
        for first in states {
            for second in states {
                let rules = [RoutingRule(name: "first", priority: 1, match: .init(kind: .ipCIDR, value: "10.1.2.3/8", noResolve: first)),
                             RoutingRule(name: "second", priority: 2, match: .init(kind: .ipCIDR, value: "10.255.255.255/8", noResolve: second))]
                let profile = NetworkProfile(name: "identity", rules: rules)
                let duplicate = PolicyValidator.validate(profile: profile, proxies: []).contains { $0.id.hasSuffix(".duplicateMatch") }
                let equivalent = (first ?? true) == (second ?? true)
                try check(duplicate == equivalent, "semantic duplicate identity canonicalizes network and nil=true but false distinct")
                if equivalent { try rejects("semantic duplicate IP rules cannot compile") { _ = try ConfigurationCompiler.compile(profile: profile, proxies: []) } }
                else { _ = try ConfigurationCompiler.compile(profile: profile, proxies: []); count += 1 }
            }
        }
        for badPort in [Int.min, -1, 0, 65536, Int.max] {
            for flag in states {
                let rule = RoutingRule(name: "bounds", priority: 1, match: .init(kind: .ipCIDR, value: "10.0.0.0/8", destinationPort: badPort, noResolve: flag))
                try rejects("resolution option never bypasses port bounds") { _ = try ConfigurationCompiler.compile(profile: .init(name: "bounds", rules: [rule]), proxies: []) }
            }
        }
        for badCIDR in ["10.0.0.1/-1", "10.0.0.1/33", "::1/129", "::1/-1", "example.invalid/24"] {
            for flag in states {
                let rule = RoutingRule(name: "bounds", priority: 1, match: .init(kind: .ipCIDR, value: badCIDR, noResolve: flag))
                try rejects("resolution option never bypasses CIDR family bounds") { _ = try ConfigurationCompiler.compile(profile: .init(name: "bounds", rules: [rule]), proxies: []) }
            }
        }
        for (input, expected) in [("10.1.2.3/0", "0.0.0.0/0"), ("10.1.2.3/32", "10.1.2.3/32"), ("2001:db8::1/0", "0:0:0:0:0:0:0:0/0"), ("2001:db8::1/128", "2001:db8:0:0:0:0:0:1/128")] {
            for flag in states {
                let rule = RoutingRule(name: "bounds", priority: 1, match: .init(kind: .ipCIDR, value: input, noResolve: flag))
                let yaml = try ConfigurationCompiler.compile(profile: .init(name: "bounds", rules: [rule]), proxies: []).mihomo
                try check(yaml.contains(expected + ",DIRECT" + ((flag ?? true) ? ",no-resolve" : "") + "\"\n"), "CIDR zero and maximum prefix boundaries retain resolution semantics")
            }
        }

        guard let resolved = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw Failure(description: "IP resolution temporary root") }
        defer { free(resolved) }
        let root = URL(fileURLWithPath: String(cString: resolved), isDirectory: true).appendingPathComponent("VeyraIPResolution-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let listeners = EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353)
        var engineChecks = 0
        let families = [("10.1.2.3/8", "IP-CIDR,10.0.0.0/8", "10.5.6.7", "192.0.2.1"),
                        ("2001:db8::1/32", "IP-CIDR6,2001:db8:0:0:0:0:0:0/32", "2001:db8::2", "2001:db9::2")]
        let shapes: [(Int?, TrafficProtocol)] = [(nil, .any), (1, .any), (nil, .udp), (65535, .tcp)]
        var fixture = 0
        for (input, predicate, inside, outside) in families {
            for flag in states {
                for (port, transport) in shapes {
                    defer { fixture += 1 }
                    let rule = RoutingRule(name: "resolution", priority: 1, match: .init(kind: .ipCIDR, value: input, destinationPort: port, transport: transport, noResolve: flag), action: .block)
                    let profile = NetworkProfile(name: "resolution", rules: [rule])
                    let noResolve = flag ?? true
                    var parts = [predicate + (noResolve ? ",no-resolve" : "")]
                    if let port { parts.append("DST-PORT,\(port)") }
                    if transport != .any { parts.append("NETWORK," + transport.rawValue.uppercased()) }
                    let expected = parts.count == 1 ? predicate + ",REJECT" + (noResolve ? ",no-resolve" : "")
                        : "AND,(" + parts.map { "(" + $0 + ")" }.joined(separator: ",") + "),REJECT"
                    let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [], listeners: listeners)
                    try check(preview.mihomo.contains("  - \"" + expected + "\"\n"), "plain and each AND shape compile exact noResolve placement")
                    let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [], listeners: listeners, credentialProvider: NoEngineCredentials())
                    let prepared = try material.write(to: root)
                    let runtime = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
                    try check(runtime.contains("  - \"" + expected + "\"\n"), "runtime and preview have identical resolution code generation")
                    if parts.count > 1 { try check(!runtime.contains("),REJECT,no-resolve"), "AND never leaks no-resolve to the outer target") }
                    var explicit = profile
                    explicit.rules[0].match.noResolve = true
                    let trueYAML = try ConfigurationCompiler.compile(profile: explicit, proxies: [], listeners: listeners).mihomo
                    if flag != false { try check(trueYAML == preview.mihomo, "nil and true are byte-identical to legacy compiler output") }
                    else { try check(trueYAML != preview.mihomo && !preview.mihomo.contains("no-resolve"), "false is distinct and emits no no-resolve token") }
                    let requestPort = port ?? 443
                    let requestTransport: TrafficProtocol = transport == .any ? .tcp : transport
                    try check(PolicyMatcher.evaluate(request: .init(domain: "example.invalid", destinationIP: inside, port: requestPort, transport: requestTransport), profile: profile).ruleID == rule.id, "simulator uses supplied matching IP for every resolution option")
                    for request in [RequestContext(domain: "localhost", port: requestPort, transport: requestTransport),
                                    .init(domain: inside, port: requestPort, transport: requestTransport),
                                    .init(domain: "example.invalid", destinationIP: outside, port: requestPort, transport: requestTransport),
                                    .init(domain: "example.invalid", destinationIP: "invalid", port: requestPort, transport: requestTransport)] {
                        try check(PolicyMatcher.evaluate(request: request, profile: profile).ruleID == nil, "simulator never resolves a domain or invents DNS/IP facts even with false")
                    }
                    if let port {
                        try check(PolicyMatcher.evaluate(request: .init(destinationIP: inside, port: port == 1 ? 2 : 1, transport: requestTransport), profile: profile).ruleID == nil, "IP AND preserves destination-port matching")
                    }
                    if transport != .any {
                        try check(PolicyMatcher.evaluate(request: .init(destinationIP: inside, port: requestPort, transport: transport == .tcp ? .udp : .tcp), profile: profile).ruleID == nil, "IP AND preserves transport matching")
                    }
                    if let mihomoExecutable {
                        try check(try mihomoSyntaxAccepted(mihomoExecutable, configurationPath: prepared.mihomoConfigPath, root: root.appendingPathComponent("engine-\(fixture)", isDirectory: true)), "pinned IPv4/IPv6 plain and AND resolution syntax fixture \(fixture)")
                        engineChecks += 1
                    }
                }
            }
        }
        let legacyRule = RoutingRule(name: "literal legacy", priority: 1, match: legacy)
        let legacyYAML = try ConfigurationCompiler.compile(profile: .init(name: "literal legacy", rules: [legacyRule]), proxies: []).mihomo
        try check(legacyYAML.contains("  - \"AND,((IP-CIDR,10.0.0.0/8,no-resolve),(DST-PORT,443),(NETWORK,TCP)),DIRECT\"\n"), "literal legacy fixture retains exact original AND code generation")
        let noProxy = Credentials([:])
        let invalid = RoutingRule(name: "invalid", priority: 1, match: .init(kind: .domain, value: "example.invalid", noResolve: false))
        do {
            _ = try await ConfigurationCompiler.runtimeMaterial(profile: .init(name: "invalid", rules: [invalid]), proxies: [], listeners: listeners, credentialProvider: noProxy)
            throw Failure(description: "invalid non-IP resolution option must fail runtime preparation")
        } catch let error as RuntimePreparationError { try check(error == .invalidConfiguration, "runtime rejects invalid resolution before credentials") }
        let reads = await noProxy.references()
        try check(reads.isEmpty, "invalid resolution model performs zero credential reads")

        for value in ["l o c a l fixture", " local fixture ", "Office / local", String(repeating: "a", count: 256), String(repeating: "é", count: 128)] {
            try check(SubscriptionSource.isValidDisplayName(value), "ordinary display names and exact UTF-8 byte boundary remain valid")
            let source = SubscriptionSource(name: value, displayHost: "example.invalid")
            try check(!PolicyValidator.validate(configuration: .init(subscriptions: [source])).contains { $0.severity == .error }, "public subscription validation shares allowed display-name contract")
        }
        let unsafeNames = ["", "   ", "\nfixture", "fixture\t", "fixture\u{0}", "fixture\u{202e}", "fixture\u{200b}",
                           "https://example.invalid/private", "token?private", "token#private", "user@example.invalid", "www.example.invalid", " WWW.EXAMPLE.INVALID ",
                           "example.invalid/private", "example.invalid/", String(repeating: "a", count: 257), String(repeating: "é", count: 129)]
        for value in unsafeNames {
            try check(!SubscriptionSource.isValidDisplayName(value), "URL credentials unsafe text and oversized names cannot enter public metadata")
            let source = SubscriptionSource(name: value, displayHost: "example.invalid")
            let config = AppConfiguration(subscriptions: [source])
            let decoded = try decoder.decode(AppConfiguration.self, from: encoder.encode(config))
            let issues = PolicyValidator.validate(configuration: decoded).filter { $0.severity == .error }
            try check(issues.contains { $0.id.hasSuffix(".name.publicMetadata") }, "external JSON cannot bypass subscription display-name boundary")
            if !value.isEmpty { try check(!issues.map(\.message).joined().contains(value), "invalid display-name diagnostic never echoes the rejected input") }
        }
        if mihomoExecutable != nil { print("Pinned Mihomo IP resolution -t: \(engineChecks) synthetic IPv4/IPv6 plain/AND configurations passed; syntax only, no DNS lookups or outbound probes") }
        return count
    }

    /// One real -t invocation shared by all standalone regression suites. Synthetic private files only.
    private static func mihomoSyntaxAccepted(_ executable: URL, configurationPath: String, root: URL) throws -> Bool {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let process = Process()
        process.executableURL = executable
        process.arguments = ["-t", "-d", root.path, "-f", configurationPath]
        process.currentDirectoryURL = root
        // Do not replay engine diagnostics, which can contain configuration material.
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        return process.terminationReason == .exit && process.terminationStatus == 0
    }

    /// Only synthetic nodes and fresh canonical temporary files reach the optional
    /// engine syntax checker. This does not start listeners or test connectivity.
    private static func compatibilityChecks(mihomoExecutable: URL?) async throws -> Int {
        var count = 0
        func check(_ predicate: @autoclosure () throws -> Bool, _ name: String) throws {
            count += 1
            if try !predicate() { throw Failure(description: name) }
        }
        func rejects(_ name: String, _ operation: () throws -> Void) throws {
            count += 1
            do { try operation() } catch { return }
            throw Failure(description: name)
        }
        let decoder = JSONDecoder(), encoder = JSONEncoder()
        let legacy = try decoder.decode(ProxyOptions.self, from: Data("{}".utf8))
        try check(legacy.udp == nil && legacy.alpn == nil && legacy.packetEncoding == nil, "legacy compatibility option defaults")
        for udp: Bool? in [nil, true, false] {
            for encoding: PacketEncoding? in [nil, .xudp, .packetaddr] {
                let options = ProxyOptions(udp: udp, alpn: ["http/1.1", "h2", "http/1.1"], packetEncoding: encoding)
                try check(try decoder.decode(ProxyOptions.self, from: encoder.encode(options)) == options, "new options round trip without order or bool loss")
            }
        }
        for value in ["packet", "unknown", "XUDP"] {
            try rejects("noncanonical persisted packet encoding rejected") {
                _ = try decoder.decode(ProxyOptions.self, from: Data("{\"packetEncoding\":\"\(value)\"}".utf8))
            }
        }
        let source = SubscriptionSource(name: "source", displayHost: "example.invalid")
        let oldSource = try decoder.decode(SubscriptionSource.self, from: encoder.encode(source))
        try check(oldSource.formatPreference == nil, "absent format preference remains absent")
        try check(SubscriptionFormat.allCases == [.automatic, .mihomo], "subscription negotiation enum is explicit and bounded")
        for preference: SubscriptionFormat? in [nil, .automatic, .mihomo] {
            var explicit = source
            explicit.formatPreference = preference
            let config = AppConfiguration(subscriptions: [explicit])
            let decoded = try decoder.decode(AppConfiguration.self, from: encoder.encode(config))
            try check(decoded.schemaVersion == 2 && decoded.subscriptions == [explicit], "schema 2 preserves optional format preference")
        }
        guard let resolved = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw Failure(description: "compatibility temporary root") }
        defer { free(resolved) }
        let root = URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
            .appendingPathComponent("VeyraCompatibility-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let listeners = EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353)
        let capable: [ProxyKind] = [.socks5, .shadowsocks, .vmess, .vless, .trojan]
        let modern: [ProxyKind] = [.vmess, .vless, .trojan]
        let orderedALPN = ["http/1.1", "h2", "http/1.1"]
        var cases: [(ProxyKind, ProxyOptions?)] = []
        for kind in capable {
            for udp: Bool? in [nil, true, false] {
                cases.append((kind, .init(cipher: kind == .shadowsocks ? "aes-256-gcm" : nil,
                                          tls: kind == .vmess || kind == .vless, flow: "", udp: udp,
                                          alpn: modern.contains(kind) ? orderedALPN : nil)))
            }
        }
        for kind: ProxyKind in [.http, .https] {
            for udp: Bool? in [nil, false] { cases.append((kind, .init(udp: udp))) }
        }
        for kind: ProxyKind in [.vmess, .vless] {
            for encoding: PacketEncoding in [.xudp, .packetaddr] {
                cases.append((kind, .init(tls: true, alpn: orderedALPN, packetEncoding: encoding)))
            }
        }
        for kind in modern { cases.append((kind, .init(tls: true, alpn: []))) }
        cases.append((.socks5, nil))
        var engineChecks = 0
        for (index, item) in cases.enumerated() {
            let (kind, options) = item
            let tcpOnly = kind == .http || kind == .https
            let node = ProxyEndpoint(name: "synthetic-\(index)", kind: kind, host: "127.0.0.1", port: 9,
                                     credentialReference: tcpOnly || kind == .socks5 ? nil : "fixture-credential", options: options)
            let profile = NetworkProfile(name: "compatibility", defaultAction: .proxy, defaultProxyID: node.id, defaultProxyTCPOnly: tcpOnly)
            let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [node], listeners: listeners)
            let credential = kind == .vmess || kind == .vless ? "00000000-0000-4000-8000-000000000001" : "synthetic-test-password"
            let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [node], listeners: listeners,
                                                                           credentialProvider: Credentials(["fixture-credential": credential]))
            let prepared = try material.write(to: root)
            let runtime = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
            for yaml in [preview.mihomo, runtime] {
                if tcpOnly {
                    try check(!yaml.contains("    udp:"), "HTTP/HTTPS never emit a UDP capability")
                    var anyProfile = profile; anyProfile.defaultProxyTCPOnly = false
                    try rejects("HTTP/HTTPS still reject unrestricted routes") { _ = try ConfigurationCompiler.compile(profile: anyProfile, proxies: [node]) }
                } else {
                    try check(yaml.contains("    udp: \(options?.udp ?? true)\n"), "UDP explicit true/false and legacy enabled default in both outputs")
                    try check(!yaml.contains("    udp: \(!(options?.udp ?? true))\n"), "UDP value is not contradicted")
                }
                try check(!yaml.contains("    flow:"), "empty or missing flow is omitted")
                if let alpn = options?.alpn {
                    let expected = alpn.isEmpty ? "    alpn: []\n" : "    alpn: [\"http/1.1\", \"h2\", \"http/1.1\"]\n"
                    try check(yaml.contains(expected), "ALPN order, duplicates and explicit empty list retained")
                    try check(yaml.contains("    skip-cert-verify: false"), "ALPN never disables certificate verification")
                } else { try check(!yaml.contains("    alpn:"), "absent ALPN stays absent") }
                if let encoding = options?.packetEncoding {
                    try check(yaml.contains("    packet-encoding: \"\(encoding.rawValue)\"\n"), "canonical packet encoding retained")
                } else { try check(!yaml.contains("    packet-encoding:"), "nil encoding preserves pinned protocol default") }
                try check(!yaml.contains("fixture-credential"), "no credential references in generated configurations")
            }
            try check(!preview.mihomo.contains(credential), "preview never resolves synthetic credential")
            if let mihomoExecutable {
                let engineRoot = root.appendingPathComponent("engine-\(index)", isDirectory: true)
                try check(try mihomoSyntaxAccepted(mihomoExecutable, configurationPath: prepared.mihomoConfigPath, root: engineRoot), "pinned Mihomo syntax check for synthetic case \(index) (\(kind.rawValue))")
                engineChecks += 1
            }
        }
        func compileNode(_ kind: ProxyKind, _ options: ProxyOptions) throws {
            let node = ProxyEndpoint(name: "synthetic-invalid", kind: kind, host: "127.0.0.1", port: 9, options: options)
            _ = try ConfigurationCompiler.compile(profile: .init(name: "reject", defaultAction: .proxy, defaultProxyID: node.id,
                                                                 defaultProxyTCPOnly: kind == .http || kind == .https), proxies: [node])
        }
        for kind: ProxyKind in [.http, .https] {
            try rejects("HTTP/HTTPS explicit UDP true rejected") { try compileNode(kind, .init(udp: true)) }
        }
        for kind: ProxyKind in [.socks5, .http, .https, .shadowsocks, .trojan] {
            try rejects("packet encoding rejected on unsupported kind") { try compileNode(kind, .init(cipher: kind == .shadowsocks ? "aes-256-gcm" : nil, packetEncoding: .xudp)) }
        }
        for kind: ProxyKind in [.socks5, .http, .https, .shadowsocks] {
            try rejects("ALPN rejected on unsupported kind") { try compileNode(kind, .init(cipher: kind == .shadowsocks ? "aes-256-gcm" : nil, alpn: ["h2"])) }
        }
        for kind: ProxyKind in [.vmess, .vless] {
            try rejects("ALPN requires TLS") { try compileNode(kind, .init(alpn: ["h2"])) }
        }
        for alpn in [[""], ["h2\n"], ["h2\u{0}"], ["h2\u{202e}"], ["http 1.1"], [String(repeating: "a", count: 256)], [String(repeating: "é", count: 128)], Array(repeating: "h2", count: 33)] {
            try rejects("unsafe or oversized ALPN rejected") { try compileNode(.vless, .init(tls: true, alpn: alpn)) }
        }
        let byteBoundary = ProxyEndpoint(name: "boundary", kind: .vless, host: "127.0.0.1", port: 9,
                                         options: .init(tls: true, alpn: [String(repeating: "a", count: 255)]))
        try check(!PolicyValidator.validate(profile: .init(name: "boundary"), proxies: [byteBoundary]).contains { $0.severity == .error }, "255-byte ALPN boundary accepted")
        let countBoundary = ProxyEndpoint(name: "boundary", kind: .trojan, host: "127.0.0.1", port: 9,
                                          options: .init(alpn: Array(repeating: "h2", count: 32)))
        try check(!PolicyValidator.validate(profile: .init(name: "boundary"), proxies: [countBoundary]).contains { $0.severity == .error }, "32-entry ALPN boundary accepted")
        for flow in [" ", "invalid", "xtls-rprx-vision\n"] {
            try rejects("nonempty invalid flow remains rejected") { try compileNode(.vless, .init(tls: true, flow: flow)) }
        }
        try rejects("vision still requires TLS") { try compileNode(.vless, .init(flow: "xtls-rprx-vision")) }
        try rejects("vision still requires TCP") { try compileNode(.vless, .init(tls: true, transport: .ws, flow: "xtls-rprx-vision")) }
        try rejects("vision remains VLESS-only") { try compileNode(.trojan, .init(flow: "xtls-rprx-vision")) }
        try rejects("certificate verification cannot be disabled") { try compileNode(.vless, .init(tls: true, skipCertificateVerify: true, alpn: ["h2"])) }
        if mihomoExecutable != nil { print("Pinned Mihomo -t: \(engineChecks) synthetic loopback configurations passed; syntax only, no outbound probes") }
        return count
    }
}

#if VEYRA_POLICY_CHECKS_STANDALONE
@main
struct ProductPolicyRegressionMain {
    static func main() async {
        do {
            let arguments = Array(CommandLine.arguments.dropFirst())
            let engine: URL?
            if arguments.isEmpty { engine = nil }
            else if arguments.count == 2 && arguments[0] == "--mihomo-test" && arguments[1].hasPrefix("/") {
                engine = URL(fileURLWithPath: arguments[1])
            } else { throw ProductPolicyRegression.Failure(description: "expected optional --mihomo-test /absolute/pinned/mihomo") }
            print("Product policy independent API assertions: \(try await ProductPolicyRegression.run(mihomoExecutable: engine)) passed")
        } catch { print("Product policy independent API assertions failed: \(error)"); exit(1) }
    }
}
#endif
