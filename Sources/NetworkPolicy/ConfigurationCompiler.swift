import Foundation

public struct CompiledConfiguration: Sendable, Equatable {
    public let mihomo: String
    public let coreDNS: String
    public let warnings: [String]

    public init(mihomo: String, coreDNS: String, warnings: [String]) {
        self.mihomo = mihomo
        self.coreDNS = coreDNS
        self.warnings = warnings
    }
}

public enum CompilerError: Error, LocalizedError, Equatable, Sendable {
    case validationFailed([ValidationIssue])
    case unsupported(String)

    public var errorDescription: String? {
        switch self {
        case .validationFailed(let issues):
            return "配置校验失败：" + issues.map(\.message).joined(separator: "；")
        case .unsupported(let message): return "不能安全生成配置预览：" + message
        }
    }
}

/// Preview compilation never resolves credentials. Runtime material can only be written to private files.
/// Neither path launches engines or alters networking.
public enum ConfigurationCompiler {
    public static func compile(profile: NetworkProfile, proxies: [ProxyEndpoint]) throws -> CompiledConfiguration {
        try compile(profile: profile, proxies: proxies, listeners: .preview)
    }

    public static func compile(profile: NetworkProfile, proxies: [ProxyEndpoint], listeners: EngineListenSettings) throws -> CompiledConfiguration {
        try listeners.validate()
        let selectedProxies = referencedProxies(profile: profile, proxies: proxies)
        guard Set(listeners.applicationPorts?.keys.map { $0 } ?? []).isSubset(of: Set(selectedProxies.map(\.id))) else {
            throw CompilerError.unsupported("应用全流量监听端口引用了未加载的节点。")
        }
        let issues = PolicyValidator.validateForCompilation(profile: profile, proxies: proxies,
                                                            activeProxyIDs: Set(selectedProxies.map(\.id)))
        let errors = issues.filter { $0.severity == .error }
        guard errors.isEmpty else { throw CompilerError.validationFailed(errors) }
        var warnings = issues.filter { $0.severity == .warning }.map(\.message)
        warnings.insert("仅生成本地配置预览，未通过实际 Mihomo/CoreDNS 引擎语法或行为验证；不代表运行能力已经可用。", at: 0)
        warnings.append("预览仅绑定 127.0.0.1，端口 \(listeners.mixedPort) / \(listeners.mihomoDNSPort) / \(listeners.coreDNSPort)；不探测端口占用，不启用 TUN、外部控制器或系统代理。")

        let active = PolicySyntax.orderedRules(profile.rules)
        if requiresGeoData(active) {
            warnings.append("地理规则使用安装包提供的数据库。规则检查的本地模拟不推断数据库匹配结果。")
        }
        for rule in active {
            if rule.match.kind == .application,
               rule.match.applicationBundlePath.flatMap(PolicySyntax.applicationBundlePath) == nil {
                throw CompilerError.unsupported("请重新为规则「\(rule.name)」选择本机应用。")
            }
            try validateDNSAssociation(rule, profile: profile)
            try validateProxyTransport(action: rule.action, proxyID: rule.proxyID,
                                       transport: rule.match.transport, proxies: proxies)
        }
        try validateProxyTransport(action: profile.defaultAction, proxyID: profile.defaultProxyID,
                                   transport: profile.defaultProxyTCPOnly ? .tcp : .any, proxies: proxies)
        if profile.defaultAction == .proxy, let group = profile.defaultProxyGroup {
            for id in group.members {
                try validateProxyTransport(action: .proxy, proxyID: id,
                    transport: profile.defaultProxyTCPOnly ? .tcp : .any, proxies: proxies)
            }
        }
        try validateProxyCycles(selectedProxies, listeners: listeners)
        let corefile = try coreDNS(profile.dnsPolicies, listeners: listeners, warnings: &warnings)
        // Public previews never enable the controller, even when runtime listeners request one.
        let yaml = mihomo(profile: profile, proxies: selectedProxies, rules: active, listeners: listeners)
        return CompiledConfiguration(mihomo: yaml, coreDNS: corefile, warnings: warnings)
    }

    /// Resolves each distinct credential reference exactly once. Secret text never enters a preview,
    /// diagnostic, command line, environment variable, or public configuration property.
    public static func runtimeMaterial(
        profile: NetworkProfile, proxies: [ProxyEndpoint], listeners: EngineListenSettings,
        credentialProvider: any EngineCredentialProvider,
        systemBinding: SystemRuntimeBinding? = nil,
        preserving previous: (generation: PreparedGeneration, controllerSecret: String)? = nil
    ) async throws -> RuntimeConfigurationMaterial {
        let rules = PolicySyntax.orderedRules(profile.rules)
        let needsGeoData = requiresGeoData(rules)
        if systemBinding != nil, listeners.controllerPort != nil || needsGeoData {
            throw RuntimePreparationError.invalidConfiguration
        }
        if let previous {
            guard systemBinding == nil, listeners.controllerPort != nil,
                  previous.generation.profileID == profile.id, previous.generation.listeners == listeners,
                  (16...1024).contains(previous.controllerSecret.utf8.count),
                  previous.controllerSecret.utf8.allSatisfy({ (33...126).contains($0) }) else {
                throw RuntimePreparationError.invalidConfiguration
            }
        }
        // Reuse the complete, fail-closed preview validation before accessing credentials.
        do { _ = try compile(profile: profile, proxies: proxies, listeners: listeners) }
        catch { throw RuntimePreparationError.invalidConfiguration }
        try Task.checkCancellation()
        let selectedProxies = referencedProxies(profile: profile, proxies: proxies)
        for proxy in selectedProxies {
            if [.socks5, .http, .https].contains(proxy.kind) {
                guard proxy.username.isEmpty == (proxy.credentialReference == nil) else {
                    throw RuntimePreparationError.incompleteAuthentication
                }
            } else if proxy.credentialReference == nil {
                throw RuntimePreparationError.incompleteAuthentication
            }
        }
        // A single cache spans both roles and every active endpoint. Never resolve an
        // obfs password with a separate provider API or silently drop a missing role.
        var passwordsByReference: [String: String] = [:]
        for proxy in selectedProxies {
            for reference in [proxy.credentialReference, proxy.obfsPasswordReference].compactMap({ $0 }) {
                if passwordsByReference[reference] == nil {
                    do {
                        guard let resolved = try await credentialProvider.password(for: reference),
                              !resolved.isEmpty, resolved.utf8.count <= 4_096 else {
                            throw RuntimePreparationError.credentialsUnavailable
                        }
                        passwordsByReference[reference] = resolved
                    } catch is CancellationError {
                        throw CancellationError()
                    } catch {
                        // Providers may include references or either role's secrets in errors.
                        throw RuntimePreparationError.credentialsUnavailable
                    }
                }
                try Task.checkCancellation()
            }
            guard let reference = proxy.credentialReference, let password = passwordsByReference[reference] else { continue }
            if proxy.kind == .vmess || proxy.kind == .vless {
                guard UUID(uuidString: password) != nil else { throw RuntimePreparationError.credentialsUnavailable }
            }
            if proxy.kind == .shadowsocks, let cipher = proxy.options?.cipher, cipher.hasPrefix("2022-") {
                let expected = cipher == "2022-blake3-aes-128-gcm" ? 16 : 32
                // Multiple identity keys are not modeled; reject rather than silently alter them.
                guard let bytes = Data(base64Encoded: password), bytes.count == expected else {
                    throw RuntimePreparationError.credentialsUnavailable
                }
            }
        }
        let id = UUID()
        let marker = id.uuidString.lowercased()
        let probeName = previous?.generation.probeName ?? ("ready-" + marker + ".networkclient.invalid.")
        let probeValue = previous?.generation.probeValue ?? ("networkclient-" + marker)
        var warnings: [String] = []
        let corefile: String
        do {
            corefile = try coreDNS(profile.dnsPolicies, listeners: listeners, warnings: &warnings,
                                   probeName: probeName, probeValue: probeValue)
        } catch { throw RuntimePreparationError.invalidConfiguration }
        let control = listeners.controllerPort.map { port in
            if let previous { return RuntimeControlAccess(port: port, secret: previous.controllerSecret) }
            return RuntimeControlAccess(port: port)
        }
        let yaml = mihomo(profile: profile, proxies: selectedProxies, rules: rules,
                          listeners: listeners, passwords: passwordsByReference, probeName: probeName, control: control,
                          systemBinding: systemBinding)
        return RuntimeConfigurationMaterial(id: id, profileID: profile.id, listeners: listeners,
                                            probeName: probeName, probeValue: probeValue,
                                            mihomo: yaml, coreDNS: corefile, control: control, requiresGeoData: needsGeoData)
    }

    private static func referencedProxies(profile: NetworkProfile, proxies: [ProxyEndpoint]) -> [ProxyEndpoint] {
        var ids = Set(profile.rules.filter { $0.enabled && $0.action == .proxy }.compactMap(\.proxyID))
        if profile.defaultAction == .proxy {
            if let id = profile.defaultProxyID { ids.insert(id) }
            if let group = profile.defaultProxyGroup { ids.formUnion(group.members) }
        }
        return proxies.filter { ids.contains($0.id) }
    }

    private static func validateProxyCycles(_ proxies: [ProxyEndpoint], listeners: EngineListenSettings) throws {
        let ports = listeners.allPorts
        for proxy in proxies {
            let host = proxy.host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
            if IPAddress(proxy.host)?.isLoopback == true || host == "localhost" || host.hasSuffix(".localhost") {
                var cycle = ports.contains(proxy.port)
                if proxy.kind == .hysteria2, let hoppingPorts = proxy.options?.hysteria2Ports {
                    // HY2 uses its hopping list in place of the single server port. Do not
                    // let that new path bypass the existing loopback listener-cycle guard.
                    for segment in hoppingPorts.split(whereSeparator: { $0 == "," || $0 == "/" }) {
                        let bounds = segment.split(separator: "-").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
                        if let first = bounds.first, let last = bounds.last,
                           ports.contains(where: { first <= $0 && $0 <= last }) { cycle = true }
                    }
                }
                if cycle { throw CompilerError.unsupported("代理上游指向本地监听端口，会形成转发循环。") }
            }
            if IPAddress(proxy.host)?.isUnspecified == true { throw CompilerError.unsupported("代理上游不能使用未指定地址。") }
        }
    }

    private static func proxyName(_ id: UUID) -> String { "proxy-" + id.uuidString.lowercased() }

    private static func target(_ action: RouteAction, proxyID: UUID?) -> String {
        switch action {
        case .direct: return "DIRECT"
        case .block: return "REJECT"
        case .proxy:
            // Reached only after validation; never substitute DIRECT for a missing proxy.
            return proxyID.map(proxyName) ?? "REJECT"
        }
    }

    private static func mihomo(profile: NetworkProfile, proxies: [ProxyEndpoint], rules: [RoutingRule],
                               listeners: EngineListenSettings, passwords: [String: String] = [:],
                               probeName: String? = nil, control: RuntimeControlAccess? = nil,
                               systemBinding: SystemRuntimeBinding? = nil) -> String {
        let upstream = PolicySyntax.yaml("127.0.0.1:\(listeners.coreDNSPort)")
        var lines = [
            systemBinding != nil ? "# Private system generation; networking is owned by the privileged service." :
                (probeName == nil ? "# 仅本地预览；未执行引擎验证，也不会应用系统网络配置。" : "# Private local generation; no system networking changes."),
            "mixed-port: \(listeners.mixedPort)", "allow-lan: false", "bind-address: \"127.0.0.1\"",
            "port: \(listeners.httpPort ?? 0)", "socks-port: \(listeners.socksPort ?? 0)", "redir-port: 0", "tproxy-port: 0",
            "mode: \"rule\"", "log-level: \"silent\"", "ipv6: true",
            "find-process-mode: " + PolicySyntax.yaml(rules.contains { $0.match.kind == .application } ? "strict" : "off"),
            "geodata-mode: \(requiresGeoData(rules))", "geo-auto-update: false", "geodata-loader: \"memconservative\"",
            "external-ui: \"\"", "external-ui-url: \"\"", "external-ui-name: \"\"",
            "proxy-providers: {}", "rule-providers: {}",
            "sniffer:", "  enable: false",
            // Empty means disabled in Mihomo; omitting a key could inherit a merged configuration.
            "external-controller: " + PolicySyntax.yaml(control.map { "127.0.0.1:\($0.port)" } ?? ""),
            "external-controller-tls: \"\"",
            "external-controller-unix: " + PolicySyntax.yaml(systemBinding == nil ? "" : SystemRuntimeBinding.controllerSocketPath),
            "external-controller-pipe: \"\""
        ]
        if requiresGeoData(rules) {
            // The host supplies pinned databases. Mihomo must fail locally if it cannot load them.
            lines += ["geox-url:", "  geoip: \"http://127.0.0.1:0/unavailable\"", "  geosite: \"http://127.0.0.1:0/unavailable\""]
        }
        if let systemBinding {
            lines.append("interface-name: " + PolicySyntax.yaml(systemBinding.physicalInterface))
            lines += systemBinding.tunnelYAML
        } else {
            lines += ["tun:", "  enable: false", "  auto-route: false", "  auto-redirect: false", "  auto-detect-interface: false"]
        }
        lines += [
            "profile:", "  store-selected: false", "  store-fake-ip: false",
            "dns:", "  enable: true", "  listen: " + PolicySyntax.yaml("127.0.0.1:\(listeners.mihomoDNSPort)"), "  ipv6: true",
            "  enhanced-mode: \"redir-host\"", "  use-hosts: false", "  use-system-hosts: false", "  respect-rules: false",
            "  default-nameserver:", "    - " + upstream,
            "  nameserver:", "    - " + upstream,
            "  proxy-server-nameserver:", "    - " + upstream,
            "  direct-nameserver:", "    - " + upstream,
            "  fallback: []", "  fallback-filter:", "    geoip: false", "    geosite: []", "    ipcidr: []", "    domain: []"
        ]
        if let control { lines.insert("secret: " + PolicySyntax.yaml(control.secret), at: 1) }
        let zones = profile.dnsPolicies.flatMap(\.domains).compactMap { PolicySyntax.domain($0, root: true) }
            .filter { $0 != "." }.sorted()
        if !zones.isEmpty || probeName != nil {
            lines.append("  nameserver-policy:")
            for zone in zones {
                lines.append("    \(PolicySyntax.yaml("+." + zone)): [\(upstream)]")
            }
            if let probeName {
                lines.append("    \(PolicySyntax.yaml(String(probeName.dropLast()))): [\(upstream)]")
            }
        }
        if proxies.isEmpty { lines.append("proxies: []") }
        else {
            lines.append("proxies:")
            for proxy in proxies {
                lines.append("  - name: " + PolicySyntax.yaml(proxyName(proxy.id)))
                lines += proxyFields(proxy, secret: proxy.credentialReference.flatMap { passwords[$0] },
                                     obfsSecret: proxy.obfsPasswordReference.flatMap { passwords[$0] })
                // Credential references and UUID/password text never enter public previews.
            }
        }
        if let applicationPorts = listeners.applicationPorts, !applicationPorts.isEmpty {
            lines.append("listeners:")
            for (id, port) in applicationPorts.sorted(by: { $0.key.uuidString < $1.key.uuidString }) {
                lines += ["  - name: " + PolicySyntax.yaml("app-" + id.uuidString.lowercased()), "    type: socks",
                          "    listen: 127.0.0.1", "    port: \(port)", "    udp: true",
                          "    proxy: " + PolicySyntax.yaml(proxyName(id))]
            }
        } else { lines.append("listeners: []") }
        var defaultTarget = target(profile.defaultAction, proxyID: profile.defaultProxyID)
        if profile.defaultAction == .proxy, let group = profile.defaultProxyGroup {
            defaultTarget = "automatic-" + group.id.uuidString.lowercased()
            lines += ["proxy-groups:", "  - name: " + PolicySyntax.yaml(defaultTarget),
                      "    type: " + group.strategy.rawValue, "    url: https://www.gstatic.com/generate_204",
                      "    interval: \(group.interval)", "    lazy: false", "    proxies:"]
            lines += group.members.map { "      - " + PolicySyntax.yaml(proxyName($0)) }
            if group.strategy == .fastest { lines.append("    tolerance: \(group.tolerance)") }
        }
        lines.append("rules:")
        for rule in rules { lines.append("  - " + PolicySyntax.yaml(compileRule(rule))) }
        if profile.defaultAction == .proxy && profile.defaultProxyTCPOnly {
            lines.append("  - " + PolicySyntax.yaml("NETWORK,TCP," + defaultTarget))
            lines.append("  - " + PolicySyntax.yaml("MATCH,REJECT"))
        } else {
            lines.append("  - " + PolicySyntax.yaml("MATCH," + defaultTarget))
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private static func proxyFields(_ proxy: ProxyEndpoint, secret: String?, obfsSecret: String?) -> [String] {
        let options = proxy.options ?? .init()
        var lines = ["    type: " + PolicySyntax.yaml(proxy.kind == .https ? "http" : proxy.kind.rawValue),
                     "    server: " + PolicySyntax.yaml(PolicySyntax.host(proxy.host)!),
                     "    port: \(proxy.port)"]
        if let ipVersion = options.ipVersion { lines.append("    ip-version: " + PolicySyntax.yaml(ipVersion.rawValue)) }
        if !proxy.username.isEmpty { lines.append("    username: " + PolicySyntax.yaml(proxy.username)) }
        if let secret {
            let key = proxy.kind == .vmess || proxy.kind == .vless ? "uuid" : "password"
            lines.append("    \(key): " + PolicySyntax.yaml(secret))
        }
        if ![.http, .https, .hysteria2].contains(proxy.kind) {
            // Preserve the enabled capability default, including AnyTLS's real UOTv2 support.
            // HY2 has no udp option in the pinned core; explicit false is rejected earlier.
            lines.append("    udp: \(options.udp ?? true)")
        }
        if let encoding = options.packetEncoding {
            lines.append("    packet-encoding: " + PolicySyntax.yaml(encoding.rawValue))
        }
        if proxy.kind == .shadowsocks { lines.append("    cipher: " + PolicySyntax.yaml(options.cipher!)) }
        if proxy.kind == .vmess {
            lines.append("    cipher: " + PolicySyntax.yaml(options.cipher ?? "auto"))
            lines.append("    alterId: \(options.alterID ?? 0)")
        }
        let intrinsicTLS = [.trojan, .hysteria2, .anytls].contains(proxy.kind)
        let tls = proxy.kind == .https || intrinsicTLS || options.tls
        if tls {
            // Intrinsic TLS protocols do not declare a separate tls option.
            if !intrinsicTLS { lines.append("    tls: true") }
            lines.append("    skip-cert-verify: false")
            if let serverName = options.serverName {
                lines.append("    \(proxy.kind == .vmess || proxy.kind == .vless ? "servername" : "sni"): " + PolicySyntax.yaml(serverName))
            }
            if let fingerprint = options.clientFingerprint { lines.append("    client-fingerprint: " + PolicySyntax.yaml(fingerprint)) }
            if let alpn = options.alpn {
                lines.append("    alpn: [" + alpn.map(PolicySyntax.yaml).joined(separator: ", ") + "]")
            }
        }
        if let fingerprint = options.certificateFingerprint {
            // Verified ca.NewFingerprintVerifier: SHA-256 DER certificate pin, not uTLS.
            lines.append("    fingerprint: " + PolicySyntax.yaml(fingerprint))
        }
        if proxy.kind == .hysteria2 {
            if let obfs = options.hysteria2Obfs { lines.append("    obfs: " + PolicySyntax.yaml(obfs.rawValue)) }
            if let obfsSecret { lines.append("    obfs-password: " + PolicySyntax.yaml(obfsSecret)) }
            for (key, value) in [("up", options.hysteria2Up), ("down", options.hysteria2Down), ("ports", options.hysteria2Ports), ("hop-interval", options.hysteria2HopInterval)] {
                if let value { lines.append("    \(key): " + PolicySyntax.yaml(value)) }
            }
        }
        if proxy.kind == .anytls {
            for (key, value) in [("idle-session-check-interval", options.anyTLSIdleSessionCheckInterval), ("idle-session-timeout", options.anyTLSIdleSessionTimeout), ("min-idle-session", options.anyTLSMinIdleSession)] {
                if let value { lines.append("    \(key): \(value)") }
            }
            if let disabled = options.anyTLSDisableReuse { lines.append("    disable-reuse: \(disabled)") }
        }
        if let flow = options.flow, !flow.isEmpty { lines.append("    flow: " + PolicySyntax.yaml(flow)) }
        if let key = options.realityPublicKey {
            lines.append("    reality-opts:")
            lines.append("      public-key: " + PolicySyntax.yaml(key))
            if let shortID = options.realityShortID { lines.append("      short-id: " + PolicySyntax.yaml(shortID)) }
        }
        if [.vmess, .vless, .trojan].contains(proxy.kind) {
            lines.append("    network: " + PolicySyntax.yaml(options.transport.rawValue))
            switch options.transport {
            case .tcp: break
            case .ws:
                lines.append("    ws-opts:")
                lines.append("      path: " + PolicySyntax.yaml(options.wsPath ?? "/"))
                if let host = options.wsHost {
                    lines.append("      headers:")
                    lines.append("        Host: " + PolicySyntax.yaml(host))
                }
            case .grpc:
                lines.append("    grpc-opts:")
                lines.append("      grpc-service-name: " + PolicySyntax.yaml(options.grpcServiceName ?? ""))
            case .xhttp:
                lines.append("    xhttp-opts:")
                lines.append("      path: " + PolicySyntax.yaml(options.xhttpPath ?? "/"))
                lines.append("      mode: " + PolicySyntax.yaml((options.xhttpMode ?? .auto).rawValue))
                if let host = options.xhttpHost { lines.append("      host: " + PolicySyntax.yaml(host)) }
            }
        }
        return lines
    }

    private static func compileRule(_ rule: RoutingRule) -> String {
        let destination = target(rule.action, proxyID: rule.proxyID)
        var parts: [String] = []
        var isIP = false
        switch rule.match.kind {
        case .mihomo: return MihomoRuleCondition(rule.match.value)!.rule(target: destination)
        case .domain: parts.append("DOMAIN," + PolicySyntax.domain(rule.match.value)!)
        case .domainSuffix: parts.append("DOMAIN-SUFFIX," + PolicySyntax.domain(rule.match.value, suffix: true)!)
        case .domainWildcard: parts.append("DOMAIN-WILDCARD," + PolicySyntax.domainWildcard(rule.match.value)!)
        case .ipCIDR:
            let network = IPNetwork(rule.match.value)!
            parts.append((network.address.bytes.count == 4 ? "IP-CIDR," : "IP-CIDR6,") + network.text)
            isIP = true
        case .all: break
        case .application:
            let path = NSRegularExpression.escapedPattern(for: rule.match.applicationBundlePath!)
            parts.append("PROCESS-PATH-REGEX,^" + path + "/Contents/")
        }
        if let port = rule.match.destinationPort { parts.append("DST-PORT,\(port)") }
        if rule.match.transport != .any { parts.append("NETWORK," + rule.match.transport.rawValue.uppercased()) }
        if parts.isEmpty { return "MATCH," + destination }
        let noResolve = isIP && (rule.match.noResolve ?? true)
        if parts.count == 1 { return parts[0] + "," + destination + (noResolve ? ",no-resolve" : "") }
        // no-resolve belongs to the IP subrule in a logical conjunction.
        if noResolve { parts[0] += ",no-resolve" }
        return "AND,(" + parts.map { "(" + $0 + ")" }.joined(separator: ",") + ")," + destination
    }

    private static func requiresGeoData(_ rules: [RoutingRule]) -> Bool {
        rules.contains { $0.match.kind == .mihomo && MihomoRuleCondition($0.match.value)?.requiresGeoData == true }
    }

    private static func validateProxyTransport(action: RouteAction, proxyID: UUID?, transport: TrafficProtocol,
                                               proxies: [ProxyEndpoint]) throws {
        guard action == .proxy, let id = proxyID, let proxy = proxies.first(where: { $0.id == id }) else { return }
        if [.http, .https].contains(proxy.kind) && transport != .tcp {
            throw CompilerError.unsupported("HTTP/HTTPS 代理“\(proxy.name)”不能表达 UDP 或任意协议路由；请显式限制规则为 TCP，默认全协议路由需使用 SOCKS5 或拒绝。")
        }
    }

    private static func validateDNSAssociation(_ rule: RoutingRule, profile: NetworkProfile) throws {
        guard let id = rule.dnsPolicyID else { return }
        guard rule.match.destinationPort == nil, rule.match.transport == .any else {
            throw CompilerError.unsupported("规则“\(rule.name)”按端口或协议选择 DNS；DNS 查询不携带这些连接条件，不能降级为全域策略。")
        }
        let domain: String
        switch rule.match.kind {
        case .domain: domain = PolicySyntax.domain(rule.match.value)!
        case .domainSuffix: domain = PolicySyntax.domain(rule.match.value, suffix: true)!
        case .domainWildcard:
            let suffix = PolicySyntax.domainWildcard(rule.match.value)!.split(separator: ".").reversed()
                .prefix { !$0.contains("*") && !$0.contains("?") }.reversed().joined(separator: ".")
            domain = suffix.isEmpty ? "." : suffix
        case .all: domain = "."
        case .application, .ipCIDR, .mihomo:
            throw CompilerError.unsupported("规则“\(rule.name)”按应用或目标 IP 选择 DNS，无法无损编译为域名分区。")
        }
        let zones = profile.dnsPolicies.flatMap { policy in
            policy.domains.compactMap { value -> (String, UUID)? in
                PolicySyntax.domain(value, root: true).map { ($0, policy.id) }
            }
        }
        let covering = zones.filter { PolicySyntax.isWithin(domain, zone: $0.0) }
            .sorted { ($0.0 == "." ? 0 : $0.0.count) > ($1.0 == "." ? 0 : $1.0.count) }.first
        guard covering?.1 == id else {
            throw CompilerError.unsupported("规则“\(rule.name)”的 DNS 引用与显式域名分区不一致，不能静默忽略引用或扩大作用范围。")
        }
        if [.domainSuffix, .domainWildcard, .all].contains(rule.match.kind) {
            let conflictingZones = zones.filter { $0.1 != id && PolicySyntax.isWithin($0.0, zone: domain) }
            for (zone, zonePolicyID) in conflictingZones {
                // A DNS zone covers its entire subtree. An exact route exception cannot
                // exempt descendants from the parent's DNS association. Require an
                // explicit, strictly higher-priority whole-subtree exception instead.
                let hasSafeException = profile.rules.contains { candidate in
                    guard candidate.enabled, candidate.priority < rule.priority,
                          candidate.match.kind == .domainSuffix,
                          candidate.match.destinationPort == nil, candidate.match.transport == .any,
                          candidate.dnsPolicyID == zonePolicyID,
                          let suffix = PolicySyntax.domain(candidate.match.value, suffix: true) else { return false }
                    return PolicySyntax.isWithin(zone, zone: suffix)
                }
                if !hasSafeException {
                    throw CompilerError.unsupported("规则“\(rule.name)”的 DNS 关联会覆盖其他子域策略；需要已启用、严格更高优先级、无端口协议条件且 DNS 引用正确的完整子树例外。")
                }
            }
        }
    }

    private static func coreDNS(_ policies: [DNSPolicy], listeners: EngineListenSettings, warnings: inout [String],
                                probeName: String? = nil, probeValue: String? = nil) throws -> String {
        var blocks: [String] = [probeName == nil
            ? "# 仅本地预览；依赖标准 forward/rewrite/cache/template/bind 插件，未执行引擎验证。"
            : "# Private local generation; standard forward/rewrite/cache/template/bind plugins."]
        if let probeName, let probeValue {
            // A generation-specific, most-specific authoritative zone never invokes forward.
            // Every other query type under this zone is terminal REFUSED, not upstream fallback.
            blocks.append("""
            \(probeName):\(listeners.coreDNSPort) {
                bind 127.0.0.1
                template IN TXT {
                    answer "{{ .Name }} 0 IN TXT \\"\(probeValue)\\""
                }
                template ANY ANY {
                    rcode REFUSED
                }
            }
            """)
        }
        let ordered = policies.sorted {
            let lhs = $0.domains.compactMap { PolicySyntax.domain($0, root: true) }.sorted().joined(separator: " ")
            let rhs = $1.domains.compactMap { PolicySyntax.domain($0, root: true) }.sorted().joined(separator: " ")
            return lhs < rhs
        }
        var hasRoot = false
        for policy in ordered {
            let zones = policy.domains.compactMap { PolicySyntax.domain($0, root: true) }.sorted()
            hasRoot = hasRoot || zones.contains(".")
            let values: [String]
            switch policy.mode {
            case .internalOnly: values = policy.internalResolvers
            case .publicOnly: values = policy.publicResolvers
            case .internalFirst: values = policy.internalResolvers + policy.publicResolvers
            }
            guard values.count <= 15 else { throw CompilerError.unsupported("DNS 策略“\(policy.name)”超过 CoreDNS forward 的 15 个上游限制。") }
            let resolvers = try values.map { value -> ResolverAddress in
                guard let resolver = ResolverAddress(value), resolver.ip != nil,
                      resolver.transport == .dns || resolver.transport == .tls else {
                    throw CompilerError.unsupported("DNS 策略“\(policy.name)”仅支持数字 IP 的普通 DNS 或具有已知证书名称映射的 TLS；主机名引导、DoH、强制 TCP/UDP 等功能不能安全表达。")
                }
                if resolver.ip?.isUnspecified == true {
                    throw CompilerError.unsupported("DNS 上游不能使用未指定地址 0.0.0.0 或 ::；必须显式指定真实解析器。")
                }
                // Include IPv4-mapped IPv6 loopback addresses in the cycle check.
                if resolver.ip?.isLoopback == true,
                   listeners.allPorts.contains(resolver.port) {
                    throw CompilerError.unsupported("DNS 上游指向本地监听端口，会形成解析循环。")
                }
                return resolver
            }
            var tlsNames = Set<String>()
            var endpoints: [String] = []
            for resolver in resolvers {
                if resolver.transport == .tls {
                    guard let name = resolver.tlsServerName else {
                        throw CompilerError.unsupported("TLS 解析器 \(resolver.host) 没有明确的 IP→证书名称映射，不能关闭证书校验或猜测 servername。")
                    }
                    tlsNames.insert(name)
                }
                endpoints.append((resolver.transport == .tls ? "tls://" : "dns://") + resolver.ip!.endpoint(port: resolver.port))
            }
            // Stable CoreDNS releases share tls_servername across a forward group.
            guard tlsNames.count <= 1 else {
                throw CompilerError.unsupported("DNS 策略“\(policy.name)”需要多个不同 TLS servername；当前单一 forward 组不能安全表达，不能忽略证书身份。")
            }
            let minimum = policy.minimumTTL
            let maximum = policy.maximumTTL
            var lines = [zones.map { $0 + ":\(listeners.coreDNSPort)" }.joined(separator: " ") + " {",
                         "    bind 127.0.0.1",
                         // Clamp actual response TTL, not merely the cache retention period.
                         "    rewrite ttl regex .* \(minimum)-\(maximum)",
                         "    cache \(maximum) {",
                         "        success 9984 \(maximum) \(minimum)",
                         "        denial 9984 \(maximum) \(minimum)",
                         "        servfail 0", "    }",
                         "    forward . " + endpoints.joined(separator: " ") + " {",
                         "        policy sequential", "        max_fails 0"]
            if let name = tlsNames.first { lines.append("        tls_servername " + name) }
            // Deliberately no failover, next, or health fail-fast: DNS RCODEs are terminal.
            lines += ["    }", "}"]
            blocks.append(lines.joined(separator: "\n"))
            if policy.mode != .internalOnly && policy.publicResolvers.contains(where: { ResolverAddress($0)?.transport == .dns }) {
                warnings.append("DNS 策略“\(policy.name)”显式使用未加密公共 DNS；预览保持原配置，不会静默升级或替换上游。")
            }
        }
        if !hasRoot {
            blocks.append(".:\(listeners.coreDNSPort) {\n    bind 127.0.0.1\n    template ANY ANY . {\n        rcode REFUSED\n    }\n}")
        }
        return blocks.joined(separator: "\n\n") + "\n"
    }
}
