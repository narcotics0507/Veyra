import Foundation

public enum ProxyKind: String, Codable, CaseIterable, Sendable {
    case socks5, http, https
    case shadowsocks = "ss"
    case vmess, vless, trojan
    case hysteria2, anytls
}

public struct ProxyEndpoint: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var kind: ProxyKind
    public var host: String
    public var port: Int
    public var username: String
    public var credentialReference: String?
    public var options: ProxyOptions?
    public var sourceID: UUID?
    public var sourceIdentity: String?
    public var obfsPasswordReference: String?

    /// Endpoint-owned credential roles only; subscription URL references live on their source.
    public var secretReferences: Set<String> {
        Set([credentialReference, obfsPasswordReference].compactMap { $0 })
    }

    public init(id: UUID = UUID(), name: String, kind: ProxyKind = .socks5, host: String, port: Int = 1080, username: String = "", credentialReference: String? = nil, options: ProxyOptions? = nil, sourceID: UUID? = nil, sourceIdentity: String? = nil, obfsPasswordReference: String? = nil) {
        self.id = id
        self.name = name
        self.kind = kind
        self.host = host
        self.port = port
        self.username = username
        self.credentialReference = credentialReference
        self.options = options
        self.sourceID = sourceID
        self.sourceIdentity = sourceIdentity
        self.obfsPasswordReference = obfsPasswordReference
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, kind, host, port, username, credentialReference, options, sourceID, sourceIdentity, obfsPasswordReference
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(UUID.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        kind = try values.decode(ProxyKind.self, forKey: .kind)
        host = try values.decode(String.self, forKey: .host)
        port = try values.decode(Int.self, forKey: .port)
        username = try values.decodeIfPresent(String.self, forKey: .username) ?? ""
        credentialReference = try values.decodeIfPresent(String.self, forKey: .credentialReference)
        options = try values.decodeIfPresent(ProxyOptions.self, forKey: .options)
        sourceID = try values.decodeIfPresent(UUID.self, forKey: .sourceID)
        sourceIdentity = try values.decodeIfPresent(String.self, forKey: .sourceIdentity)
        obfsPasswordReference = try values.decodeIfPresent(String.self, forKey: .obfsPasswordReference)
    }
}

public enum MatchKind: String, Codable, CaseIterable, Sendable {
    case domain, domainSuffix, domainWildcard, application, ipCIDR, all, mihomo
}

public enum TrafficProtocol: String, Codable, CaseIterable, Sendable {
    case any, tcp, udp
}

public struct RuleMatch: Codable, Equatable, Hashable, Sendable {
    public var kind: MatchKind
    public var value: String
    public var destinationPort: Int?
    public var transport: TrafficProtocol
    /// IP-CIDR only. Nil preserves the legacy no-resolve behavior; false permits core resolution.
    public var noResolve: Bool?
    public var applicationBundlePath: String?

    public var isUnconditional: Bool { kind == .all && destinationPort == nil && transport == .any }

    public init(kind: MatchKind = .domainSuffix, value: String, destinationPort: Int? = nil, transport: TrafficProtocol = .any, noResolve: Bool? = nil, applicationBundlePath: String? = nil) {
        self.kind = kind
        self.value = value
        self.destinationPort = destinationPort
        self.transport = transport
        self.noResolve = noResolve
        self.applicationBundlePath = applicationBundlePath
    }
}

public enum RouteAction: String, Codable, CaseIterable, Sendable {
    case direct, proxy, block
}

public struct RoutingRule: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var enabled: Bool
    public var priority: Int
    public var match: RuleMatch
    public var action: RouteAction
    public var proxyID: UUID?
    public var dnsPolicyID: UUID?
    public var captureAllAppTraffic: Bool?

    public init(id: UUID = UUID(), name: String, enabled: Bool = true, priority: Int, match: RuleMatch, action: RouteAction = .direct, proxyID: UUID? = nil, dnsPolicyID: UUID? = nil) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.priority = priority
        self.match = match
        self.action = action
        self.proxyID = proxyID
        self.dnsPolicyID = dnsPolicyID
    }
}

public enum DNSMode: String, Codable, CaseIterable, Sendable {
    case internalFirst, publicOnly, internalOnly
}

public enum DNSOutcome: String, Codable, Sendable {
    case answer, unreachable, nxdomain, refused, servfail
}

public struct DNSPolicy: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var domains: [String]
    public var mode: DNSMode
    public var internalResolvers: [String]
    public var publicResolvers: [String]
    public var minimumTTL: Int
    public var maximumTTL: Int

    public init(id: UUID = UUID(), name: String, domains: [String], mode: DNSMode = .internalFirst, internalResolvers: [String] = [], publicResolvers: [String] = ["tls://223.5.5.5"], minimumTTL: Int = 1, maximumTTL: Int = 60) {
        self.id = id
        self.name = name
        self.domains = domains
        self.mode = mode
        self.internalResolvers = internalResolvers
        self.publicResolvers = publicResolvers
        self.minimumTTL = minimumTTL
        self.maximumTTL = maximumTTL
    }

    public func permitsPublicFallback(after outcome: DNSOutcome) -> Bool {
        mode == .internalFirst && outcome == .unreachable && !publicResolvers.isEmpty
    }
}

public enum NetworkContext: String, Codable, CaseIterable, Sendable {
    case office, external, unknown
}

public struct NetworkProfile: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var context: NetworkContext
    public var defaultAction: RouteAction
    public var defaultProxyID: UUID?
    public var rules: [RoutingRule]
    public var dnsPolicies: [DNSPolicy]
    public var icon: String?
    public var tint: String?
    public var defaultProxyTCPOnly: Bool
    public var defaultProxyGroup: AutomaticProxyGroup?

    public init(id: UUID = UUID(), name: String, context: NetworkContext = .unknown, defaultAction: RouteAction = .direct, defaultProxyID: UUID? = nil, rules: [RoutingRule] = [], dnsPolicies: [DNSPolicy] = [], icon: String? = nil, tint: String? = nil, defaultProxyTCPOnly: Bool = false) {
        self.id = id
        self.name = name
        self.context = context
        self.defaultAction = defaultAction
        self.defaultProxyID = defaultProxyID
        self.rules = rules
        self.dnsPolicies = dnsPolicies
        self.icon = icon
        self.tint = tint
        self.defaultProxyTCPOnly = defaultProxyTCPOnly
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, context, defaultAction, defaultProxyID, rules, dnsPolicies, icon, tint, defaultProxyTCPOnly, defaultProxyGroup
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(UUID.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        context = try values.decodeIfPresent(NetworkContext.self, forKey: .context) ?? .unknown
        defaultAction = try values.decodeIfPresent(RouteAction.self, forKey: .defaultAction) ?? .direct
        defaultProxyID = try values.decodeIfPresent(UUID.self, forKey: .defaultProxyID)
        rules = try values.decodeIfPresent([RoutingRule].self, forKey: .rules) ?? []
        dnsPolicies = try values.decodeIfPresent([DNSPolicy].self, forKey: .dnsPolicies) ?? []
        icon = try values.decodeIfPresent(String.self, forKey: .icon)
        tint = try values.decodeIfPresent(String.self, forKey: .tint)
        defaultProxyTCPOnly = try values.decodeIfPresent(Bool.self, forKey: .defaultProxyTCPOnly) ?? false
        defaultProxyGroup = try values.decodeIfPresent(AutomaticProxyGroup.self, forKey: .defaultProxyGroup)
    }
}

public struct AutomationRule: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var enabled: Bool
    public var context: NetworkContext
    public var wifiSSID: String?
    public var profileID: UUID
    public var conditions: NetworkConditionGroup?
    public var priority: Int
    public var requiresReview: Bool

    /// Legacy metadata is preserved but never translated into an active condition implicitly.
    public init(id: UUID = UUID(), name: String, enabled: Bool = true, context: NetworkContext, wifiSSID: String? = nil, profileID: UUID) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.context = context
        self.wifiSSID = wifiSSID
        self.profileID = profileID
        self.conditions = nil
        self.priority = 100
        self.requiresReview = false
    }

    public init(id: UUID = UUID(), name: String, enabled: Bool = true, profileID: UUID, conditions: NetworkConditionGroup, priority: Int = 100, requiresReview: Bool = false) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.context = .unknown
        self.wifiSSID = nil
        self.profileID = profileID
        self.conditions = conditions
        self.priority = priority
        self.requiresReview = requiresReview
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, enabled, context, wifiSSID, profileID, conditions, priority, requiresReview
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(UUID.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        enabled = try values.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        context = try values.decodeIfPresent(NetworkContext.self, forKey: .context) ?? .unknown
        wifiSSID = try values.decodeIfPresent(String.self, forKey: .wifiSSID)
        profileID = try values.decode(UUID.self, forKey: .profileID)
        conditions = try values.decodeIfPresent(NetworkConditionGroup.self, forKey: .conditions)
        priority = try values.decodeIfPresent(Int.self, forKey: .priority) ?? 100
        requiresReview = try values.decodeIfPresent(Bool.self, forKey: .requiresReview) ?? false
    }
}

public enum CapabilityState: String, Codable, Sendable {
    case available, simulation, unavailable, unverified
}

public struct CapabilityStatus: Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var state: CapabilityState
    public var detail: String

    public init(id: String, name: String, state: CapabilityState, detail: String) {
        self.id = id
        self.name = name
        self.state = state
        self.detail = detail
    }
}

public struct AppConfiguration: Codable, Equatable, Sendable {
    public var schemaVersion: Int
    public var proxies: [ProxyEndpoint]
    public var profiles: [NetworkProfile]
    public var automations: [AutomationRule]
    public var selectedProfileID: UUID?
    public var subscriptions: [SubscriptionSource]
    public var preferences: ProductPreferences

    public init(schemaVersion: Int = 2, proxies: [ProxyEndpoint] = [], profiles: [NetworkProfile] = [], automations: [AutomationRule] = [], selectedProfileID: UUID? = nil, subscriptions: [SubscriptionSource] = [], preferences: ProductPreferences = .init()) {
        self.schemaVersion = schemaVersion
        self.proxies = proxies
        self.profiles = profiles
        self.automations = automations
        self.selectedProfileID = selectedProfileID
        self.subscriptions = subscriptions
        self.preferences = preferences
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, proxies, profiles, automations, selectedProfileID, subscriptions, preferences
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try values.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        proxies = try values.decodeIfPresent([ProxyEndpoint].self, forKey: .proxies) ?? []
        profiles = try values.decodeIfPresent([NetworkProfile].self, forKey: .profiles) ?? []
        automations = try values.decodeIfPresent([AutomationRule].self, forKey: .automations) ?? []
        selectedProfileID = try values.decodeIfPresent(UUID.self, forKey: .selectedProfileID)
        subscriptions = try values.decodeIfPresent([SubscriptionSource].self, forKey: .subscriptions) ?? []
        preferences = try values.decodeIfPresent(ProductPreferences.self, forKey: .preferences) ?? .init()
    }

    public func automaticGroups(for source: SubscriptionSource) -> [AutomaticProxyGroup] {
        if let groups = source.automaticGroups, !groups.isEmpty { return groups }
        let ids = proxies.filter { $0.sourceID == source.id }.map(\.id)
        return ids.isEmpty ? [] : [.init(id: source.id, name: "自动选择", strategy: .fastest, members: ids)]
    }

    public func proxyIDs(for selection: DefaultProxySelection) -> [UUID] {
        switch selection {
        case .node(let id): return [id]
        case .automatic(let id): return automaticGroup(id)?.members ?? []
        }
    }

    public func automaticGroup(_ id: UUID) -> AutomaticProxyGroup? {
        for source in subscriptions {
            if let group = automaticGroups(for: source).first(where: { $0.id == id }) { return group }
        }
        return nil
    }
}

public struct RequestContext: Equatable, Sendable {
    public var domain: String
    public var application: String
    public var destinationIP: String
    public var port: Int
    public var transport: TrafficProtocol

    public init(domain: String = "", application: String = "", destinationIP: String = "", port: Int = 443, transport: TrafficProtocol = .tcp) {
        self.domain = domain
        self.application = application
        self.destinationIP = destinationIP
        self.port = port
        self.transport = transport
    }
}

public struct PolicyDecision: Equatable, Sendable {
    public var ruleID: UUID?
    public var ruleName: String
    public var action: RouteAction
    public var proxyID: UUID?
    public var dnsPolicyID: UUID?
    public var explanation: String
    public var requiresEngine: Bool

    public init(ruleID: UUID?, ruleName: String, action: RouteAction, proxyID: UUID?, dnsPolicyID: UUID?, explanation: String,
                requiresEngine: Bool = false) {
        self.ruleID = ruleID
        self.ruleName = ruleName
        self.action = action
        self.proxyID = proxyID
        self.dnsPolicyID = dnsPolicyID
        self.explanation = explanation
        self.requiresEngine = requiresEngine
    }
}
