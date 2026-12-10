import Foundation

public enum NodeTransport: String, Codable, CaseIterable, Sendable {
    case tcp, ws, grpc, xhttp
}

public enum XHTTPMode: String, Codable, CaseIterable, Sendable {
    case auto
    case streamOne = "stream-one"
    case streamUp = "stream-up"
    case packetUp = "packet-up"
}

public enum PacketEncoding: String, Codable, Sendable {
    case xudp, packetaddr
}

public enum Hysteria2Obfuscation: String, Codable, CaseIterable, Sendable {
    case salamander
}

public enum NodeIPVersion: String, Codable, CaseIterable, Sendable {
    case dual, ipv4, ipv6
    case ipv4Prefer = "ipv4-prefer"
    case ipv6Prefer = "ipv6-prefer"
}

public struct ProxyOptions: Codable, Equatable, Sendable {
    public var cipher: String?
    public var alterID: Int?
    public var tls: Bool
    public var serverName: String?
    public var skipCertificateVerify: Bool
    public var transport: NodeTransport
    public var wsPath: String?
    public var wsHost: String?
    public var grpcServiceName: String?
    public var xhttpPath: String?
    public var xhttpHost: String?
    public var xhttpMode: XHTTPMode?
    public var flow: String?
    public var clientFingerprint: String?
    public var realityPublicKey: String?
    public var realityShortID: String?
    public var udp: Bool?
    public var alpn: [String]?
    public var packetEncoding: PacketEncoding?
    public var hysteria2Obfs: Hysteria2Obfuscation?
    public var hysteria2Up: String?
    public var hysteria2Down: String?
    public var hysteria2Ports: String?
    public var hysteria2HopInterval: String?
    public var anyTLSIdleSessionCheckInterval: Int?
    public var anyTLSIdleSessionTimeout: Int?
    public var anyTLSMinIdleSession: Int?
    public var anyTLSDisableReuse: Bool?
    /// SHA-256 DER certificate pin, not a uTLS client fingerprint. The pinned core's
    /// leaf match authenticates that exact certificate instead of public-CA/name validation;
    /// a matching non-leaf certificate is used as a trust anchor to verify chain and name.
    public var certificateFingerprint: String?
    /// Explicit upstream IP-family preference, verified for the pinned HY2/AnyTLS adapters.
    public var ipVersion: NodeIPVersion?

    public init(cipher: String? = nil, alterID: Int? = nil, tls: Bool = false, serverName: String? = nil, skipCertificateVerify: Bool = false, transport: NodeTransport = .tcp, wsPath: String? = nil, wsHost: String? = nil, grpcServiceName: String? = nil, flow: String? = nil, clientFingerprint: String? = nil, realityPublicKey: String? = nil, realityShortID: String? = nil, udp: Bool? = nil, alpn: [String]? = nil, packetEncoding: PacketEncoding? = nil, hysteria2Obfs: Hysteria2Obfuscation? = nil, hysteria2Up: String? = nil, hysteria2Down: String? = nil, hysteria2Ports: String? = nil, hysteria2HopInterval: String? = nil, anyTLSIdleSessionCheckInterval: Int? = nil, anyTLSIdleSessionTimeout: Int? = nil, anyTLSMinIdleSession: Int? = nil, anyTLSDisableReuse: Bool? = nil, certificateFingerprint: String? = nil, ipVersion: NodeIPVersion? = nil) {
        self.cipher = cipher
        self.alterID = alterID
        self.tls = tls
        self.serverName = serverName
        self.skipCertificateVerify = skipCertificateVerify
        self.transport = transport
        self.wsPath = wsPath
        self.wsHost = wsHost
        self.grpcServiceName = grpcServiceName
        self.flow = flow
        self.clientFingerprint = clientFingerprint
        self.realityPublicKey = realityPublicKey
        self.realityShortID = realityShortID
        self.udp = udp
        self.alpn = alpn
        self.packetEncoding = packetEncoding
        self.hysteria2Obfs = hysteria2Obfs
        self.hysteria2Up = hysteria2Up
        self.hysteria2Down = hysteria2Down
        self.hysteria2Ports = hysteria2Ports
        self.hysteria2HopInterval = hysteria2HopInterval
        self.anyTLSIdleSessionCheckInterval = anyTLSIdleSessionCheckInterval
        self.anyTLSIdleSessionTimeout = anyTLSIdleSessionTimeout
        self.anyTLSMinIdleSession = anyTLSMinIdleSession
        self.anyTLSDisableReuse = anyTLSDisableReuse
        self.certificateFingerprint = certificateFingerprint
        self.ipVersion = ipVersion
    }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case cipher, alterID, tls, serverName, skipCertificateVerify, transport, wsPath, wsHost
        case grpcServiceName, xhttpPath, xhttpHost, xhttpMode, flow, clientFingerprint, realityPublicKey, realityShortID
        case udp, alpn, packetEncoding
        case hysteria2Obfs, hysteria2Up, hysteria2Down, hysteria2Ports, hysteria2HopInterval
        case anyTLSIdleSessionCheckInterval, anyTLSIdleSessionTimeout, anyTLSMinIdleSession, anyTLSDisableReuse
        case certificateFingerprint, ipVersion
    }

    public init(from decoder: any Decoder) throws {
        let raw = try decoder.container(keyedBy: OptionKey.self)
        let allowed = Set(CodingKeys.allCases.map(\.rawValue))
        guard raw.allKeys.allSatisfy({ allowed.contains($0.stringValue) }) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Unsupported proxy option; secret fields are never allowed."))
        }
        let values = try decoder.container(keyedBy: CodingKeys.self)
        cipher = try values.decodeIfPresent(String.self, forKey: .cipher)
        alterID = try values.decodeIfPresent(Int.self, forKey: .alterID)
        tls = try values.decodeIfPresent(Bool.self, forKey: .tls) ?? false
        serverName = try values.decodeIfPresent(String.self, forKey: .serverName)
        skipCertificateVerify = try values.decodeIfPresent(Bool.self, forKey: .skipCertificateVerify) ?? false
        transport = try values.decodeIfPresent(NodeTransport.self, forKey: .transport) ?? .tcp
        wsPath = try values.decodeIfPresent(String.self, forKey: .wsPath)
        wsHost = try values.decodeIfPresent(String.self, forKey: .wsHost)
        grpcServiceName = try values.decodeIfPresent(String.self, forKey: .grpcServiceName)
        xhttpPath = try values.decodeIfPresent(String.self, forKey: .xhttpPath)
        xhttpHost = try values.decodeIfPresent(String.self, forKey: .xhttpHost)
        xhttpMode = try values.decodeIfPresent(XHTTPMode.self, forKey: .xhttpMode)
        flow = try values.decodeIfPresent(String.self, forKey: .flow)
        clientFingerprint = try values.decodeIfPresent(String.self, forKey: .clientFingerprint)
        realityPublicKey = try values.decodeIfPresent(String.self, forKey: .realityPublicKey)
        realityShortID = try values.decodeIfPresent(String.self, forKey: .realityShortID)
        udp = try values.decodeIfPresent(Bool.self, forKey: .udp)
        alpn = try values.decodeIfPresent([String].self, forKey: .alpn)
        packetEncoding = try values.decodeIfPresent(PacketEncoding.self, forKey: .packetEncoding)
        hysteria2Obfs = try values.decodeIfPresent(Hysteria2Obfuscation.self, forKey: .hysteria2Obfs)
        hysteria2Up = try values.decodeIfPresent(String.self, forKey: .hysteria2Up)
        hysteria2Down = try values.decodeIfPresent(String.self, forKey: .hysteria2Down)
        hysteria2Ports = try values.decodeIfPresent(String.self, forKey: .hysteria2Ports)
        hysteria2HopInterval = try values.decodeIfPresent(String.self, forKey: .hysteria2HopInterval)
        anyTLSIdleSessionCheckInterval = try values.decodeIfPresent(Int.self, forKey: .anyTLSIdleSessionCheckInterval)
        anyTLSIdleSessionTimeout = try values.decodeIfPresent(Int.self, forKey: .anyTLSIdleSessionTimeout)
        anyTLSMinIdleSession = try values.decodeIfPresent(Int.self, forKey: .anyTLSMinIdleSession)
        anyTLSDisableReuse = try values.decodeIfPresent(Bool.self, forKey: .anyTLSDisableReuse)
        certificateFingerprint = try values.decodeIfPresent(String.self, forKey: .certificateFingerprint)
        ipVersion = try values.decodeIfPresent(NodeIPVersion.self, forKey: .ipVersion)
    }
}

private struct OptionKey: CodingKey {
    let stringValue: String
    let intValue: Int? = nil
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

public enum SubscriptionFormat: String, Codable, CaseIterable, Sendable {
    case automatic, mihomo
}

public struct AutomaticProxyGroup: Identifiable, Codable, Equatable, Sendable {
    public enum Strategy: String, Codable, Sendable {
        case fastest = "url-test"
        case fallback
    }

    public var id: UUID
    public var name: String
    public var strategy: Strategy
    public var members: [UUID]
    public var interval: Int
    public var tolerance: Int

    public init(id: UUID = UUID(), name: String, strategy: Strategy, members: [UUID], interval: Int = 300, tolerance: Int = 50) {
        self.id = id
        self.name = name
        self.strategy = strategy
        self.members = members
        self.interval = interval
        self.tolerance = tolerance
    }
}

public struct SubscriptionSource: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var displayHost: String
    public var urlReference: String?
    public var updatedAt: Date?
    public var lastError: String?
    public var autoRefresh: Bool
    public var refreshInterval: TimeInterval
    public var allowCrossOriginRedirects: Bool?
    public var formatPreference: SubscriptionFormat?
    public var automaticGroups: [AutomaticProxyGroup]?

    /// Public metadata must not become a second storage channel for subscription URLs.
    public static func isValidDisplayName(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, PolicySyntax.isSafeText(value, maximum: 256),
              !trimmed.contains("://"), !trimmed.contains("?"), !trimmed.contains("#"), !trimmed.contains("@"),
              !trimmed.lowercased().hasPrefix("www.") else { return false }
        if trimmed.contains("/"), let first = trimmed.split(separator: "/", omittingEmptySubsequences: false).first,
           first.contains(".") { return false }
        return true
    }

    public init(id: UUID = UUID(), name: String, displayHost: String, urlReference: String? = nil, updatedAt: Date? = nil, lastError: String? = nil, autoRefresh: Bool = false, refreshInterval: TimeInterval = 3600, allowCrossOriginRedirects: Bool? = nil, formatPreference: SubscriptionFormat? = nil) {
        self.id = id
        self.name = name
        self.displayHost = displayHost
        self.urlReference = urlReference
        self.updatedAt = updatedAt
        self.lastError = lastError
        self.autoRefresh = autoRefresh
        self.refreshInterval = refreshInterval
        self.allowCrossOriginRedirects = allowCrossOriginRedirects
        self.formatPreference = formatPreference
    }
}

public enum NetworkInterfaceKind: String, Codable, CaseIterable, Sendable {
    case wifi, wired, cellular, other, offline
}

public enum ConditionTruth: String, Codable, Sendable {
    case matched, notMatched, unknown
}

public enum ConditionMatchMode: String, Codable, CaseIterable, Sendable {
    case all, any
}

public enum NetworkCondition: Codable, Equatable, Sendable {
    case interface(NetworkInterfaceKind)
    case ssid(String)
    case otherSSID(String)
    case reachable(host: String, port: Int)

    public var wifiName: String? {
        switch self {
        case .ssid(let name), .otherSSID(let name): return name
        default: return nil
        }
    }
}

public struct NetworkConditionGroup: Codable, Equatable, Sendable {
    public var mode: ConditionMatchMode
    public var conditions: [NetworkCondition]

    public init(mode: ConditionMatchMode = .all, conditions: [NetworkCondition] = []) {
        self.mode = mode
        self.conditions = conditions
    }
}

public struct NetworkFacts: Equatable, Sendable {
    public var interface: NetworkInterfaceKind?
    public var ssid: String?
    public var probeResults: [String: ConditionTruth]
    public var observedAt: Date
    public var permissionDescription: String?

    public init(interface: NetworkInterfaceKind? = nil, ssid: String? = nil, probeResults: [String: ConditionTruth] = [:], observedAt: Date = Date(), permissionDescription: String? = nil) {
        self.interface = interface
        self.ssid = ssid
        self.probeResults = probeResults
        self.observedAt = observedAt
        self.permissionDescription = permissionDescription
    }

    public static func probeKey(host: String, port: Int) -> String {
        "\(host.lowercased()):\(port)"
    }
}

public struct AutomationEvaluation: Equatable, Sendable {
    public var result: ConditionTruth
    public var reasons: [String]

    public init(result: ConditionTruth, reasons: [String]) {
        self.result = result
        self.reasons = reasons
    }
}

public enum AutomationSelectionState: String, Codable, Sendable {
    case selected, noMatch, unknown, conflict, disabled
}

public struct AutomationSelection: Equatable, Sendable {
    public var state: AutomationSelectionState
    public var profileID: UUID?
    public var matchingRuleIDs: [UUID]
    public var reason: String

    public init(state: AutomationSelectionState, profileID: UUID? = nil, matchingRuleIDs: [UUID] = [], reason: String) {
        self.state = state
        self.profileID = profileID
        self.matchingRuleIDs = matchingRuleIDs
        self.reason = reason
    }
}

public enum DefaultProxySelection: Codable, Equatable, Sendable {
    case node(UUID)
    case automatic(UUID)
}

public struct ProductPreferences: Codable, Equatable, Sendable {
    public var appearance: String
    public var automationEnabled: Bool
    public var manualProfileLockID: UUID?
    public var listeners: EngineListenSettings
    public var connectionMonitoringEnabled: Bool
    public var showMenuBar: Bool
    public var systemAccess: SystemAccessSettings
    public var defaultProxySelection: DefaultProxySelection?

    public init(appearance: String = "system", automationEnabled: Bool = false, manualProfileLockID: UUID? = nil, listeners: EngineListenSettings = .clashCompatibleLocal, connectionMonitoringEnabled: Bool = true, showMenuBar: Bool = true, systemAccess: SystemAccessSettings = .legacyLocal) {
        self.appearance = appearance
        self.automationEnabled = automationEnabled
        self.manualProfileLockID = manualProfileLockID
        self.listeners = listeners
        self.connectionMonitoringEnabled = connectionMonitoringEnabled
        self.showMenuBar = showMenuBar
        self.systemAccess = systemAccess
    }

    private enum CodingKeys: String, CodingKey {
        case appearance, automationEnabled, manualProfileLockID, listeners, connectionMonitoringEnabled, showMenuBar, systemAccess, defaultProxySelection
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        appearance = try values.decodeIfPresent(String.self, forKey: .appearance) ?? "system"
        automationEnabled = try values.decodeIfPresent(Bool.self, forKey: .automationEnabled) ?? false
        manualProfileLockID = try values.decodeIfPresent(UUID.self, forKey: .manualProfileLockID)
        listeners = try values.decodeIfPresent(EngineListenSettings.self, forKey: .listeners) ?? .clashCompatibleLocal
        connectionMonitoringEnabled = try values.decodeIfPresent(Bool.self, forKey: .connectionMonitoringEnabled) ?? true
        showMenuBar = try values.decodeIfPresent(Bool.self, forKey: .showMenuBar) ?? true
        systemAccess = try values.decodeIfPresent(SystemAccessSettings.self, forKey: .systemAccess) ?? .legacyLocal
        defaultProxySelection = try values.decodeIfPresent(DefaultProxySelection.self, forKey: .defaultProxySelection)
    }
}
