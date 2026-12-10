import AppKit
import Combine
import Foundation
import NetworkImport
import NetworkPolicy
import NetworkRuntime
import NetworkStorage
import NetworkMacProxy

@MainActor
final class AppStore: ObservableObject {
    @Published var configuration: AppConfiguration {
        didSet { if configuration != oldValue { connectionConfigurationDidChange(previous: oldValue) } }
    }
    @Published var section: AppSection = .overview
    @Published var appearance = "system"
    @Published var search = ""
    @Published var notice = ""
    @Published var errorMessage: String?
    @Published var saveError: String?
    @Published var migrationNotice: String?
    @Published var loadFailed = false
    @Published var exampleWorkspace = false
    @Published var ruleToEdit: RoutingRule?
    @Published var dnsToEdit: DNSPolicy?
    @Published var proxyToEdit: ProxyEndpoint?
    @Published var profileToEdit: NetworkProfile?
    @Published var showConfiguration = false
    @Published var showImportConfirmation = false
    @Published var pendingImport: AppConfiguration?
    @Published var showNodeImport = false
    @Published var showSubscriptionImport = false
    @Published var showClashMigration = false
    @Published var pendingNodeImport: NodeImportPreview?
    @Published var importBusy = false
    @Published var importError: String?
    @Published var runtimeStatus: EngineRuntimeStatus?
    @Published var runtimeEvents: [SwitchEvent] = []
    @Published var runtimeOperation = false
    @Published var networkAccess = NetworkAccessPresentation()
    @Published var systemCaptureStatus = SystemCaptureStatus()
    @Published var systemSetupMessage: String?
    @Published var shutdownInProgress = false
    @Published var enginesAvailable = false
    @Published var trafficUpText = "—"
    @Published var trafficDownText = "—"
    @Published var trafficTotalText = "—"
    @Published var activeConnectionCount: Int?
    @Published var trafficHistory = TrafficHistory()
    var trafficRefreshInFlight = false
    @Published var nodeTests: [UUID: NodeTestPresentation] = [:]
    @Published var networkFacts = NetworkFacts()
    @Published var wifiObservation = WiFiObservation()
    @Published var releaseUpdate: ReleaseUpdateState = .idle
    @Published var automationStatusText = "自动切换已关闭"
    @Published var refreshingSourceIDs: Set<UUID> = []

    // Kept only for the explicitly separate policy simulator and old check entry points.
    @Published var switching = false
    @Published var activeProfileID: UUID?
    @Published var switchEvents: [SwitchEvent] = []
    @Published var networkContext: NetworkContext = .unknown
    @Published var simulateFailure = false
    @Published var diagnostics: [DiagnosticEntry] = []
    @Published var executionMode: ExecutionMode = .isolated

    let demoMode: Bool
    let newWorkspaceSystemIntent: Bool
    let managesSystemProxy: Bool
    let systemProxyConnection = SystemProxyConnection()
    @Published var systemProxyEnabled = false
    let configurationStore: ConfigurationStore
    let repository: ConfigurationRepository
    let credentialVault: any CredentialVault
    let simulation: SimulationDriver
    let coordinator: SwitchCoordinator
    let runtimeSessionID = UUID()
    let factsMonitor = NetworkFactsMonitor()
    var managedDriver: ManagedEngineDriver?
    let applicationTrafficBridge = ApplicationTrafficBridge()
    @Published var applicationTrafficState: ApplicationTrafficBridge.State = .idle
    var systemCaptureDriver: SystemCaptureDriver?
    var systemCaptureCleanupNeeded = false
    var systemProtectedProxyIDs: Set<UUID> = []
    var appliedSystemAccess: SystemAccessSettings?
    var systemVerifiedRevision: UInt64?
    var managedCoordinator: SwitchCoordinator?
    var runtimeTask: Task<Void, Never>?
    var runtimeMonitor: Task<Void, Never>?
    var subscriptionMonitor: Task<Void, Never>?
    var automationDebounce: Task<Void, Never>?
    var pendingSubscriptionURL: URL?
    var pendingSubscriptionName = ""
    var pendingAllowRedirects = false
    var pendingSubscriptionFormat: SubscriptionFormat = .automatic
    var pendingFetchTask: Task<FetchedSubscription, any Error>?
    var pendingFetchID: UUID?
    var appliedProfile: NetworkProfile?
    var appliedProxies: [ProxyEndpoint] = []
    var appliedListeners: EngineListenSettings?
    var previousWorkspace: AppConfiguration?
    var sampleSecrets: [String: String] = [:]
    var servicesStarted = false
    var startedReleaseCheck = false
    var bulkCommitInFlight = false
    var bulkCommitTask: Task<ConfigurationCommitResult, any Error>?
    var nodeTestTasks: [UUID: Task<Void, Never>] = [:]
    var networkVerificationTask: Task<Void, Never>?
    var networkVerificationGeneration = UUID()
    var networkVerificationTasks: [UUID: Task<Void, Never>] = [:]
    var configurationRevision: UInt64 = 0
    var defaultProxySelectionRevision: UInt64 = 0
    var credentialRevision: UInt64 = 0
    var appliedRuntimeRevision = UUID()
    var appliedCredentialVault: MemoryCredentialVault?
    var appliedCredentialRevision: UInt64 = 0
    var preferredListenersAtApply: EngineListenSettings?
    var networkVerificationServices: NetworkVerificationServices?
    var networkSnapshotRestore: (@MainActor (EngineSnapshot) async throws -> Void)?
    var connectionCancellationTask: Task<Void, Never>?
    var automaticApplyTask: Task<Void, Never>?
    @Published var supportEvents: [SupportEvent] = []
    @Published var firstConnectionGuide = false
    var lastAutomationSupportState: AutomationSelectionState?

    init(demoMode isDemo: Bool? = nil, configurationURL: URL? = nil, initialConfiguration: AppConfiguration? = nil, credentials: (any CredentialVault)? = nil,
         newWorkspaceSystemIntent: Bool = false, managesSystemProxy: Bool = false) {
        self.newWorkspaceSystemIntent = newWorkspaceSystemIntent
        self.managesSystemProxy = managesSystemProxy
        let demo = isDemo ?? (ProcessInfo.processInfo.environment["NETWORKCLIENT_DEMO"] == "1")
        demoMode = demo
        let url = configurationURL ?? ConfigurationStore.defaultURL
        let vault: any CredentialVault
        if let credentials { vault = credentials }
        else if demo { vault = MemoryCredentialVault() }
        else if managesSystemProxy { vault = LocalCredentialVault(configurationURL: url) }
        else { vault = KeychainCredentialStore() }
        credentialVault = vault
        configurationStore = ConfigurationStore(url: url)
        repository = ConfigurationRepository(url: url, credentials: vault)
        let simulator = SimulationDriver()
        simulation = simulator
        coordinator = SwitchCoordinator(driver: simulator)
        if let initialConfiguration {
            configuration = initialConfiguration
        } else if demo {
            configuration = .example
        } else {
            do {
                if let loaded = try repository.load() {
                    configuration = loaded.configuration
                    if loaded.wasMigrated { migrationNotice = loaded.notes.joined(separator: "\n") }
                } else {
                    var preferences = ProductPreferences(systemAccess: newWorkspaceSystemIntent ? .init() : .legacyLocal)
                    if managesSystemProxy { preferences.listeners = .clashCompatibleLocal }
                    configuration = AppConfiguration(preferences: preferences)
                }
            } catch {
                configuration = AppConfiguration()
                loadFailed = true
                migrationNotice = "原配置无法读取，已保持原文件不变。你可以导出备份或明确新建工作区。"
            }
        }
        appearance = configuration.preferences.appearance
        enginesAvailable = (try? EngineLocations.discover()) != nil
        if configuration.selectedProfileID == nil { configuration.selectedProfileID = configuration.profiles.first?.id }
        if managesSystemProxy {
            configuration.preferences.systemAccess = .legacyLocal
            configuration = workspaceWithDefaultProxy(configuration)
        }
        if usesSystemTunnel {
            networkAccess = NetworkAccessPresentation(phase: .systemSetupRequired)
        }
        factsMonitor.onWiFiChange = { [weak self] observation in
            guard let self, !self.isSampleWorkspace, !self.isReadOnly,
                  self.wifiObservation != observation else { return }
            if self.wifiObservation.permission != observation.permission {
                self.recordSupportEvent(.wifiPermission, permission: observation.permission)
            }
            self.wifiObservation = observation
        }
    }

    deinit {
        runtimeTask?.cancel()
        runtimeMonitor?.cancel()
        subscriptionMonitor?.cancel()
        automationDebounce?.cancel()
        pendingFetchTask?.cancel()
        nodeTestTasks.values.forEach { $0.cancel() }
        networkVerificationTask?.cancel()
        networkVerificationTasks.values.forEach { $0.cancel() }
        connectionCancellationTask?.cancel()
        automaticApplyTask?.cancel()
    }

    var isSampleWorkspace: Bool { demoMode || exampleWorkspace }
    var isReadOnly: Bool { shutdownInProgress || (loadFailed && !isSampleWorkspace) }
    var needsSetup: Bool { configuration.profiles.isEmpty && !isReadOnly && !isSampleWorkspace }
    var profile: NetworkProfile? { configuration.profiles.first { $0.id == configuration.selectedProfileID } }
    var editingProfileName: String { profile?.name ?? "尚未创建场景" }
    var runningProfileName: String { appliedProfile?.name ?? "无运行场景" }
    var hasManagedSession: Bool { managedDriver != nil || hasSystemCaptureSession }
    var hasSystemCaptureSession: Bool { systemCaptureStatus.hasLease || systemCaptureCleanupNeeded }
    var hasActiveRuntime: Bool { runtimeStatus?.state == .running || (hasSystemCaptureSession && systemCaptureStatus.generationID != nil) }
    var systemProtectionNeedsUnlock: Bool { systemCaptureStatus.protectionArmed }
    var usesSystemTunnel: Bool { !managesSystemProxy && configuration.preferences.systemAccess.mode == .systemTunnel }
    var usesSystemTraffic: Bool { usesSystemTunnel || appliedSystemAccess?.mode == .systemTunnel || hasSystemCaptureSession || systemProtectionNeedsUnlock }
    var trafficScopeDescription: String { usesSystemTraffic ? "仅经 Veyra 系统服务" : "仅经 Veyra 本地服务" }
    var canSampleTraffic: Bool { hasActiveRuntime && configuration.preferences.connectionMonitoringEnabled && !runtimeOperation && !shutdownInProgress && !isSampleWorkspace }
    var sortedRules: [RoutingRule] {
        (profile?.rules ?? []).enumerated().sorted {
            $0.element.priority == $1.element.priority ? $0.offset < $1.offset : $0.element.priority < $1.element.priority
        }.map(\.element)
    }
    var issues: [ValidationIssue] { PolicyValidator.validate(configuration: configuration) }
    var canStart: Bool {
        guard !isReadOnly, !isSampleWorkspace, !connectionActionBusy, let profile else { return false }
        guard usesSystemTunnel || (enginesAvailable && !hasSystemCaptureSession && !systemProtectionNeedsUnlock) else { return false }
        guard !managesSystemProxy || defaultProxySelection != nil else { return false }
        return (try? ConfigurationCompiler.compile(profile: runtimeProfile(profile), proxies: configuration.proxies)) != nil
    }
    var hasUnappliedChanges: Bool {
        guard hasActiveRuntime, let current = profile, let appliedProfile else { return false }
        let effective = runtimeProfile(current)
        return effective != appliedProfile || referencedProxies(in: effective) != appliedProxies || (!usesSystemTunnel && effectiveListeners != (preferredListenersAtApply ?? appliedListeners)) || credentialRevision != appliedCredentialRevision || (!managesSystemProxy && (appliedSystemAccess ?? .legacyLocal) != configuration.preferences.systemAccess)
    }
    var runtimeTitle: String {
        if shutdownInProgress { return "正在退出" }
        if managesSystemProxy {
            if runtimeOperation { return "正在切换系统代理" }
            return systemProxyEnabled ? "系统代理已开启" : "系统代理已关闭"
        }
        if runtimeStatus?.state == .stopping { return "正在停止本地服务" }
        if runtimeStatus?.state == .unknown { return "本地运行状态未确认" }
        return networkAccess.title
    }
    var runtimeSubtitle: String {
        if shutdownInProgress { return hasSystemCaptureSession ? "正在断开系统管理连接；退出不会自动解除网络保护。" : "正在等待验证请求和本地服务安全清理。" }
        if loadFailed && !isSampleWorkspace { return "配置读取失败，原文件没有改变" }
        if isSampleWorkspace { return "示例工作区 · 不启动真实连接或写入凭据" }
        if managesSystemProxy {
            if systemProxyEnabled {
                let address = "127.0.0.1:\(activeLocalListeners.mixedPort)"
                let preferredPort = (preferredListenersAtApply ?? effectiveListeners).mixedPort
                let endpoint = activeLocalListeners.mixedPort == preferredPort
                    ? address : "\(address) · 临时使用，首选端口 \(preferredPort)"
                switch networkAccess.phase {
                case .retrying: return "\(endpoint) · 正在自动重试"
                case .failed: return "\(endpoint) · 连通性待检查"
                default: return endpoint
                }
            }
            return defaultProxySelection == nil ? "请先添加并选择一个默认出口" : "适用于遵循 macOS 系统代理设置的应用"
        }
        if usesSystemTunnel || hasSystemCaptureSession || systemProtectionNeedsUnlock { return networkAccess.detail }
        if !enginesAvailable { return "未找到完整内核，请使用完整安装包" }
        return networkAccess.detail
    }
    var runtimeButtonTitle: String {
        if hasActiveRuntime { return hasUnappliedChanges ? "应用更改并验证" : "重新验证" }
        if usesSystemTunnel { return systemProtectionNeedsUnlock ? "恢复系统接入" : "连接系统隧道" }
        return "连接"
    }
    var effectiveListeners: EngineListenSettings {
        var listeners = configuration.preferences.listeners
        listeners.applicationPorts = nil
        if configuration.preferences.connectionMonitoringEnabled, listeners.controllerPort == nil { listeners.controllerPort = 29090 }
        if !configuration.preferences.connectionMonitoringEnabled { listeners.controllerPort = nil }
        return listeners
    }
    var activeLocalListeners: EngineListenSettings { appliedListeners ?? effectiveListeners }
    var defaultProxySelection: DefaultProxySelection? { configuration.preferences.defaultProxySelection }
    var selectedProxyID: UUID? {
        if !managesSystemProxy { return profile?.defaultProxyID }
        if case .node(let id)? = defaultProxySelection { return id }
        return nil
    }
    var selectedProxyGroupID: UUID? {
        if !managesSystemProxy { return profile?.defaultProxyGroup?.id }
        if case .automatic(let id)? = defaultProxySelection { return id }
        return nil
    }
    var defaultProxyName: String {
        if let id = selectedProxyGroupID, let name = configuration.automaticGroup(id)?.name { return name }
        return proxyName(selectedProxyID)
    }

    func workspaceWithDefaultProxy(_ input: AppConfiguration) -> AppConfiguration {
        guard managesSystemProxy, input.preferences.defaultProxySelection == nil else { return input }
        var workspace = input
        let selected = input.profiles.first { $0.id == input.selectedProfileID }
        if let selected, selected.defaultAction == .proxy,
           let group = selected.defaultProxyGroup, input.automaticGroup(group.id) != nil {
            workspace.preferences.defaultProxySelection = .automatic(group.id)
        } else if let selected, selected.defaultAction == .proxy, let id = selected.defaultProxyID {
            workspace.preferences.defaultProxySelection = .node(id)
        } else if let first = input.proxies.first(where: { $0.sourceID != nil }) ?? input.proxies.first {
            workspace.preferences.defaultProxySelection = .node(first.id)
        }
        return workspace
    }

    func runtimeProfile(_ definition: NetworkProfile, in workspace: AppConfiguration? = nil) -> NetworkProfile {
        guard managesSystemProxy else { return definition }
        let workspace = workspace ?? configuration
        var effective = definition
        effective.defaultAction = .proxy
        effective.defaultProxyID = nil
        effective.defaultProxyGroup = nil
        effective.defaultProxyTCPOnly = false
        if let selection = workspace.preferences.defaultProxySelection {
            switch selection {
            case .node(let id): effective.defaultProxyID = id
            case .automatic(let id): effective.defaultProxyGroup = workspace.automaticGroup(id)
            }
            let ids = Set(workspace.proxyIDs(for: selection))
            effective.defaultProxyTCPOnly = workspace.proxies.contains {
                ids.contains($0.id) && [.http, .https].contains($0.kind)
            }
        }
        return effective
    }

    func referencedProxies(in profile: NetworkProfile) -> [ProxyEndpoint] {
        var ids = Set(profile.rules.filter { $0.enabled && $0.action == .proxy }.compactMap(\.proxyID))
        if profile.defaultAction == .proxy {
            if let id = profile.defaultProxyID { ids.insert(id) }
            if let group = profile.defaultProxyGroup { ids.formUnion(group.members) }
        }
        return configuration.proxies.filter { ids.contains($0.id) }
    }
    func proxyName(_ id: UUID?) -> String { configuration.proxies.first { $0.id == id }?.name ?? "未选择出口" }
    func dnsName(_ id: UUID?) -> String { profile?.dnsPolicies.first { $0.id == id }?.name ?? "按域名选择" }
    func nodeStatusText(_ id: UUID) -> String {
        guard let result = nodeTests[id], result.testedProxy == configuration.proxies.first(where: { $0.id == id }) else { return "未测试" }
        return result.title
    }
    func canReuseRunningProxy(_ proxy: ProxyEndpoint) -> Bool {
        runtimeStatus?.state == .running && appliedCredentialRevision == credentialRevision && appliedProxies.contains(proxy)
    }

    var capabilities: [CapabilityStatus] {
        [
            CapabilityStatus(id: "profiles", name: "自定义场景与 DNS", state: .available, detail: "自由命名场景，独立配置规则与 DNS。"),
            CapabilityStatus(id: "nodes", name: "订阅与节点", state: .available, detail: "支持明确列出的节点格式；不导入远端系统设置。"),
            CapabilityStatus(id: "engines", name: "Mihomo / CoreDNS", state: enginesAvailable ? .available : .unavailable, detail: "本地代理服务与系统隧道分别验证；本地内核就绪不代表系统接入成功。"),
            CapabilityStatus(id: "transparent", name: "系统隧道与网络保护", state: systemCaptureStatus.dataPlaneAvailable ? .available : .unavailable, detail: "需要明确安装受信任的管理员服务，并核对受控隧道与保护回执；保存意向不等于保护已生效。")
        ]
    }
}

enum ExecutionMode: String, CaseIterable { case simulation, isolated }

struct NodeTestPresentation {
    var testing: Bool
    var milliseconds: Int?
    var message: String?
    var testedProxy: ProxyEndpoint? = nil
    var probeHost: String? = nil
    var title: String { testing ? "测试中…" : milliseconds.map { "\($0) ms" } ?? message ?? "未测试" }
}

struct DiagnosticEntry: Identifiable {
    let id = UUID()
    let date = Date()
    let request: RequestContext
    let decision: PolicyDecision
    let dnsName: String
    let resolvers: [String]
    let proxyName: String
}

final class MemoryCredentialVault: CredentialVault, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: String] = [:]
    func password(for reference: String) throws -> String? { lock.withLock { values[reference] } }
    func setPassword(_ password: String, for reference: String) throws { lock.withLock { values[reference] = password } }
    func removePassword(for reference: String) throws { lock.withLock { values[reference] = nil } }
}

actor AppKeychainCredentials: EngineCredentialProvider {
    let vault: any CredentialVault
    init(vault: any CredentialVault) { self.vault = vault }
    func password(for reference: String) async throws -> String? { try vault.password(for: reference) }
}
