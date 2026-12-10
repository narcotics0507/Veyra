import Foundation
import NetworkPolicy
import NetworkRuntime

extension AppStore {
    var connectionActionBusy: Bool {
        runtimeOperation || switching || shutdownInProgress || bulkCommitInFlight || importBusy || connectionCancellationTask != nil
    }

    var hasPendingConnectionCleanup: Bool {
        networkVerificationTask != nil || !networkVerificationTasks.isEmpty || !nodeTestTasks.isEmpty || connectionCancellationTask != nil || NodeProbeService.hasPendingCleanup || hasSystemCaptureSession
    }

    func canCommitSystemBoundChanges(_ candidate: AppConfiguration) -> Bool {
        guard hasSystemCaptureSession || systemProtectionNeedsUnlock else { return true }
        guard candidate.preferences.systemAccess == configuration.preferences.systemAccess,
              candidate.preferences.listeners == configuration.preferences.listeners,
              candidate.preferences.connectionMonitoringEnabled == configuration.preferences.connectionMonitoringEnabled else {
            saveError = "系统代次或保护仍被保留；请先明确解除保护，再更改接入方式或绑定设置。"; return false
        }
        for old in configuration.proxies where systemProtectedProxyIDs.contains(old.id) || appliedProxies.contains(where: { $0.id == old.id }) {
            guard let replacement = candidate.proxies.first(where: { $0.id == old.id }),
                  old.credentialReference == nil || replacement.credentialReference != nil,
                  old.obfsPasswordReference == nil || replacement.obfsPasswordReference != nil else {
                saveError = "系统运行快照仍引用此出口或凭据角色；请先明确解除保护，不能通过导入或批量保存清除。"; return false
            }
        }
        return true
    }

    func recordDefaultProxySelectionIntent() {
        defaultProxySelectionRevision &+= 1
    }

    private func defaultSelectionSignature(in config: AppConfiguration) -> NetworkDefaultSelectionSignature? {
        guard let definition = config.profiles.first(where: { $0.id == config.selectedProfileID }) else { return nil }
        let scene = runtimeProfile(definition, in: config)
        return NetworkDefaultSelectionSignature(profileID: scene.id, action: scene.defaultAction,
                                                proxyID: scene.defaultProxyID, tcpOnly: scene.defaultProxyTCPOnly,
                                                groupID: scene.defaultProxyGroup?.id)
    }

    private func endpointConnectionSignature(_ endpoint: ProxyEndpoint) -> ProxyEndpoint {
        var value = endpoint
        value.name = ""
        value.sourceID = nil
        value.sourceIdentity = nil
        return value
    }

    private func connectionSignature(in config: AppConfiguration, profileID: UUID) -> NetworkConnectionSignature? {
        guard let definition = config.profiles.first(where: { $0.id == profileID }) else { return nil }
        var scene = runtimeProfile(definition, in: config)
        scene.name = ""
        scene.icon = nil
        scene.tint = nil
        scene.context = .unknown
        scene.rules = scene.rules.filter(\.enabled).map { rule in
            var value = rule
            value.name = ""
            return value
        }
        scene.dnsPolicies = scene.dnsPolicies.map { policy in
            var value = policy
            value.name = ""
            return value
        }
        var referenced = Set(scene.rules.filter { $0.action == .proxy }.compactMap(\.proxyID))
        if scene.defaultAction == .proxy {
            if let id = scene.defaultProxyID { referenced.insert(id) }
            if let group = scene.defaultProxyGroup { referenced.formUnion(group.members) }
        }
        let endpoints = config.proxies.filter { referenced.contains($0.id) }.map(endpointConnectionSignature)
            .sorted { $0.id.uuidString < $1.id.uuidString }
        var listeners = config.preferences.listeners
        if config.preferences.connectionMonitoringEnabled, listeners.controllerPort == nil { listeners.controllerPort = 29090 }
        if !config.preferences.connectionMonitoringEnabled { listeners.controllerPort = nil }
        return NetworkConnectionSignature(profile: scene, proxies: endpoints, listeners: listeners, systemAccess: config.preferences.systemAccess)
    }

    func connectionConfigurationDidChange(previous: AppConfiguration) {
        if defaultSelectionSignature(in: previous) != defaultSelectionSignature(in: configuration) {
            recordDefaultProxySelectionIntent()
        }
        // Unrelated node tests have their own exact-node cancellation, not route invalidation.
        let changedNodes = Set(previous.proxies.map(\.id)).union(configuration.proxies.map(\.id)).filter { id in
            previous.proxies.first(where: { $0.id == id }).map(endpointConnectionSignature) !=
                configuration.proxies.first(where: { $0.id == id }).map(endpointConnectionSignature)
        }
        for id in changedNodes {
            nodeTestTasks[id]?.cancel()
            nodeTests[id] = nil
        }
        let activeIDs = Set([appliedProfile?.id, networkAccess.profileID].compactMap { $0 })
        let relevantIDs = activeIDs.isEmpty ? Set([configuration.selectedProfileID, previous.selectedProfileID].compactMap { $0 }) : activeIDs
        let routeChanged = previous.selectedProfileID != configuration.selectedProfileID || relevantIDs.contains { id in
            connectionSignature(in: previous, profileID: id) != connectionSignature(in: configuration, profileID: id)
        }
        guard routeChanged else { return }
        configurationRevision &+= 1
        let livePolicyChanged = appliedProfile.map { active in
            connectionSignature(in: previous, profileID: active.id) != connectionSignature(in: configuration, profileID: active.id)
        } ?? false
        invalidateNetworkVerification(message: managesSystemProxy ? nil : "配置已更改，请应用更改后重新验证。")
        if livePolicyChanged { scheduleAutomaticConfigurationUpdate() }
        nodeTestTasks.values.forEach { $0.cancel() }
        nodeTests = nodeTests.filter { id, result in
            !result.testing && result.testedProxy == configuration.proxies.first(where: { $0.id == id })
        }
    }

    /// A credential-only repository commit may keep the same node and reference IDs.
    func configurationCredentialsDidChange(references: Set<String>) {
        guard !references.isEmpty else { return }
        let affectedIDs = configuration.proxies.filter { !$0.secretReferences.isDisjoint(with: references) }.map(\.id)
        for id in affectedIDs { nodeTestTasks[id]?.cancel(); nodeTests[id] = nil }
        let activeIDs = Set([appliedProfile?.id, networkAccess.profileID].compactMap { $0 })
        let relevantIDs = activeIDs.isEmpty ? Set([configuration.selectedProfileID].compactMap { $0 }) : activeIDs
        let routeEndpoints = relevantIDs.compactMap { connectionSignature(in: configuration, profileID: $0) }.flatMap(\.proxies)
        let relevant = Set(routeEndpoints.flatMap(\.secretReferences)).union(appliedProxies.flatMap(\.secretReferences))
        guard !relevant.isDisjoint(with: references) else { return }
        credentialRevision &+= 1
        invalidateNetworkVerification(message: managesSystemProxy ? nil : "节点凭据已更改，请应用更改后重新验证。")
        scheduleAutomaticConfigurationUpdate()
        nodeTestTasks.values.forEach { $0.cancel() }
        nodeTests.removeAll()
    }

    private func scheduleAutomaticConfigurationUpdate() {
        guard managesSystemProxy, systemProxyEnabled, !isSampleWorkspace, !isReadOnly,
              let id = appliedProfile?.id else { return }
        automaticApplyTask?.cancel()
        automaticApplyTask = Task { [weak self] in
            do {
                try await Task.sleep(for: .milliseconds(180))
                guard let self else { return }
                while connectionActionBusy, systemProxyEnabled {
                    try await Task.sleep(for: .milliseconds(120))
                }
                try Task.checkCancellation()
                guard systemProxyEnabled, !isReadOnly, runtimeStatus?.state == .running,
                      let active = appliedProfile, active.id == id,
                      let definition = configuration.profiles.first(where: { $0.id == id }) else { return }
                let next = runtimeProfile(definition)
                guard next != active || referencedProxies(in: next) != appliedProxies ||
                    appliedCredentialRevision != credentialRevision else { return }
                automaticApplyTask = nil
                applyRuntimeProfile(definition, authorization: .manual, automaticUpdate: true)
            } catch is CancellationError {} catch {}
        }
    }

    func invalidateNetworkVerification(message: String? = nil) {
        networkVerificationGeneration = UUID()
        networkVerificationTasks.values.forEach { $0.cancel() }
        networkVerificationTask?.cancel()
        if usesSystemTunnel || hasSystemCaptureSession || systemProtectionNeedsUnlock || appliedSystemAccess?.mode == .systemTunnel {
            systemVerifiedRevision = nil
            systemCaptureStatus.verifiedAt = nil
            if systemCaptureStatus.phase == .verified { systemCaptureStatus.phase = .readyUnverified }
            updateSystemCapturePresentation(message: message)
            return
        }
        if runtimeStatus?.state == .running, let appliedProfile {
            networkAccess = NetworkAccessPresentation(phase: .localReady, profileID: appliedProfile.id,
                                                       proxyID: appliedProfile.defaultAction == .proxy ? appliedProfile.defaultProxyID : nil,
                                                       message: message)
        } else {
            networkAccess = NetworkAccessPresentation()
        }
    }

    /// All owned requests (including isolated node hosts) finish cleanup before host mutation.
    @discardableResult
    func cancelAndAwaitConnectionChecks(message: String? = nil) async -> Bool {
        invalidateNetworkVerification(message: message)
        let verifications = Array(networkVerificationTasks.values)
        let probes = Array(nodeTestTasks.values)
        probes.forEach { $0.cancel() }
        for verification in verifications { await verification.value }
        for probe in probes { await probe.value }
        if networkVerificationTasks.isEmpty { networkVerificationTask = nil }
        do { try await NodeProbeService.cleanupPending(); return true }
        catch {
            errorMessage = "临时节点验证服务的停止状态尚未确认，请重试清理。"
            networkAccess = NetworkAccessPresentation(phase: .failed, message: errorMessage)
            return false
        }
    }

    func captureAppliedCredentials(proxies: [ProxyEndpoint]) throws -> MemoryCredentialVault {
        let snapshot = MemoryCredentialVault()
        for reference in Set(proxies.flatMap(\.secretReferences)) {
            if let password = try credentialVault.password(for: reference) {
                try snapshot.setPassword(password, for: reference)
            }
        }
        return snapshot
    }

    func beginNetworkVerification(automaticallyRetry: Bool = false) {
        guard !usesSystemTunnel, !hasSystemCaptureSession, !systemProtectionNeedsUnlock else {
            updateSystemCapturePresentation(); return
        }
        invalidateNetworkVerification()
        guard !shutdownInProgress, runtimeStatus?.state == .running,
              let scene = appliedProfile, let listeners = appliedListeners else { return }
        let token = UUID()
        networkVerificationGeneration = token
        networkAccess = NetworkAccessPresentation(phase: .localReady, profileID: scene.id,
                                                   proxyID: scene.defaultAction == .proxy ? scene.defaultProxyID : nil)
        guard scene.defaultAction == .proxy else {
            networkAccess.message = scene.defaultAction == .direct
                ? "当前场景默认直连，仅提供本地入口；未验证代理链路，也未接管浏览器或系统网络。"
                : "当前场景默认阻止请求；本地入口就绪不代表代理或互联网已连接。"
            return
        }
        let proxy = appliedProxies.first { $0.id == scene.defaultProxyID }
        guard appliedCredentialRevision == credentialRevision, proxy != nil || scene.defaultProxyGroup != nil else {
            networkAccess.phase = .failed
            networkAccess.message = "默认代理或其凭据与已应用快照不一致，请应用更改后重试。"
            return
        }
        let snapshot = NetworkVerificationSnapshot(token: token, configurationRevision: configurationRevision,
                                                    credentialRevision: credentialRevision, appliedRevision: appliedRuntimeRevision,
                                                    runtimeGeneration: runtimeStatus?.generationID,
                                                    profile: scene, proxies: appliedProxies, listeners: listeners)
        let predecessors = Array(networkVerificationTasks.values)
        let services = networkVerificationServices
        let driver = managedDriver
        let credentials = appliedCredentialVault
        let root = configurationStore.url.deletingLastPathComponent().appendingPathComponent("NodeChecks", isDirectory: true)
        let retryDelays: [Duration] = [.seconds(2), .seconds(5), .seconds(15), .seconds(60)]
        let task = Task { [weak self] in
            defer {
                self?.networkVerificationTasks[token] = nil
                if let self, self.networkVerificationGeneration == token || self.networkVerificationTasks.isEmpty {
                    self.networkVerificationTask = nil
                }
            }
            for predecessor in predecessors { await predecessor.value }
            guard let target = URL(string: "https://www.google.com/generate_204") else { return }
            var retryIndex = 0
            while !Task.isCancelled {
                do {
                    guard let self, verificationIsCurrent(snapshot) else { return }
                    if automaticallyRetry && !systemProxyEnabled { return }
                    try Task.checkCancellation()
                    if let proxy {
                        if retryIndex == 0 { networkAccess.phase = .verifyingProxy }
                        let latency: Int
                        if let services {
                            latency = try await services.testProxy(snapshot, proxy, target)
                        } else if listeners.controllerPort != nil, let driver {
                            latency = try await driver.testProxy(id: proxy.id, url: target)
                        } else {
                            guard let credentials, let rootDNS = scene.dnsPolicies.first(where: { $0.domains.contains(".") }) else {
                                throw WorkspaceOperationError("已应用场景缺少可验证的默认 DNS 或凭据快照。")
                            }
                            latency = try await NodeProbeService.run(proxy: proxy, rootDNS: rootDNS, vault: credentials, root: root, target: target)
                        }
                        try Task.checkCancellation()
                        guard verificationIsCurrent(snapshot) else { return }
                        guard latency > 0 else { throw WorkspaceOperationError("代理没有返回有效的实测延迟。") }
                        if nodeTests[proxy.id]?.testing != true {
                            nodeTests[proxy.id] = NodeTestPresentation(testing: false, milliseconds: latency,
                                                                      testedProxy: proxy, probeHost: target.host)
                        }
                    }
                    if retryIndex == 0 { networkAccess.phase = .verifyingRoute }
                    let proof: ProxyRouteVerification
                    if let services { proof = try await services.verifyRoute(listeners.mixedPort, target) }
                    else { proof = try await ProxyRouteVerifier.verify(port: listeners.mixedPort, url: target) }
                    try Task.checkCancellation()
                    guard verificationIsCurrent(snapshot) else { return }
                    guard proof.latencyMilliseconds > 0 else { throw WorkspaceOperationError("本地入口没有返回有效的实测延迟。") }
                    networkAccess = NetworkAccessPresentation(phase: .verifiedLocal, profileID: scene.id, proxyID: proxy?.id, verifiedAt: proof.verifiedAt)
                    return
                } catch {
                    guard let self, verificationIsCurrent(snapshot) else { return }
                    if error is CancellationError || Task.isCancelled {
                        networkAccess = NetworkAccessPresentation(phase: .localReady, profileID: scene.id, proxyID: proxy?.id,
                                                                   message: "验证已取消；本地服务仍在运行。")
                        return
                    }
                    guard automaticallyRetry, systemProxyEnabled else {
                        networkAccess = NetworkAccessPresentation(phase: .failed, profileID: scene.id, proxyID: proxy?.id,
                                                                   message: "代理链路验证未通过。本地服务与已应用快照已保留；请检查节点或网络后重新验证。")
                        return
                    }
                    networkAccess = NetworkAccessPresentation(phase: .retrying, profileID: scene.id, proxyID: proxy?.id)
                }
                let delay = retryDelays[retryIndex]
                retryIndex = min(retryIndex + 1, retryDelays.count - 1)
                do {
                    if let services { try await services.waitBeforeRetry(delay) }
                    else { try await Task.sleep(for: delay) }
                } catch { return }
            }
        }
        networkVerificationTasks[token] = task
        networkVerificationTask = task
    }

    private func verificationIsCurrent(_ snapshot: NetworkVerificationSnapshot) -> Bool {
        !shutdownInProgress && networkVerificationGeneration == snapshot.token &&
        configurationRevision == snapshot.configurationRevision && credentialRevision == snapshot.credentialRevision &&
        appliedRuntimeRevision == snapshot.appliedRevision && runtimeStatus?.state == .running &&
        runtimeStatus?.generationID == snapshot.runtimeGeneration && appliedProfile == snapshot.profile &&
        appliedProxies == snapshot.proxies && appliedListeners == snapshot.listeners
    }

    @discardableResult
    func chooseProxyAndConnect(_ id: UUID) -> Bool {
        chooseExit { chooseProxy(id) }
    }

    @discardableResult
    func chooseAutomaticGroup(_ group: AutomaticProxyGroup) -> Bool {
        chooseExit {
            if managesSystemProxy {
                var candidate = configuration
                candidate.preferences.defaultProxySelection = .automatic(group.id)
                return commitChanges(candidate)
            }
            return updateProfile { scene in
                scene.defaultAction = .proxy
                scene.defaultProxyID = nil
                scene.defaultProxyGroup = group
                scene.defaultProxyTCPOnly = configuration.proxies.contains {
                    group.members.contains($0.id) && [.http, .https].contains($0.kind)
                }
            }
        }
    }

    private func chooseExit(_ save: () -> Bool) -> Bool {
        guard !connectionActionBusy, !isReadOnly else { return false }
        let active = appliedProfile.flatMap { applied in configuration.profiles.first { $0.id == applied.id } }
        let previous = managesSystemProxy ? active ?? profile : profile
        let shouldApply = hasActiveRuntime && previous != nil && appliedProfile?.id == previous?.id
        let previousEffective = previous.map { runtimeProfile($0) }
        guard save() else { return false }
        if shouldApply, let previousEffective, let previous {
            let candidate = managesSystemProxy ? appliedProfile ?? previous : profile ?? previous
            let savedCandidate = configuration
            applyRuntimeProfile(candidate, authorization: .manual,
                                selectionRollback: NetworkSelectionRollbackRequest(previousSelection: previousEffective, expectedCandidate: savedCandidate,
                                                                                expectedSelectionRevision: defaultProxySelectionRevision))
        }
        return true
    }

    /// Same-profile node selection can restore its exact managed generation without rereading credentials.
    @discardableResult
    func restoreConnectionAfterFailedSelection(_ previous: NetworkAppliedSnapshot,
                                               request: NetworkSelectionRollbackRequest,
                                               driver: ManagedEngineDriver?) async -> Bool {
        invalidateNetworkVerification()
        runtimeEvents.append(SwitchEvent(phase: .rollingBack, message: "新节点未取得完整链路验证，正在恢复原本地服务快照。"))
        do {
            guard previous.profile.id == request.previousSelection.id else { throw EngineRuntimeError.snapshotUnavailable }
            if let restore = networkSnapshotRestore {
                try await restore(previous.engine)
            } else if let driver {
                let engine = previous.engine
                try await Task.detached { try await driver.restore(snapshot: engine) }.value
                let status = await Task.detached { await driver.status() }.value
                guard status.state == .running, status.profileID == previous.profile.id else { throw EngineRuntimeError.snapshotUnavailable }
                if case .managed(let token) = previous.engine {
                    guard status.generationID == token.generationID else { throw EngineRuntimeError.snapshotUnavailable }
                }
                runtimeStatus = status
            } else { throw EngineRuntimeError.snapshotUnavailable }
            appliedProfile = previous.profile
            appliedProxies = previous.proxies
            appliedListeners = previous.listeners
            appliedCredentialVault = previous.credentials
            appliedCredentialRevision = previous.credentialRevision
            appliedRuntimeRevision = UUID()
            restoreDefaultProxyAfterFailedApply(previous: request.previousSelection, expectedCandidate: request.expectedCandidate,
                                               expectedSelectionRevision: request.expectedSelectionRevision)
            networkAccess = NetworkAccessPresentation(phase: .localReady, profileID: previous.profile.id,
                                                       proxyID: previous.profile.defaultAction == .proxy ? previous.profile.defaultProxyID : nil,
                                                       message: "新节点链路未通过验证，已恢复原本地服务快照；原出口尚未重新验证。浏览器和系统网络未被接管。")
            runtimeEvents.append(SwitchEvent(phase: .failed, message: "已恢复原本地服务快照；没有沿用旧互联网验证结果。"))
            return true
        } catch {
            await managedCoordinator?.invalidateActiveProfile(reason: "节点验证失败，旧运行快照恢复未确认。")
            networkAccess = NetworkAccessPresentation(phase: .failed,
                                                       message: "新节点未通过链路验证，且旧出口恢复未确认。请检查或停止本地服务后重试；不能确认当前连接可用。")
            errorMessage = "旧出口恢复未确认，未宣称节点切换已完整回滚。"
            runtimeEvents.append(SwitchEvent(phase: .failed, message: "旧运行快照恢复未确认；保留当前快照以便检查。"))
            return false
        }
    }

    func restoreDefaultProxyAfterFailedApply(previous: NetworkProfile, expectedCandidate: AppConfiguration,
                                            expectedSelectionRevision: UInt64) {
        guard defaultProxySelectionRevision == expectedSelectionRevision, configuration == expectedCandidate,
              let index = configuration.profiles.firstIndex(where: { $0.id == previous.id }) else {
            notice = "节点未应用；本地服务保留原快照，当前编辑内容未被覆盖。"
            return
        }
        var compensation = configuration
        if managesSystemProxy {
            compensation.preferences.defaultProxySelection = previous.defaultProxyGroup.map { .automatic($0.id) }
                ?? previous.defaultProxyID.map { .node($0) }
        } else {
            compensation.profiles[index].defaultAction = previous.defaultAction
            compensation.profiles[index].defaultProxyID = previous.defaultProxyID
            compensation.profiles[index].defaultProxyGroup = previous.defaultProxyGroup
            compensation.profiles[index].defaultProxyTCPOnly = previous.defaultProxyTCPOnly
        }
        if commitChanges(compensation) { notice = "新节点未应用，已恢复原默认出口；本地服务保留原快照。" }
        else { notice = "新节点未应用，且无法保存原默认出口；本地服务仍使用旧快照，编辑中的新节点尚未应用。" }
    }
}
