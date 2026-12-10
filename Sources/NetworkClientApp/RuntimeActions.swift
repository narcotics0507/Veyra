import AppKit
import Foundation
import UniformTypeIdentifiers
import NetworkPolicy
import NetworkRuntime

extension AppStore {
    func ensureManagedDriver(listeners requested: EngineListenSettings? = nil) throws -> ManagedEngineDriver {
        guard !usesSystemTunnel, !hasSystemCaptureSession, !systemProtectionNeedsUnlock else {
            throw WorkspaceOperationError("系统接入不能使用本地代理驱动；请完成系统服务设置，或明确解除保护后切回本地模式。")
        }
        let listeners = requested ?? effectiveListeners
        if let driver = managedDriver, runtimeStatus?.listeners == listeners || runtimeStatus?.state == .running { return driver }
        if let state = runtimeStatus?.state, ![.stopped, .failed].contains(state), managedDriver != nil {
            throw WorkspaceOperationError("请先停止当前服务，再更改运行设置。")
        }
        let locations = try EngineLocations.discover()
        let root = configurationStore.url.deletingLastPathComponent().appendingPathComponent("Runtime", isDirectory: true).appendingPathComponent(runtimeSessionID.uuidString, isDirectory: true)
        let driver = ManagedEngineDriver(locations: locations, runtimeRoot: root, credentialProvider: AppKeychainCredentials(vault: credentialVault),
                                         listeners: listeners, preparesApplicationPorts: managesSystemProxy)
        managedDriver = driver
        managedCoordinator = SwitchCoordinator(driver: driver)
        enginesAvailable = true
        if runtimeMonitor == nil {
            runtimeMonitor = Task { [weak self] in
                while !Task.isCancelled {
                    if let store = self {
                        if !store.runtimeOperation { await store.refreshManagedStatus() }
                    } else { return }
                    do { try await Task.sleep(for: .seconds(1)) } catch { return }
                }
            }
        }
        return driver
    }

    func listenersForManagedStart(_ preferred: EngineListenSettings) async throws -> EngineListenSettings {
        guard managesSystemProxy else { return preferred }
        if runtimeStatus?.state == .running { return activeLocalListeners }
        let proxyPorts = Set(preferred.proxyPorts)
        var occupied = try LoopbackListenerAvailability.occupiedPorts(preferred)
        // The menu-bar app can disappear before its engine releases the sockets.
        for delay in [180, 320, 500, 750, 750] where !proxyPorts.isDisjoint(with: occupied) {
            try await Task.sleep(for: .milliseconds(delay))
            occupied = try LoopbackListenerAvailability.occupiedPorts(preferred)
        }
        try Task.checkCancellation()
        if occupied.isEmpty { return preferred }
        recordSupportEvent(.portConflict)
        while true {
            try Task.checkCancellation()
            let current = try await Task.detached { try LoopbackPortConflict.inspect(preferred) }.value
            if current.ports.isEmpty { return preferred }
            if proxyPorts.isDisjoint(with: current.ports) {
                let listeners = try LoopbackListenerAvailability.temporarySettings(for: preferred)
                if listeners.proxyPorts == preferred.proxyPorts {
                    recordSupportEvent(.temporaryPort)
                    return listeners
                }
                throw WorkspaceOperationError("代理端口刚被其他进程占用，请重新开启代理。")
            }

            let stoppable = current.owners.filter { $0.canForceStop && !proxyPorts.isDisjoint(with: $0.ports) }
            let alert = NSAlert()
            alert.messageText = "代理端口被占用"
            alert.informativeText = current.summary
            alert.addButton(withTitle: "重新检测")
            alert.addButton(withTitle: "使用临时端口")
            let picker = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 230, height: 28))
            if !stoppable.isEmpty {
                for owner in stoppable { picker.addItem(withTitle: "\(owner.displayName)（\(owner.pid)）") }
                if stoppable.count > 1 { alert.accessoryView = picker }
                if let owner = stoppable.first, stoppable.count == 1 {
                    alert.informativeText += "\n\n强制结束「\(owner.displayName)」会断开它的连接。"
                } else {
                    alert.informativeText += "\n\n可选择要结束的进程。它的连接会断开。"
                }
                let action = alert.addButton(withTitle: "强制结束进程")
                action.hasDestructiveAction = true
                action.keyEquivalent = ""
            } else {
                alert.informativeText += "\n\n识别出可结束的进程后，会显示「强制结束进程」。"
            }
            alert.addButton(withTitle: "取消").keyEquivalent = "\u{1b}"

            switch alert.runModal() {
            case .alertFirstButtonReturn:
                continue
            case .alertSecondButtonReturn:
                recordSupportEvent(.temporaryPort)
                return try LoopbackListenerAvailability.temporarySettings(for: preferred)
            case .alertThirdButtonReturn where stoppable.indices.contains(picker.indexOfSelectedItem):
                let owner = stoppable[picker.indexOfSelectedItem]
                let ports = Array(owner.ports.intersection(proxyPorts)).sorted()
                try await Task.detached { try owner.forceStop(ports: ports, preferred: preferred) }.value
                recordSupportEvent(.portOwnerStopped)
                for _ in 0..<8 {
                    let remaining = try LoopbackListenerAvailability.occupiedPorts(preferred)
                    if Set(remaining).isDisjoint(with: proxyPorts) { break }
                    try await Task.sleep(for: .milliseconds(250))
                }
            default: throw CancellationError()
            }
        }
    }

    func startOrApply() {
        guard !isSampleWorkspace, !isReadOnly else { errorMessage = "示例或恢复模式不会启动真实连接。"; return }
        guard !connectionActionBusy else { return }
        guard let scene = profile else { newProfile(); return }
        if managesSystemProxy {
            applyRuntimeProfile(scene, authorization: .manual)
            return
        }
        if usesSystemTunnel {
            if hasActiveRuntime, !hasUnappliedChanges, let driver = systemCaptureDriver {
                beginSystemVerification(driver: driver)
            } else {
                applySystemProfile(scene, selectionRollback: nil)
            }
            return
        }
        guard !hasSystemCaptureSession, !systemProtectionNeedsUnlock else {
            errorMessage = "系统保护尚未解除，不能静默回退到本地模式。请在网络设置中明确解除保护。"; return
        }
        if runtimeStatus?.state == .running, !hasUnappliedChanges {
            beginNetworkVerification()
        } else {
            applyRuntimeProfile(scene, authorization: .manual)
        }
    }

    func setSystemProxy(_ enabled: Bool) {
        guard managesSystemProxy, !connectionActionBusy else { return }
        if enabled { startOrApply() }
        else { stopManagedRuntime() }
    }

    private func stopSystemProxy() async throws {
        guard managesSystemProxy else { return }
        await applicationTrafficBridge.stop()
        applicationTrafficState = .idle
        let connection = systemProxyConnection
        defer { systemProxyEnabled = false }
        try await Task.detached { try connection.disable() }.value
    }

    private func startApplicationTrafficBridge() {
        guard managesSystemProxy, systemProxyEnabled, let profile = appliedProfile, let listeners = appliedListeners,
              !ApplicationTrafficBridge.rules(in: profile).isEmpty else { return }
        do {
            try applicationTrafficBridge.start(profile: profile, listeners: listeners) { [weak self] state in
                self?.applicationTrafficState = state
            }
        } catch {
            applicationTrafficState = .unavailable(error.localizedDescription)
        }
    }

    func activateProfile(_ id: UUID) {
        guard configuration.profiles.contains(where: { $0.id == id }) else { return }
        var candidate = configuration
        candidate.selectedProfileID = id
        if candidate.preferences.automationEnabled && !managesSystemProxy { candidate.preferences.manualProfileLockID = id }
        guard commitChanges(candidate) else { return }
        if !managesSystemProxy || systemProxyEnabled { startOrApply() }
    }

    func applyRuntimeProfile(_ definition: NetworkProfile, authorization: ProfileSwitchAuthorization,
                             selectionRollback: NetworkSelectionRollbackRequest? = nil,
                             automaticUpdate: Bool = false,
                             completion: ((Bool) -> Void)? = nil) {
        if usesSystemTunnel {
            applySystemProfile(definition, selectionRollback: selectionRollback, completion: completion)
            return
        }
        guard !connectionActionBusy, !isSampleWorkspace, !isReadOnly else { completion?(false); return }
        guard !managesSystemProxy || defaultProxySelection != nil else {
            errorMessage = "请在代理页选择一个默认出口。"
            completion?(false)
            return
        }
        let scene = runtimeProfile(definition)
        runtimeOperation = true
        let proxies = configuration.proxies
        let selectedProxies = referencedProxies(in: scene)
        let systemProxyWasEnabled = systemProxyEnabled
        let preferred = effectiveListeners
        let revision = configurationRevision
        let credentialsRevision = credentialRevision
        let canReload = automaticUpdate && systemProxyEnabled && runtimeStatus?.state == .running &&
            appliedProfile?.id == scene.id && appliedProfile?.dnsPolicies == scene.dnsPolicies &&
            appliedListeners?.controllerPort != nil && preferredListenersAtApply == preferred &&
            appliedProfile.map(ApplicationTrafficBridge.rules(in:)) == ApplicationTrafficBridge.rules(in: scene)
        invalidateNetworkVerification()
        networkAccess = NetworkAccessPresentation(phase: .preparing, profileID: scene.id,
                                                   proxyID: scene.defaultAction == .proxy ? scene.defaultProxyID : nil)
        runtimeTask = Task {
            defer {
                runtimeOperation = false
                runtimeTask = nil
                if managesSystemProxy && !systemProxyWasEnabled && systemProxyEnabled { evaluateAutomation() }
            }
            do {
                guard await cancelAndAwaitConnectionChecks() else { throw WorkspaceOperationError("请先确认临时节点验证服务已停止。") }
                try Task.checkCancellation()
                guard configurationRevision == revision, credentialRevision == credentialsRevision else {
                    throw WorkspaceOperationError("配置在准备期间发生变化，请重新应用。")
                }
                networkAccess = NetworkAccessPresentation(phase: .preparing, profileID: scene.id,
                                                           proxyID: scene.defaultAction == .proxy ? scene.defaultProxyID : nil)
                let credentials = try captureAppliedCredentials(proxies: selectedProxies)
                if canReload, let driver = managedDriver {
                    do {
                        try await driver.reload(profile: scene, proxies: proxies)
                    } catch {
                        runtimeStatus = await driver.status()
                        throw error
                    }
                    runtimeStatus = await driver.status()
                    appliedProfile = scene
                    appliedProxies = selectedProxies
                    appliedCredentialVault = credentials
                    appliedCredentialRevision = credentialsRevision
                    appliedRuntimeRevision = UUID()
                    recordSupportEvent(.policyUpdated)
                    notice = "配置已生效"
                    if !shutdownInProgress, !Task.isCancelled, revision == configurationRevision,
                       credentialsRevision == credentialRevision { beginNetworkVerification(automaticallyRetry: systemProxyEnabled) }
                    completion?(true)
                    await refreshManagedStatus()
                    return
                }
                if managesSystemProxy, systemProxyEnabled, runtimeStatus?.state != .running {
                    try await stopSystemProxy()
                }
                var listeners = try await listenersForManagedStart(preferred)
                try Task.checkCancellation()
                if let oldDriver = managedDriver, let status = runtimeStatus,
                   [.stopped, .failed].contains(status.state), status.listeners != listeners {
                    try await oldDriver.stop()
                    runtimeStatus = await oldDriver.status()
                    managedDriver = nil
                    managedCoordinator = nil
                }
                var driver = try ensureManagedDriver(listeners: listeners)
                guard let coordinator = managedCoordinator else { throw WorkspaceOperationError("本地运行协调器不可用。") }
                if runtimeStatus?.state == .failed {
                    try await driver.stop()
                    await coordinator.invalidateActiveProfile(reason: "开始恢复已停止的失败代次。")
                    appliedProfile = nil
                    appliedProxies = []
                    appliedListeners = nil
                    appliedCredentialVault = nil
                    appliedRuntimeRevision = UUID()
                }
                let previousConnection: NetworkAppliedSnapshot?
                if selectionRollback != nil {
                    guard let previousProfile = appliedProfile, previousProfile.id == scene.id,
                          let previousListeners = appliedListeners, runtimeStatus?.state == .running else {
                        throw WorkspaceOperationError("运行场景已变化，未开始节点切换。")
                    }
                    previousConnection = NetworkAppliedSnapshot(engine: try await driver.snapshot(), profile: previousProfile,
                                                                proxies: appliedProxies, listeners: previousListeners,
                                                                credentials: appliedCredentialVault, credentialRevision: appliedCredentialRevision)
                } else { previousConnection = nil }
                await applicationTrafficBridge.stop()
                applicationTrafficState = .idle
                var result = await coordinator.switchProfile(to: scene, proxies: proxies, authorization: authorization)
                runtimeEvents = result.events
                runtimeStatus = await driver.status()
                if managesSystemProxy, !systemProxyWasEnabled, !result.success, !result.rollbackFailed,
                   result.engineError == .portUnavailable {
                    try Task.checkCancellation()
                    try await driver.stop()
                    runtimeStatus = await driver.status()
                    managedDriver = nil
                    managedCoordinator = nil
                    listeners = try await listenersForManagedStart(listeners)
                    driver = try ensureManagedDriver(listeners: listeners)
                    guard let retryCoordinator = managedCoordinator else { throw EngineRuntimeError.hostLost }
                    result = await retryCoordinator.switchProfile(to: scene, proxies: proxies, authorization: authorization)
                    runtimeEvents = result.events
                    runtimeStatus = await driver.status()
                }
                if result.success {
                    if managesSystemProxy, !systemProxyEnabled {
                        do {
                            try Task.checkCancellation()
                            let connection = systemProxyConnection
                            let port = listeners.mixedPort
                            try await Task.detached { try connection.enable(port: port) }.value
                            systemProxyEnabled = true
                            firstConnectionGuide = false
                            try Task.checkCancellation()
                        } catch {
                            try? await stopSystemProxy()
                            try? await driver.stop()
                            await coordinator.invalidateActiveProfile(reason: "系统代理未开启。")
                            runtimeStatus = await driver.status()
                            throw error
                        }
                    }
                    appliedProfile = scene
                    appliedProxies = selectedProxies
                    appliedListeners = runtimeStatus?.listeners ?? listeners
                    preferredListenersAtApply = preferred
                    appliedCredentialVault = credentials
                    appliedCredentialRevision = credentialsRevision
                    appliedRuntimeRevision = UUID()
                    recordSupportEvent(systemProxyWasEnabled ? .policyUpdated : .proxyStarted)
                    notice = managesSystemProxy ? "已应用 \(scene.name)" : "本地服务已应用 \(scene.name)；尚未接管浏览器或系统网络。"
                    if !Task.isCancelled, !shutdownInProgress,
                       configurationRevision == revision, credentialRevision == credentialsRevision {
                        // A node change must resolve its verification before deciding on rollback.
                        beginNetworkVerification(automaticallyRetry: systemProxyEnabled && selectionRollback == nil)
                    } else {
                        invalidateNetworkVerification(message: "本地服务已应用，但配置已变化或操作已取消；尚未验证互联网链路。")
                    }
                    if let selectionRollback, let previousConnection {
                        let verification = networkVerificationTask
                        await verification?.value
                        if networkAccess.phase != .verifiedLocal || configurationRevision != revision ||
                            credentialRevision != credentialsRevision || Task.isCancelled || shutdownInProgress {
                            _ = await restoreConnectionAfterFailedSelection(previousConnection, request: selectionRollback, driver: driver)
                            startApplicationTrafficBridge()
                            completion?(false)
                            await refreshManagedStatus()
                            return
                        }
                    }
                } else {
                    recordSupportEvent(.configurationFailed, engineError: result.engineError)
                    invalidateNetworkVerification()
                    networkAccess.phase = .failed
                    networkAccess.message = "代理配置更新失败，请检查连接状态。"
                    if result.rollbackFailed {
                        errorMessage = "未能更新代理连接，之前的连接状态也未能确认。请重新连接。"
                    } else if let engineError = result.engineError {
                        errorMessage = engineError.localizedDescription
                    } else {
                        errorMessage = "无法应用当前配置。请检查节点、分流规则或 DNS 后重试。"
                    }
                    notice = "代理配置更新失败"
                }
                if !result.success, let selectionRollback {
                    restoreDefaultProxyAfterFailedApply(previous: selectionRollback.previousSelection, expectedCandidate: selectionRollback.expectedCandidate,
                                                       expectedSelectionRevision: selectionRollback.expectedSelectionRevision)
                }
                if runtimeStatus?.state == .running { startApplicationTrafficBridge() }
                completion?(result.success)
                await refreshManagedStatus()
            } catch {
                invalidateNetworkVerification()
                if !(error is CancellationError) {
                    recordSupportEvent(.configurationFailed, engineError: error as? EngineRuntimeError)
                    networkAccess.phase = .failed
                    networkAccess.message = automaticUpdate ? "代理配置更新失败，请查看错误提示。" : "代理启动失败，请检查配置和本地运行状态。"
                    errorMessage = error is POSIXError ? "无法分配可用的本地端口，请重试。" : error.localizedDescription
                }
                if let selectionRollback {
                    restoreDefaultProxyAfterFailedApply(previous: selectionRollback.previousSelection, expectedCandidate: selectionRollback.expectedCandidate,
                                                       expectedSelectionRevision: selectionRollback.expectedSelectionRevision)
                }
                completion?(false)
            }
        }
    }

    func ensureSystemCaptureDriver() throws -> SystemCaptureDriver {
        if let systemCaptureDriver { return systemCaptureDriver }
        let manifest = try AppSystemServiceManifest.load()
        let driver = try SystemCaptureDriver.production(expectedServiceCodeHashes: manifest.helperCodeHashes)
        systemCaptureDriver = driver
        return driver
    }

    func updateSystemCapturePresentation(message: String? = nil) {
        let phase: NetworkAccessPhase
        switch systemCaptureStatus.phase {
        case .setupRequired: phase = .systemSetupRequired
        case .idle: phase = .inactive
        case .acquiringLease, .applyingPolicy: phase = .preparingSystem
        case .readyUnverified: phase = systemCaptureStatus.dataPlaneAvailable ? .systemReadyUnverified : .failed
        case .verifying: phase = .verifyingSystem
        case .verified:
            phase = systemVerifiedRevision == configurationRevision && appliedCredentialRevision == credentialRevision ? .verifiedSystem : .systemReadyUnverified
        case .protectedDisconnected: phase = .protectedDisconnected
        case .unlocking: phase = .unlockingNetwork
        case .failed: phase = .failed
        }
        let fallback: String?
        if phase == .inactive { fallback = "点击连接以启动系统隧道。" }
        else if phase == .failed { fallback = "系统隧道未连接。请查看连接错误后重试。" }
        else { fallback = nil }
        networkAccess = NetworkAccessPresentation(phase: phase, profileID: systemCaptureStatus.profileID ?? appliedProfile?.id,
                                                   proxyID: appliedProfile?.defaultAction == .proxy ? appliedProfile?.defaultProxyID : nil,
                                                   verifiedAt: phase == .verifiedSystem ? systemCaptureStatus.verifiedAt : nil,
                                                   message: systemCaptureStatus.admissionMessage ?? message ?? fallback, systemAccess: true)
    }

    func refreshSystemCaptureStatus() async {
        guard let driver = systemCaptureDriver else { return }
        systemCaptureStatus = await driver.refreshAfterTransportFailure()
        if systemCaptureStatus.phase != .verified { systemVerifiedRevision = nil }
        updateSystemCapturePresentation()
        await refreshTraffic() // Typed, lease-bound IPC only; the private controller remains inaccessible.
    }

    func beginSystemVerification(driver: SystemCaptureDriver) {
        guard !shutdownInProgress, !isSampleWorkspace, let scene = appliedProfile,
              let generation = systemCaptureStatus.generationID else { return }
        invalidateNetworkVerification()
        let token = UUID(), revision = configurationRevision, credentialsRevision = credentialRevision
        let proxies = appliedProxies
        networkVerificationGeneration = token
        let predecessors = Array(networkVerificationTasks.values)
        networkAccess = NetworkAccessPresentation(phase: .systemReadyUnverified, profileID: scene.id,
                                                   proxyID: scene.defaultAction == .proxy ? scene.defaultProxyID : nil, systemAccess: true)
        let task = Task { [weak self] in
            guard let self else { return }
            defer {
                networkVerificationTasks[token] = nil
                if networkVerificationGeneration == token || networkVerificationTasks.isEmpty { networkVerificationTask = nil }
            }
            for predecessor in predecessors { await predecessor.value }
            @MainActor func current() -> Bool {
                !shutdownInProgress && usesSystemTunnel && networkVerificationGeneration == token &&
                configurationRevision == revision && credentialRevision == credentialsRevision &&
                appliedProfile == scene && appliedProxies == proxies && systemCaptureStatus.generationID == generation
            }
            guard current() else { return }
            do {
                try Task.checkCancellation()
                networkAccess.phase = .verifyingSystem
                let status = try await driver.verifyCurrentRoute()
                try Task.checkCancellation()
                guard current(), status.generationID == generation, status.phase == .verified,
                      status.dataPlaneAvailable, status.verifiedAt != nil else { return }
                systemCaptureStatus = status
                systemVerifiedRevision = revision
                updateSystemCapturePresentation()
            } catch {
                guard current() else { return }
                systemCaptureStatus = await driver.status()
                systemVerifiedRevision = nil
                updateSystemCapturePresentation(message: error is CancellationError ? "普通请求验证已取消；系统保护没有自动解除。" : "普通请求与系统回执未取得完整验证。已保留系统服务与保护状态，请检查后重试；不显示系统已连接。")
            }
        }
        networkVerificationTasks[token] = task
        networkVerificationTask = task
    }

    func applySystemProfile(_ scene: NetworkProfile, selectionRollback: NetworkSelectionRollbackRequest?,
                            completion: ((Bool) -> Void)? = nil) {
        guard !connectionActionBusy, !isSampleWorkspace, !isReadOnly, usesSystemTunnel else { completion?(false); return }
        guard managedDriver == nil || runtimeStatus?.state == .stopped else {
            errorMessage = "请先停止本地服务，再明确切换到系统接入。"; completion?(false); return
        }
        runtimeOperation = true
        let selected = referencedProxies(in: scene), settings = configuration.preferences.systemAccess
        let revision = configurationRevision, credentialsRevision = credentialRevision
        invalidateNetworkVerification()
        networkAccess = NetworkAccessPresentation(phase: .preparingSystem, profileID: scene.id, systemAccess: true)
        runtimeTask = Task {
            defer { runtimeOperation = false; runtimeTask = nil }
            var previous: NetworkSystemAppliedSnapshot?
            do {
                guard await cancelAndAwaitConnectionChecks() else { throw SystemCaptureError.cleanupUnconfirmed }
                try Task.checkCancellation()
                guard revision == configurationRevision, credentialsRevision == credentialRevision else { throw CancellationError() }
                let driver = try ensureSystemCaptureDriver()
                if selectionRollback != nil, let appliedProfile, let oldSettings = appliedSystemAccess {
                    previous = NetworkSystemAppliedSnapshot(runtime: try await driver.snapshot(), profile: appliedProfile,
                                                            proxies: appliedProxies, credentials: appliedCredentialVault,
                                                            credentialRevision: appliedCredentialRevision, settings: oldSettings)
                }
                let credentials = try captureAppliedCredentials(proxies: selected)
                var secrets: [String: String] = [:]
                for reference in Set(selected.flatMap(\.secretReferences)) {
                    guard let value = try credentials.password(for: reference) else { throw WorkspaceOperationError("节点凭据缺失，未提交系统策略。") }
                    secrets[reference] = value
                }
                let submission = try SystemPolicySubmission(profile: scene, proxies: selected, ephemeralCredentials: secrets, systemAccess: settings)
                try Task.checkCancellation()
                guard revision == configurationRevision, credentialsRevision == credentialRevision, usesSystemTunnel else { throw CancellationError() }
                systemCaptureCleanupNeeded = true
                systemProtectedProxyIDs.formUnion(selected.map(\.id))
                systemCaptureStatus = try await driver.applyPolicy(submission)
                appliedProfile = scene; appliedProxies = selected; appliedListeners = nil
                appliedCredentialVault = credentials; appliedCredentialRevision = credentialsRevision
                appliedSystemAccess = settings; appliedRuntimeRevision = UUID()
                clearTraffic()
                if !Task.isCancelled, !shutdownInProgress, revision == configurationRevision, credentialsRevision == credentialRevision {
                    beginSystemVerification(driver: driver)
                    await networkVerificationTask?.value
                } else { updateSystemCapturePresentation(message: "系统代次已应用，但操作已取消或编辑已变化；尚未取得本次普通请求验证。") }
                if networkAccess.phase != .verifiedSystem, let previous, let selectionRollback {
                    _ = await restoreSystemSelection(previous, request: selectionRollback, driver: driver)
                    completion?(false)
                } else { completion?(networkAccess.phase == .verifiedSystem) }
                if hasSystemCaptureSession { startSystemStatusMonitor() }
            } catch {
                if let driver = systemCaptureDriver {
                    systemCaptureStatus = await driver.status()
                    if let previous, let selectionRollback {
                        _ = await restoreSystemSelection(previous, request: selectionRollback, driver: driver)
                    } else {
                        updateSystemCapturePresentation()
                    }
                    systemCaptureCleanupNeeded = systemCaptureStatus.hasLease || systemCaptureStatus.phase == .applyingPolicy
                } else {
                    systemCaptureStatus = SystemCaptureStatus()
                    updateSystemCapturePresentation()
                    systemSetupMessage = "此构建缺少可用的受信任系统服务。请使用配套安装包并完成管理员设置。"
                }
                if let selectionRollback, previous == nil {
                    restoreDefaultProxyAfterFailedApply(previous: selectionRollback.previousSelection, expectedCandidate: selectionRollback.expectedCandidate,
                                                       expectedSelectionRevision: selectionRollback.expectedSelectionRevision)
                }
                if !(error is CancellationError) { errorMessage = systemCaptureStatus.admissionMessage ?? error.localizedDescription }
                completion?(false)
                startSystemStatusMonitor()
            }
        }
    }

    @discardableResult
    func restoreSystemSelection(_ previous: NetworkSystemAppliedSnapshot, request: NetworkSelectionRollbackRequest, driver: SystemCaptureDriver) async -> Bool {
        invalidateNetworkVerification()
        do {
            systemCaptureStatus = try await Task.detached { try await driver.restore(previous.runtime) }.value
            appliedProfile = previous.profile; appliedProxies = previous.proxies; appliedListeners = nil
            appliedCredentialVault = previous.credentials; appliedCredentialRevision = previous.credentialRevision
            appliedSystemAccess = previous.settings; appliedRuntimeRevision = UUID(); systemVerifiedRevision = nil
            restoreDefaultProxyAfterFailedApply(previous: request.previousSelection, expectedCandidate: request.expectedCandidate,
                                               expectedSelectionRevision: request.expectedSelectionRevision)
            updateSystemCapturePresentation(message: "新节点未取得完整系统链路验证，已恢复原受控代次；原出口尚未重新验证。网络保护未解除。")
            return true
        } catch {
            systemCaptureStatus = await driver.status(); systemCaptureStatus.phase = .failed; systemVerifiedRevision = nil
            updateSystemCapturePresentation(message: "系统节点验证失败，且原受控代次恢复未确认。未宣称完整回滚；请保留保护并检查系统服务。")
            errorMessage = "系统代次恢复未确认。"
            return false
        }
    }

    private func startSystemStatusMonitor() {
        guard runtimeMonitor == nil else { return }
        runtimeMonitor = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if !runtimeOperation { await refreshSystemCaptureStatus() }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    func disconnectSystemCaptureKeepingProtection() async throws {
        guard let driver = systemCaptureDriver else {
            guard !hasSystemCaptureSession else { throw SystemCaptureError.cleanupUnconfirmed }
            return
        }
        systemCaptureStatus = try await Task.detached { try await driver.disconnectKeepingProtection() }.value
        systemCaptureCleanupNeeded = false; systemVerifiedRevision = nil
        runtimeMonitor?.cancel(); runtimeMonitor = nil
        clearTraffic()
        updateSystemCapturePresentation()
        notice = systemCaptureStatus.protectionArmed ? "管理连接已断开；网络保护没有解除。" : "系统管理连接已断开。"
    }

    func stopSystemCaptureKeepingProtection() {
        guard !connectionActionBusy else { return }
        runtimeOperation = true
        runtimeTask = Task {
            defer { runtimeOperation = false; runtimeTask = nil }
            do {
                guard await cancelAndAwaitConnectionChecks() else { throw SystemCaptureError.cleanupUnconfirmed }
                if let commit = bulkCommitTask { _ = try? await commit.value }
                try await disconnectSystemCaptureKeepingProtection()
            } catch { errorMessage = "系统管理断开未确认；保护没有自动解除，请重试。" }
        }
    }

    func completeSystemAccessSetup() {
        guard !connectionActionBusy, !isReadOnly, !isSampleWorkspace, !hasActiveRuntime else { return }
        runtimeOperation = true
        runtimeTask = Task {
            defer { runtimeOperation = false; runtimeTask = nil }
            do {
                let driver = try ensureSystemCaptureDriver()
                let status = try await driver.inspectService()
                try Task.checkCancellation()
                guard !shutdownInProgress else { return }
                var candidate = configuration
                candidate.preferences.systemAccess = SystemAccessSettings(mtu: configuration.preferences.systemAccess.mtu)
                guard commitChanges(candidate) else { throw WorkspaceOperationError("系统接入意向未保存。") }
                systemCaptureStatus = status
                systemSetupMessage = "系统服务身份与支持的操作已核对。尚未自动启动隧道；点击连接后才申请管理租约与验证普通请求。"
                updateSystemCapturePresentation()
            } catch {
                systemSetupMessage = "系统服务检查未通过。请先安装配套服务；缺少校验清单、身份不匹配或功能不可用时不会显示已启用。"
                networkAccess = NetworkAccessPresentation(phase: .systemSetupRequired, systemAccess: true)
            }
        }
    }

    func updateSystemAccessMTU(_ mtu: Int) {
        guard !connectionActionBusy, !hasSystemCaptureSession, !isReadOnly, (1280...1500).contains(mtu) else { return }
        var candidate = configuration
        candidate.preferences.systemAccess.mtu = mtu
        _ = commitChanges(candidate)
    }

    func useLegacyLocalProxyMode() {
        guard !connectionActionBusy, !hasActiveRuntime, !hasSystemCaptureSession, !systemProtectionNeedsUnlock, !isReadOnly else { return }
        var candidate = configuration
        candidate.preferences.systemAccess = .legacyLocal
        guard commitChanges(candidate) else { return }
        appliedSystemAccess = nil; systemCaptureStatus = SystemCaptureStatus(); systemVerifiedRevision = nil
        networkAccess = NetworkAccessPresentation()
        systemSetupMessage = "已明确选择本地代理模式；该模式不提供系统接管或网络锁。"
    }

    func chooseSystemServiceInstaller() {
        guard !connectionActionBusy, !isReadOnly, !isSampleWorkspace else { return }
        guard (try? AppSystemServiceManifest.load()) != nil else {
            systemSetupMessage = "此开发构建未包含受信任服务校验清单。请使用完整发行包及同一版本的 Veyra-SystemAccess.pkg；本应用没有自动安装任何服务。"; return
        }
        let panel = NSOpenPanel()
        panel.title = "选择同一发行包的 Veyra-SystemAccess.pkg"
        panel.message = "安装包位于发行磁盘映像中，与 App 并列。选择后仅打开系统安装器；仍需你确认安装和管理员授权。"
        panel.allowsMultipleSelection = false; panel.canChooseDirectories = false
        if let type = UTType(filenameExtension: "pkg") { panel.allowedContentTypes = [type] }
        guard panel.runModal() == .OK, let url = panel.url, url.lastPathComponent == "Veyra-SystemAccess.pkg",
              let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]), values.isRegularFile == true, values.isSymbolicLink != true else { return }
        let alert = NSAlert()
        alert.messageText = "打开配套系统安装器？"
        alert.informativeText = "仅在信任该发行包来源时继续。安装不会由 App 静默执行，系统安装器仍会要求你的确认和管理员授权。\n\(url.lastPathComponent)"
        alert.addButton(withTitle: "打开安装器"); alert.addButton(withTitle: "取消")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        if !NSWorkspace.shared.open(url) { systemSetupMessage = "无法打开安装器，请从发行磁盘映像中手动打开配套安装包。" }
    }

    func requestUnlockNetworkProtection() {
        guard !connectionActionBusy, !isReadOnly, !isSampleWorkspace,
              hasSystemCaptureSession || systemProtectionNeedsUnlock else { return }
        runtimeOperation = true
        runtimeTask = Task {
            defer { runtimeOperation = false; runtimeTask = nil }
            do {
                guard await cancelAndAwaitConnectionChecks() else { throw SystemCaptureError.cleanupUnconfirmed }
                if let commit = bulkCommitTask { _ = try? await commit.value }
                let driver = try ensureSystemCaptureDriver()
                let grant = try SystemCaptureAdministratorGrant.requestFromExplicitUserAction()
                networkAccess = NetworkAccessPresentation(phase: .unlockingNetwork, systemAccess: true)
                systemCaptureStatus = try await driver.unlockNetwork(authorization: grant.authorization)
                withExtendedLifetime(grant) {}
                systemCaptureCleanupNeeded = false; systemVerifiedRevision = nil; systemProtectedProxyIDs.removeAll()
                appliedProfile = nil; appliedProxies = []; appliedListeners = nil; appliedCredentialVault = nil; appliedSystemAccess = nil
                appliedRuntimeRevision = UUID()
                runtimeMonitor?.cancel(); runtimeMonitor = nil
                updateSystemCapturePresentation(message: "已断开，已恢复连接前的网络。")
            } catch { errorMessage = "断开后未能确认网络恢复。\(error.localizedDescription)" }
        }
    }

    func runIsolatedSwitch() { startOrApply() }
    func setExecutionMode(_ mode: ExecutionMode) { executionMode = mode }
    func cancelRuntimeOperation() {
        let canceledSystemOperation = runtimeOperation && usesSystemTunnel
        runtimeTask?.cancel()
        guard connectionCancellationTask == nil else { return }
        notice = "正在取消并等待安全清理…"
        connectionCancellationTask = Task {
            let operation = runtimeTask
            await cancelAndAwaitConnectionChecks(message: "验证已取消；未取得互联网连通性证据。")
            if let operation { await operation.value }
            if let commit = bulkCommitTask { _ = try? await commit.value }
            if canceledSystemOperation, hasSystemCaptureSession {
                do { try await disconnectSystemCaptureKeepingProtection() }
                catch { errorMessage = "操作已取消，网络恢复尚未确认。" }
            }
            connectionCancellationTask = nil
        }
    }

    func stopManagedRuntime() {
        if hasSystemCaptureSession || systemProtectionNeedsUnlock { requestUnlockNetworkProtection(); return }
        guard !runtimeOperation else { return }
        runtimeOperation = true
        runtimeTask = Task {
            defer { runtimeOperation = false; runtimeTask = nil }
            do {
                guard await cancelAndAwaitConnectionChecks() else { throw WorkspaceOperationError("临时验证服务停止未确认，尚未停止主服务。") }
                if let commit = bulkCommitTask { _ = try? await commit.value }
                try await stopSystemProxy()
                try await managedDriver?.stop()
                await managedCoordinator?.invalidateActiveProfile(reason: "用户停止本地服务。")
                appliedProfile = nil
                appliedProxies = []
                appliedListeners = nil
                preferredListenersAtApply = nil
                appliedCredentialVault = nil
                appliedRuntimeRevision = UUID()
                networkAccess = NetworkAccessPresentation()
                clearTraffic()
                await refreshManagedStatus()
                notice = "本地服务已停止"
                recordSupportEvent(.proxyStopped)
                automationStatusText = configuration.preferences.automationEnabled ? "自动切换待命；不会自动启动已停止的服务" : "自动切换已关闭"
            } catch { errorMessage = error.localizedDescription; await refreshManagedStatus() }
        }
    }

    func revalidateManagedRuntime() {
        if usesSystemTunnel, let driver = systemCaptureDriver { beginSystemVerification(driver: driver); return }
        guard !runtimeOperation, let driver = managedDriver else { return }
        runtimeOperation = true
        runtimeTask = Task {
            defer { runtimeOperation = false }
            do { try await driver.revalidate(); notice = "本地代理与 DNS 检查通过" }
            catch { errorMessage = error.localizedDescription }
            await refreshManagedStatus()
        }
    }

    func refreshManagedStatus() async {
        if hasSystemCaptureSession || appliedSystemAccess?.mode == .systemTunnel {
            await refreshSystemCaptureStatus(); return
        }
        guard let driver = managedDriver else { return }
        let previous = runtimeStatus?.state
        let status = await driver.status()
        runtimeStatus = status
        if managesSystemProxy, systemProxyEnabled, !runtimeOperation {
            if status.state == .stopped || status.state == .failed { try? await stopSystemProxy() }
            if systemProxyEnabled, !systemProxyConnection.active {
                systemProxyEnabled = false
                invalidateNetworkVerification()
            }
        }
        if status.state != .running, networkAccess.phase != .inactive, networkAccess.phase != .preparing {
            invalidateNetworkVerification()
            if [.failed, .unknown].contains(status.state) {
                networkAccess.phase = .failed
                networkAccess.message = "本地服务状态未通过检查；此前的互联网验证已作废。请先检查本地服务。"
            }
        }
        if !runtimeOperation, previous != status.state, [.failed, .unknown].contains(status.state) {
            await managedCoordinator?.invalidateActiveProfile(reason: status.message)
            notice = "连接状态发生变化，请检查。"
        }
        await refreshTraffic()
    }

    func refreshTraffic() async {
        guard !trafficRefreshInFlight, !runtimeOperation, !shutdownInProgress else { return }
        if usesSystemTraffic { await refreshSystemTraffic(); return }
        guard runtimeStatus?.state == .running,
              configuration.preferences.connectionMonitoringEnabled,
              let driver = managedDriver else { clearTraffic(); return }
        trafficRefreshInFlight = true
        defer { trafficRefreshInFlight = false }
        let generation = runtimeStatus?.generationID
        // Do not retain a previous generation while a new service is taking its first sample.
        if !trafficHistory.samples.isEmpty, trafficHistory.generationID != generation { clearTraffic() }
        do {
            let snapshot = try await driver.trafficSnapshot()
            guard !runtimeOperation, !shutdownInProgress, managedDriver === driver,
                  runtimeStatus?.state == .running,
                  configuration.preferences.connectionMonitoringEnabled,
                  runtimeStatus?.generationID == generation else { return }
            guard trafficHistory.record(snapshot, generationID: generation) else { return }
            trafficUpText = snapshot.upBytesPerSecond.map(Self.rateText) ?? "—"
            trafficDownText = snapshot.downBytesPerSecond.map(Self.rateText) ?? "—"
            let total = snapshot.uploadTotal.addingReportingOverflow(snapshot.downloadTotal)
            trafficTotalText = Self.byteText(total.overflow ? .max : total.partialValue)
            activeConnectionCount = snapshot.connections.count
        } catch {
            // Keep the last sample for context, with unknown freshness. Never expose control errors.
            guard !runtimeOperation, !shutdownInProgress, managedDriver === driver,
                  runtimeStatus?.state == .running,
                  configuration.preferences.connectionMonitoringEnabled,
                  runtimeStatus?.generationID == generation else { return }
            trafficHistory.markUnavailable()
            trafficUpText = "—"
            trafficDownText = "—"
            activeConnectionCount = nil
        }
    }

    private func refreshSystemTraffic() async {
        guard !isSampleWorkspace, configuration.preferences.connectionMonitoringEnabled,
              hasSystemCaptureSession, let driver = systemCaptureDriver,
              let epoch = systemCaptureStatus.serviceInstanceID, let lease = systemCaptureStatus.leaseID,
              let generation = systemCaptureStatus.generationID else { clearTraffic(); return }
        trafficRefreshInFlight = true
        defer { trafficRefreshInFlight = false }
        let appliedRevision = appliedRuntimeRevision
        if !trafficHistory.samples.isEmpty, trafficHistory.generationID != generation { clearTraffic() }
        @MainActor func current() -> Bool {
            !runtimeOperation && !shutdownInProgress && usesSystemTraffic && systemCaptureDriver === driver &&
            configuration.preferences.connectionMonitoringEnabled && appliedRuntimeRevision == appliedRevision &&
            systemCaptureStatus.serviceInstanceID == epoch && systemCaptureStatus.leaseID == lease &&
            systemCaptureStatus.generationID == generation
        }
        do {
            let snapshot = try await driver.trafficSnapshot()
            let status = await driver.status()
            guard current(), status.serviceInstanceID == epoch, status.leaseID == lease,
                  status.generationID == generation else { return }
            guard trafficHistory.record(snapshot, generationID: generation) else { return }
            trafficUpText = snapshot.upBytesPerSecond.map(Self.rateText) ?? "—"
            trafficDownText = snapshot.downBytesPerSecond.map(Self.rateText) ?? "—"
            let total = snapshot.uploadTotal.addingReportingOverflow(snapshot.downloadTotal)
            trafficTotalText = Self.byteText(total.overflow ? .max : total.partialValue)
            activeConnectionCount = Int(exactly: snapshot.totalConnectionCount ?? UInt64(snapshot.connections.count))
        } catch {
            guard current() else { return }
            // A typed unsupported/read failure is monitoring-only. Preserve last evidence, counters,
            // root protection and core lifecycle; display unknown rather than fabricated zero statistics.
            trafficHistory.markUnavailable()
            trafficUpText = "—"; trafficDownText = "—"; activeConnectionCount = nil
        }
    }

    func clearTraffic() {
        trafficHistory.reset()
        trafficUpText = "—"
        trafficDownText = "—"
        trafficTotalText = "—"
        activeConnectionCount = nil
    }

    static func byteText(_ count: UInt64) -> String {
        if count == 0 { return "0 B" }
        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        formatter.allowsNonnumericFormatting = false
        return formatter.string(fromByteCount: Int64(min(count, UInt64(Int64.max))))
    }
    static func rateText(_ count: Double) -> String {
        guard count.isFinite, count >= 0 else { return "—" }
        return byteText(UInt64(min(count, Double(Int64.max)))) + "/s"
    }

    func testProxy(_ proxy: ProxyEndpoint) async {
        guard !usesSystemTunnel, !hasSystemCaptureSession, !systemProtectionNeedsUnlock else {
            notice = "系统模式通过连接操作验证普通请求；不会回退到本地节点测试驱动。"; return
        }
        guard !shutdownInProgress, !runtimeOperation, connectionCancellationTask == nil, !networkAccess.isVerifying else { return }
        guard nodeTestTasks[proxy.id] == nil else { return }
        guard nodeTestTasks.count < 2 else { notice = "一次最多同时测试两个出口。"; return }
        let task = Task { await performProxyTest(proxy) }
        nodeTestTasks[proxy.id] = task
        await task.value
        nodeTestTasks[proxy.id] = nil
    }

    private func performProxyTest(_ proxy: ProxyEndpoint) async {
        guard !isSampleWorkspace, !isReadOnly else { notice = "示例工作区不会向外部发送测试请求。"; return }
        guard nodeTests[proxy.id]?.testing != true else { return }
        nodeTests[proxy.id] = NodeTestPresentation(testing: true, testedProxy: proxy)
        let revision = configurationRevision
        let credentialsRevision = credentialRevision
        let targets = [URL(string: "https://www.gstatic.com/generate_204")!,
                       URL(string: "https://cp.cloudflare.com/generate_204")!]
        do {
            let result: NodeLatencyMeasurement
            if let driver = managedDriver, appliedListeners?.controllerPort != nil, canReuseRunningProxy(proxy) {
                result = try await NodeProbeService.measure(using: driver, proxyID: proxy.id, targets: targets, expectedStatus: 204)
            } else {
                let rootDNS = (appliedProfile ?? profile)?.dnsPolicies.first { $0.domains.contains(".") }
                    ?? DNSPolicy(name: "测速 DNS", domains: ["."], mode: .publicOnly)
                let base = configurationStore.url.deletingLastPathComponent().appendingPathComponent("NodeChecks", isDirectory: true)
                result = try await NodeProbeService.run(proxy: proxy, rootDNS: rootDNS, vault: credentialVault,
                                                        root: base, targets: targets, expectedStatus: 204)
            }
            guard configurationRevision == revision, credentialRevision == credentialsRevision,
                  configuration.proxies.first(where: { $0.id == proxy.id }) == proxy else { return }
            try Task.checkCancellation()
            nodeTests[proxy.id] = NodeTestPresentation(testing: false, milliseconds: result.milliseconds,
                                                      testedProxy: proxy, probeHost: result.target.host)
        } catch {
            guard configurationRevision == revision, credentialRevision == credentialsRevision,
                  configuration.proxies.first(where: { $0.id == proxy.id }) == proxy else { return }
            let message: String
            switch error {
            case is CancellationError: message = "已取消"
            case EngineRuntimeError.proxyProbeTimedOut: message = "测速超时"
            case EngineRuntimeError.proxyProbeUnsuccessful: message = "未取得测速响应"
            case RuntimePreparationError.credentialsUnavailable, RuntimePreparationError.incompleteAuthentication:
                message = "节点凭据不可用"
            default: message = "暂无法测速"
            }
            nodeTests[proxy.id] = NodeTestPresentation(testing: false, message: message, testedProxy: proxy)
        }
    }

    func startServicesIfAuthorized() {
        guard !servicesStarted, !isSampleWorkspace, !isReadOnly else { return }
        servicesStarted = true
        updateObservation()
        if managesSystemProxy, !startedReleaseCheck, let updater = ReleaseUpdater.configured {
            startedReleaseCheck = true
            Task { await checkForReleaseUpdate(using: updater, inBackground: true) }
        }
        subscriptionMonitor = Task { [weak self] in
            while !Task.isCancelled {
                if let store = self {
                    if !store.importBusy, !store.isSampleWorkspace, !store.isReadOnly {
                        let now = Date()
                        let due = store.configuration.subscriptions.filter { $0.autoRefresh && $0.urlReference != nil && now.timeIntervalSince($0.updatedAt ?? .distantPast) >= max(300, $0.refreshInterval) }
                        for source in due { _ = await store.refreshSubscription(source) }
                    }
                } else { return }
                do { try await Task.sleep(for: .seconds(30)) } catch { return }
            }
        }
    }

    func updateObservation() {
        factsMonitor.stop()
        automationDebounce?.cancel()
        guard !isSampleWorkspace, !isReadOnly, configuration.preferences.automationEnabled else {
            networkFacts = NetworkFacts()
            lastAutomationSupportState = nil
            automationStatusText = "自动切换已关闭"
            return
        }
        factsMonitor.onChange = { [weak self] facts in
            guard let self else { return }
            self.networkFacts = facts
            self.automationDebounce?.cancel()
            self.automationDebounce = Task { [weak self] in
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                self?.evaluateAutomation()
            }
        }
        factsMonitor.start(rules: configuration.automations)
        evaluateAutomation()
    }

    func requestWiFiPermission(automatically: Bool = false) {
        guard !isSampleWorkspace, !isReadOnly else { return }
        guard !automatically || NSApplication.shared.isActive else { return }
        factsMonitor.requestWiFiPermission(automatically: automatically)
    }

    @discardableResult
    func refreshWiFiInAutomation() -> WiFiObservation {
        guard !isSampleWorkspace, !isReadOnly else { return wifiObservation }
        return factsMonitor.readWiFiForEditor()
    }

    func refreshWiFiAfterActivation() {
        guard !isSampleWorkspace, !isReadOnly else { return }
        factsMonitor.refreshIfInitialized()
    }

    func evaluateAutomation() {
        guard configuration.preferences.automationEnabled else { automationStatusText = "自动切换已关闭"; return }
        if let locked = configuration.preferences.manualProfileLockID {
            automationStatusText = "已锁定：\(configuration.profiles.first { $0.id == locked }?.name ?? "指定场景")"
            return
        }
        let selection = AutomationMatcher.select(rules: configuration.automations, profiles: configuration.profiles, facts: networkFacts)
        if selection.state != lastAutomationSupportState {
            recordSupportEvent(.automationEvaluation, automation: selection.state)
            lastAutomationSupportState = selection.state
        }
        automationStatusText = selection.reason
        guard !isSampleWorkspace, !isReadOnly, !connectionActionBusy, hasActiveRuntime,
              selection.state == .selected, let id = selection.profileID,
              id != (appliedProfile?.id ?? runtimeStatus?.profileID), let scene = configuration.profiles.first(where: { $0.id == id }) else { return }
        recordSupportEvent(.automationSwitch, automation: selection.state)
        applyRuntimeProfile(scene, authorization: .automation(selection))
    }

    func shutdownManagedRuntime() async -> Bool {
        shutdownInProgress = true
        automaticApplyTask?.cancel()
        factsMonitor.stop()
        automationDebounce?.cancel()
        subscriptionMonitor?.cancel()
        runtimeMonitor?.cancel()
        runtimeTask?.cancel()
        pendingFetchTask?.cancel()
        invalidateNetworkVerification()
        nodeTestTasks.values.forEach { $0.cancel() }
        if let runtimeTask { await runtimeTask.value }
        let connectionCleanupConfirmed = await cancelAndAwaitConnectionChecks()
        if let cancellation = connectionCancellationTask { await cancellation.value }
        if let commit = bulkCommitTask { _ = try? await commit.value }
        guard connectionCleanupConfirmed else { shutdownInProgress = false; return false }
        if hasSystemCaptureSession {
            do { try await disconnectSystemCaptureKeepingProtection(); return true }
            catch { shutdownInProgress = false; errorMessage = "退出前未能确认原网络恢复。"; return false }
        }
        do {
            try await stopSystemProxy()
            try await managedDriver?.stop()
            appliedProfile = nil
            appliedProxies = []
            appliedListeners = nil
            preferredListenersAtApply = nil
            appliedCredentialVault = nil
            appliedRuntimeRevision = UUID()
            networkAccess = NetworkAccessPresentation()
            nodeTestTasks.removeAll()
            clearTraffic()
            await refreshManagedStatus()
            return true
        } catch {
            shutdownInProgress = false
            errorMessage = "停止状态未确认，请检查本地服务。"
            return false
        }
    }

    func runSwitch() {
        guard let profile, !switching, !runtimeOperation else { return }
        switching = true
        let proxies = configuration.proxies
        let context = networkContext
        Task {
            await simulation.setHealthCheckFailure(simulateFailure)
            let result = await coordinator.switchProfile(to: profile, proxies: proxies, context: context)
            activeProfileID = result.activeProfileID
            switchEvents = result.events
            notice = result.message
            switching = false
        }
    }

    func testRequest(_ request: RequestContext) {
        guard let definition = profile else { return }
        let profile = runtimeProfile(definition)
        let decision = PolicyMatcher.evaluate(request: request, profile: profile)
        let dns = profile.dnsPolicies.first { $0.id == decision.dnsPolicyID }
        diagnostics.insert(DiagnosticEntry(request: request, decision: decision, dnsName: dns?.name ?? "默认解析", resolvers: dns.map { $0.mode == .publicOnly ? $0.publicResolvers : $0.internalResolvers } ?? [], proxyName: proxyName(decision.proxyID)), at: 0)
        if diagnostics.count > 100 { diagnostics.removeLast() }
    }
}

private struct AppSystemServiceManifest: Decodable {
    let schemaVersion: Int
    let helperCodeHashes: [Data]
    let engineDigests: [String: String]

    static func load() throws -> AppSystemServiceManifest {
        guard let url = Bundle.main.url(forResource: "SystemServiceManifest", withExtension: "json"),
              let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, (1...16_384).contains(size) else {
            throw SystemCaptureError.setupRequired
        }
        let manifest = try JSONDecoder().decode(Self.self, from: Data(contentsOf: url))
        guard manifest.schemaVersion == 1, (1...8).contains(manifest.helperCodeHashes.count),
              Set(manifest.helperCodeHashes).count == manifest.helperCodeHashes.count,
              manifest.helperCodeHashes.allSatisfy({ $0.count == 20 || $0.count == 32 }),
              !manifest.engineDigests.isEmpty, manifest.engineDigests.count <= 8,
              manifest.engineDigests.values.allSatisfy({ $0.utf8.count == 64 && $0.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) }) else {
            throw SystemCaptureError.setupRequired
        }
        return manifest
    }
}

struct WorkspaceOperationError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
