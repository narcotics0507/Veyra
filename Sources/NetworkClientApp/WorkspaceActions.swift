import AppKit
import Foundation
import NetworkPolicy
import NetworkRuntime
import NetworkStorage
import UniformTypeIdentifiers

extension AppStore {
    @discardableResult
    func commitChanges(_ input: AppConfiguration, newSecrets: [String: String] = [:]) -> Bool {
        let candidate = workspaceWithDefaultProxy(input)
        guard !isReadOnly else { saveError = "当前是只读恢复状态，原配置没有改变。"; return false }
        guard !bulkCommitInFlight else { saveError = "正在保存其他更改，请稍后重试。"; return false }
        guard canCommitSystemBoundChanges(candidate) else { return false }
        if candidate == configuration, newSecrets.isEmpty {
            if saveError != nil { saveError = nil }
            return true
        }
        let errors = PolicyValidator.validate(configuration: candidate).filter { $0.severity == .error }
        guard errors.isEmpty else { saveError = errors.map(\.message).joined(separator: "\n"); return false }
        if isSampleWorkspace {
            configuration = candidate
            appearance = candidate.preferences.appearance
            for (key, value) in newSecrets { sampleSecrets[key] = value }
            configurationCredentialsDidChange(references: Set(newSecrets.keys))
            saveError = nil
            notice = "已更新示例，未写入真实配置或 Keychain。"
            return true
        }
        let removed = Array(secretReferences(in: configuration).subtracting(secretReferences(in: candidate)))
        do {
            let result = try repository.commit(candidate, newSecrets: newSecrets, removedSecretRefs: removed)
            configuration = candidate
            appearance = candidate.preferences.appearance
            configurationCredentialsDidChange(references: Set(newSecrets.keys))
            saveError = nil
            notice = result.cleanupWarnings.isEmpty ? "已保存" : "配置已保存；部分旧凭据清理待重试。"
            return true
        } catch {
            saveError = "未能保存。编辑内容已保留。\n\(error.localizedDescription)"
            return false
        }
    }

    func secretReferences(in config: AppConfiguration) -> Set<String> {
        Set(config.proxies.flatMap(\.secretReferences)).union(config.subscriptions.compactMap(\.urlReference))
    }

    @discardableResult
    func updateProfile(_ update: (inout NetworkProfile) -> Void) -> Bool {
        guard let index = configuration.profiles.firstIndex(where: { $0.id == configuration.selectedProfileID }) else {
            saveError = "请先创建一个场景。"; return false
        }
        var candidate = configuration
        update(&candidate.profiles[index])
        return commitChanges(candidate)
    }

    func selectProfile(_ id: UUID) {
        guard configuration.profiles.contains(where: { $0.id == id }), configuration.selectedProfileID != id else { return }
        var candidate = configuration
        candidate.selectedProfileID = id
        _ = commitChanges(candidate)
    }

    func newRule(kind: MatchKind = .domainSuffix) {
        guard profile != nil else { newProfile(); return }
        let match = RuleMatch(kind: kind, value: "")
        let placement = defaultRulePlacement(match, in: sortedRules)
        ruleToEdit = RoutingRule(name: "", priority: placement.priority ?? (placement.index + 1) * 10, match: match)
    }

    @discardableResult
    func saveRule(_ rule: RoutingRule, placeByDefault: Bool = false) -> Bool {
        let ordered = sortedRules
        return updateProfile { profile in
            if let index = profile.rules.firstIndex(where: { $0.id == rule.id }) {
                profile.rules[index] = rule
            } else if placeByDefault {
                let placement = defaultRulePlacement(rule.match, in: ordered)
                if let priority = placement.priority {
                    var placed = rule
                    placed.priority = priority
                    profile.rules.append(placed)
                } else {
                    var rules = ordered
                    rules.insert(rule, at: placement.index)
                    for index in rules.indices { rules[index].priority = (index + 1) * 10 }
                    profile.rules = rules
                }
            } else {
                profile.rules.append(rule)
            }
        }
    }

    private func defaultRulePlacement(_ match: RuleMatch, in ordered: [RoutingRule]) -> (index: Int, priority: Int?) {
        let index: Int
        if match.kind == .application {
            index = ordered.firstIndex { $0.match.kind != .application } ?? ordered.endIndex
        } else if match.isUnconditional {
            index = ordered.endIndex
        } else {
            index = ordered.firstIndex { $0.enabled && $0.match.isUnconditional } ?? ordered.endIndex
        }
        let before = index > 0 ? ordered[index - 1].priority : -1
        let after = index < ordered.endIndex ? ordered[index].priority : 1_000_001
        let priority = min(max(10, before + 10), after - 1)
        return (index, priority > before ? priority : nil)
    }

    @discardableResult
    func toggleRule(_ id: UUID, enabled: Bool) -> Bool {
        updateProfile { profile in
            if let index = profile.rules.firstIndex(where: { $0.id == id }) { profile.rules[index].enabled = enabled }
        }
    }

    @discardableResult
    func deleteRule(_ id: UUID) -> Bool { updateProfile { $0.rules.removeAll { $0.id == id } } }

    func moveRule(_ id: UUID, direction: Int) {
        let rules = sortedRules
        guard let index = rules.firstIndex(where: { $0.id == id }), rules.indices.contains(index + direction) else { return }
        _ = moveRule(id, relativeTo: rules[index + direction].id, after: direction > 0, in: profile?.id)
    }

    @discardableResult
    func moveRule(_ id: UUID, relativeTo anchor: UUID, after: Bool, in profileID: UUID?) -> Bool {
        var rules = sortedRules
        guard let profileID, profileID == profile?.id, id != anchor,
              let source = rules.firstIndex(where: { $0.id == id }),
              let destination = rules.firstIndex(where: { $0.id == anchor }) else { return false }
        let insertion = destination + (after ? 1 : 0) - (source < destination ? 1 : 0)
        guard insertion != source else { return true }
        let moved = rules.remove(at: source)
        rules.insert(moved, at: insertion)
        for index in rules.indices { rules[index].priority = (index + 1) * 10 }
        return updateProfile { $0.rules = rules }
    }

    @discardableResult
    func saveDNS(_ policy: DNSPolicy) -> Bool {
        updateProfile { profile in
            if let index = profile.dnsPolicies.firstIndex(where: { $0.id == policy.id }) { profile.dnsPolicies[index] = policy }
            else { profile.dnsPolicies.append(policy) }
        }
    }

    @discardableResult
    func deleteDNS(_ id: UUID) -> Bool {
        guard profile?.rules.contains(where: { $0.dnsPolicyID == id }) != true else {
            saveError = "这个解析策略仍被规则使用，请先修改引用它的规则。"; return false
        }
        return updateProfile { $0.dnsPolicies.removeAll { $0.id == id } }
    }

    @discardableResult
    func saveProxy(_ proxy: ProxyEndpoint, password: String, clearPassword: Bool = false,
                   obfsPassword: String = "", clearObfsPassword: Bool = false) -> Bool {
        if clearPassword || clearObfsPassword, isProtectedRuntimeProxy(proxy.id) {
            saveError = "运行快照仍在使用这个出口。请先停止服务，再清除凭据。"; return false
        }
        var candidate = configuration
        var updated = proxy
        var secrets: [String: String] = [:]
        let existing = configuration.proxies.first { $0.id == proxy.id }
        if clearPassword {
            updated.credentialReference = nil
            updated.username = ""
        } else if !password.isEmpty {
            let ref = "node-\(UUID().uuidString)"
            updated.credentialReference = ref
            secrets[ref] = password
        } else {
            updated.credentialReference = existing?.credentialReference ?? proxy.credentialReference
        }
        if clearObfsPassword {
            updated.obfsPasswordReference = nil
            updated.options?.hysteria2Obfs = nil
        } else if updated.kind == .hysteria2, updated.options?.hysteria2Obfs == .salamander {
            if !obfsPassword.isEmpty {
                let ref = "node-obfs-\(UUID().uuidString)"
                updated.obfsPasswordReference = ref
                secrets[ref] = obfsPassword
            } else {
                updated.obfsPasswordReference = existing?.obfsPasswordReference ?? proxy.obfsPasswordReference
            }
        } else {
            guard obfsPassword.isEmpty else { saveError = "请先启用 Hysteria2 的 Salamander 混淆，再设置混淆密码。"; return false }
            updated.obfsPasswordReference = nil
        }
        if existing?.obfsPasswordReference != nil, updated.obfsPasswordReference == nil, isProtectedRuntimeProxy(proxy.id) {
            saveError = "运行快照仍在使用这个出口。请先停止服务，再清除混淆凭据或更换协议。"; return false
        }
        if let index = candidate.proxies.firstIndex(where: { $0.id == proxy.id }) { candidate.proxies[index] = updated }
        else { candidate.proxies.append(updated) }
        return commitChanges(candidate, newSecrets: secrets)
    }

    func isProtectedRuntimeProxy(_ id: UUID) -> Bool {
        if hasSystemCaptureSession || systemProtectionNeedsUnlock {
            if systemProtectedProxyIDs.contains(id) || appliedProxies.contains(where: { $0.id == id }) { return true }
        }
        guard hasManagedSession, runtimeStatus?.state != .stopped else { return false }
        return appliedProxies.contains { $0.id == id }
    }

    @discardableResult
    func deleteProxy(_ id: UUID) -> Bool {
        guard !isProtectedRuntimeProxy(id) else { saveError = "运行快照仍引用这个出口，请先停止服务。"; return false }
        guard !referencedProxyIDs(in: configuration).contains(id) else {
            saveError = "这个出口仍被场景或规则引用，请先更换对应出口。"; return false
        }
        var candidate = configuration
        candidate.proxies.removeAll { $0.id == id }
        for index in candidate.subscriptions.indices {
            if var groups = candidate.subscriptions[index].automaticGroups {
                for group in groups.indices { groups[group].members.removeAll { $0 == id } }
                candidate.subscriptions[index].automaticGroups = groups.filter { !$0.members.isEmpty }
            }
        }
        nodeTests[id] = nil
        return commitChanges(candidate)
    }

    @discardableResult
    func chooseProxy(_ id: UUID) -> Bool {
        guard let node = configuration.proxies.first(where: { $0.id == id }) else { return false }
        if managesSystemProxy {
            var candidate = configuration
            candidate.preferences.defaultProxySelection = .node(id)
            return commitChanges(candidate)
        }
        let saved = updateProfile {
            $0.defaultAction = .proxy
            $0.defaultProxyID = id
            $0.defaultProxyGroup = nil
            $0.defaultProxyTCPOnly = node.kind == .http || node.kind == .https
        }
        if saved { recordDefaultProxySelectionIntent() }
        return saved
    }

    func newProfile() {
        var draft = NetworkProfile(name: "", dnsPolicies: [DNSPolicy(name: "默认解析", domains: ["."], mode: .publicOnly, publicResolvers: ["tls://223.5.5.5"])], icon: "network", tint: "blue")
        if let current = profile {
            draft.defaultAction = current.defaultAction
            draft.defaultProxyID = current.defaultAction == .proxy ? current.defaultProxyID : nil
            draft.defaultProxyGroup = current.defaultAction == .proxy ? current.defaultProxyGroup : nil
            draft.defaultProxyTCPOnly = current.defaultProxyTCPOnly
        }
        profileToEdit = draft
    }

    @discardableResult
    func saveProfile(_ profile: NetworkProfile) -> Bool {
        var candidate = configuration
        if let index = candidate.profiles.firstIndex(where: { $0.id == profile.id }) { candidate.profiles[index] = profile }
        else { candidate.profiles.append(profile) }
        candidate.selectedProfileID = profile.id
        return commitChanges(candidate)
    }

    func duplicateProfile() {
        guard var copy = profile else { newProfile(); return }
        copy.id = UUID()
        copy.name += " 副本"
        _ = saveProfile(copy)
    }

    func moveProfile(_ id: UUID, direction: Int) {
        guard let index = configuration.profiles.firstIndex(where: { $0.id == id }), configuration.profiles.indices.contains(index + direction) else { return }
        var candidate = configuration
        candidate.profiles.swapAt(index, index + direction)
        _ = commitChanges(candidate)
    }

    @discardableResult
    func removeProfile(_ id: UUID) -> Bool {
        if runtimeOperation || (runtimeStatus?.state != .stopped && appliedProfile?.id == id) ||
            ((hasSystemCaptureSession || systemProtectionNeedsUnlock) && (appliedProfile?.id == id || systemCaptureStatus.profileID == id)) {
            saveError = "这个场景仍在运行或切换中，请先停止或切换到其他场景。"; return false
        }
        var candidate = configuration
        candidate.profiles.removeAll { $0.id == id }
        candidate.automations.removeAll { $0.profileID == id }
        if candidate.selectedProfileID == id { candidate.selectedProfileID = candidate.profiles.first?.id }
        if candidate.preferences.manualProfileLockID == id { candidate.preferences.manualProfileLockID = nil }
        return commitChanges(candidate)
    }

    @discardableResult
    func createInitialProfile(name: String, icon: String, proxy: ProxyEndpoint?, password: String, dnsResolvers: [String]) -> Bool {
        guard !dnsResolvers.isEmpty else { saveError = "请选择默认 DNS 或填写解析服务器。"; return false }
        var candidate = configuration
        var node = proxy
        var secrets: [String: String] = [:]
        if var value = node {
            if !password.isEmpty {
                let ref = "node-\(UUID().uuidString)"
                value.credentialReference = ref
                secrets[ref] = password
            }
            node = value
            candidate.proxies.append(value)
        }
        let dns = DNSPolicy(name: "默认解析", domains: ["."], mode: .publicOnly, publicResolvers: dnsResolvers)
        let scene = NetworkProfile(name: name.trimmingCharacters(in: .whitespacesAndNewlines), defaultAction: node == nil ? .direct : .proxy, defaultProxyID: node?.id, dnsPolicies: [dns], icon: icon, tint: "blue", defaultProxyTCPOnly: node?.kind == .http || node?.kind == .https)
        candidate.profiles.append(scene)
        candidate.selectedProfileID = scene.id
        guard commitChanges(candidate, newSecrets: secrets) else { return false }
        if managesSystemProxy { firstConnectionGuide = true }
        section = .overview
        return true
    }

    @discardableResult
    func saveAutomation(_ rule: AutomationRule) -> Bool {
        var candidate = configuration
        if let index = candidate.automations.firstIndex(where: { $0.id == rule.id }) { candidate.automations[index] = rule }
        else { candidate.automations.append(rule) }
        guard commitChanges(candidate) else { return false }
        updateObservation()
        return true
    }

    func officeWiFiRule(_ role: NetworkContext) -> AutomationRule? {
        configuration.automations.first { rule in
            guard rule.context == role else { return false }
            let conditions = rule.conditions?.conditions ?? []
            if conditions.isEmpty { return true }
            guard conditions.count == 1 else { return false }
            switch (role, conditions[0]) {
            case (.office, .ssid), (.external, .otherSSID): return true
            default: return false
            }
        }
    }

    var officeWiFiName: String? {
        guard let office = officeWiFiRule(.office) else { return nil }
        if case let .ssid(name)? = office.conditions?.conditions.first { return name }
        return office.wifiSSID
    }

    @discardableResult
    func saveOfficeWiFi(_ name: String, atOffice: UUID, away: UUID) -> Bool {
        let profiles = Set(configuration.profiles.map(\.id))
        guard atOffice != away, profiles.contains(atOffice), profiles.contains(away) else {
            saveError = "请选择不同的办公场景和外出场景。"
            return false
        }
        var candidate = configuration
        let settings: [(NetworkContext, NetworkCondition, UUID, String)] = [
            (.office, .ssid(name), atOffice, "进入办公 Wi-Fi"),
            (.external, .otherSSID(name), away, "连接其他 Wi-Fi")
        ]
        for (role, condition, profileID, title) in settings {
            let preferred = officeWiFiRule(role)
            let group = NetworkConditionGroup(conditions: [condition])
            let index = candidate.automations.firstIndex { rule in
                if let preferred { return rule.id == preferred.id }
                return rule.profileID == profileID && rule.conditions == group
            }
            var rule = index.map { candidate.automations[$0] }
                ?? AutomationRule(name: title, profileID: profileID, conditions: group)
            rule.context = role
            rule.wifiSSID = nil
            rule.profileID = profileID
            rule.conditions = group
            rule.enabled = true
            rule.requiresReview = false
            if let index { candidate.automations[index] = rule }
            else { candidate.automations.append(rule) }
        }
        candidate.preferences.automationEnabled = true
        guard commitChanges(candidate) else { return false }
        updateObservation()
        return true
    }

    @discardableResult
    func removeAutomation(_ id: UUID) -> Bool {
        var candidate = configuration
        candidate.automations.removeAll { $0.id == id }
        guard commitChanges(candidate) else { return false }
        updateObservation()
        return true
    }

    func toggleAutomation(_ id: UUID, enabled: Bool) {
        guard var rule = configuration.automations.first(where: { $0.id == id }) else { return }
        rule.enabled = enabled
        _ = saveAutomation(rule)
    }

    @discardableResult
    func commitPreferences(_ preferences: ProductPreferences) -> Bool {
        guard preferences != configuration.preferences else { return true }
        if hasManagedSession, runtimeStatus?.state != .stopped,
           (preferences.listeners != configuration.preferences.listeners || preferences.connectionMonitoringEnabled != configuration.preferences.connectionMonitoringEnabled) {
            saveError = "请先停止服务，再更改监听端口或连接监控设置。"; return false
        }
        let observationChanged = preferences.automationEnabled != configuration.preferences.automationEnabled
        let lockChanged = preferences.manualProfileLockID != configuration.preferences.manualProfileLockID
        var candidate = configuration
        candidate.preferences = preferences
        guard commitChanges(candidate) else { return false }
        if observationChanged { updateObservation() }
        else if lockChanged { evaluateAutomation() }
        return true
    }

    func setAppearance(_ appearance: String) {
        var preferences = configuration.preferences
        preferences.appearance = appearance
        _ = commitPreferences(preferences)
    }

    func setAutomationEnabled(_ enabled: Bool) {
        var preferences = configuration.preferences
        preferences.automationEnabled = enabled
        _ = commitPreferences(preferences)
    }

    func setManualLock(_ id: UUID?) {
        var preferences = configuration.preferences
        preferences.manualProfileLockID = id
        _ = commitPreferences(preferences)
    }

    func enterExampleMode() {
        guard !hasActiveRuntime, !hasSystemCaptureSession, !systemProtectionNeedsUnlock, !runtimeOperation, !bulkCommitInFlight else { errorMessage = "请先停止当前服务，并明确解除保留的系统保护或等待保存结束，再查看示例。"; return }
        previousWorkspace = configuration
        configuration = workspaceWithDefaultProxy(.example)
        exampleWorkspace = true
        sampleSecrets = [:]
        saveError = nil
        section = .overview
        factsMonitor.stop()
    }

    func leaveExampleMode() {
        guard !demoMode else { return }
        configuration = previousWorkspace ?? AppConfiguration()
        previousWorkspace = nil
        exampleWorkspace = false
        sampleSecrets = [:]
        saveError = nil
        appearance = configuration.preferences.appearance
        section = .overview
        if servicesStarted { updateObservation() } else { startServicesIfAuthorized() }
    }

    func recoverWithNewWorkspace() {
        guard loadFailed, !isSampleWorkspace else { return }
        do {
            let workspace = AppConfiguration(preferences: ProductPreferences(systemAccess: newWorkspaceSystemIntent ? .init() : .legacyLocal))
            let result = try repository.replaceCorrupt(with: workspace)
            configuration = workspace
            networkAccess = NetworkAccessPresentation(phase: workspace.preferences.systemAccess.mode == .systemTunnel ? .systemSetupRequired : .inactive)
            loadFailed = false
            saveError = nil
            migrationNotice = "原文件已保留为私有备份，新工作区已创建。"
            notice = result.cleanupWarnings.isEmpty ? "已创建新工作区" : "已创建新工作区，部分旧凭据清理待处理。"
            startServicesIfAuthorized()
        } catch { saveError = "无法安全新建，原文件没有改变。\n\(error.localizedDescription)" }
    }

    func exportConfiguration() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Veyra-backup.json"
        panel.allowedContentTypes = [.json]
        panel.message = "备份包含场景、规则、DNS 和节点设置，省略用户名、密码、节点 UUID 和订阅链接。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try ConfigurationStore.exportRedacted(configuration).write(to: url, options: .atomic)
            notice = "已保存配置备份"
        } catch { errorMessage = error.localizedDescription }
    }

    func importConfiguration() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.message = "请选择用 Veyra 导出的配置备份文件。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard values.isRegularFile == true, let size = values.fileSize, size <= 2 * 1024 * 1024 else { saveError = "请选择不超过 2 MB 的配置文件。"; return }
            pendingImport = try ConfigurationStore.importConfiguration(from: Data(contentsOf: url))
            showImportConfirmation = true
        } catch { errorMessage = error.localizedDescription }
    }

    @discardableResult
    func confirmImport() -> Bool {
        guard let imported = pendingImport else { return false }
        guard commitChanges(imported) else { return false }
        pendingImport = nil
        diagnostics = []
        updateObservation()
        notice = "已导入。正在运行的快照没有改变。"
        return true
    }

    // Compatibility for older local checks; normal editors use explicit commit results.
    func persist() { _ = commitChanges(configuration) }
}
