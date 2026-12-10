import AppKit
import Foundation
import NetworkImport
import NetworkPolicy
import NetworkStorage
import UniformTypeIdentifiers

extension AppStore {
    func previewNodeText(_ text: String) {
        guard !isReadOnly, !bulkCommitInFlight else { importError = "当前工作区暂不能导入。"; return }
        importError = nil
        pendingSubscriptionURL = nil
        pendingSubscriptionName = ""
        do { pendingNodeImport = try NodeImporter.preview(text: text) }
        catch { importError = importMessage(error) }
    }

    func previewNodeFile() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.yaml, .json, .plainText, .data]
        panel.message = "仅读取节点列表，不应用文件里的系统设置或规则。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let properties = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard properties.isRegularFile == true, let size = properties.fileSize, size <= 2 * 1024 * 1024 else { importError = "请选择不超过 2 MiB 的节点文件。"; return }
            guard let text = String(data: try Data(contentsOf: url), encoding: .utf8) else { importError = "文件需要使用 UTF-8 编码。"; return }
            previewNodeText(text)
        } catch { importError = "无法读取这个节点文件。" }
    }

    func fetchSubscription(name: String, url text: String, allowRedirects: Bool = false, format: SubscriptionFormat = .automatic) async -> Bool {
        guard !isSampleWorkspace, !isReadOnly, !importBusy else { importError = "示例或恢复模式不会获取远程订阅。"; return false }
        let draft: ValidatedSubscriptionInput
        do { draft = try SubscriptionInput.validate(name: name, url: text, allowInsecureHTTP: true) }
        catch let error as SubscriptionInputError { importError = error.localizedDescription; return false }
        catch { importError = "订阅输入无效，尚未发送请求。"; return false }
        let url = draft.urlValue()
        let id = UUID()
        pendingFetchID = id
        importBusy = true
        importError = nil
        let task = Task { try await SubscriptionFetcher.fetch(url: url, allowCrossOriginRedirects: allowRedirects, format: format) }
        pendingFetchTask = task
        defer {
            if pendingFetchID == id { importBusy = false; pendingFetchTask = nil; pendingFetchID = nil }
        }
        do {
            let fetched = try await task.value
            guard pendingFetchID == id, !Task.isCancelled else { return false }
            let preview = try NodeImporter.preview(text: fetched.body, sourceName: fetched.displayHost)
            pendingNodeImport = preview
            pendingSubscriptionURL = url
            pendingSubscriptionName = draft.displayName
            pendingAllowRedirects = allowRedirects
            pendingSubscriptionFormat = format
            return true
        } catch {
            if pendingFetchID == id { importError = importMessage(error) }
            return false
        }
    }

    func resetNodeImportPreview() {
        guard !importBusy, !bulkCommitInFlight else { return }
        pendingNodeImport = nil
        pendingSubscriptionURL = nil
        pendingSubscriptionName = ""
        pendingAllowRedirects = false
        pendingSubscriptionFormat = .automatic
        importError = nil
        saveError = nil
    }

    func cancelNodeImport() {
        guard !bulkCommitInFlight else { return }
        pendingFetchTask?.cancel()
        pendingFetchTask = nil
        pendingFetchID = nil
        pendingNodeImport = nil
        pendingSubscriptionURL = nil
        pendingSubscriptionName = ""
        pendingAllowRedirects = false
        pendingSubscriptionFormat = .automatic
        importError = nil
        importBusy = false
        showNodeImport = false
        showSubscriptionImport = false
    }

    func confirmNodeImport(profileName: String, dnsResolvers: [String]) async -> Bool {
        guard let preview = pendingNodeImport, !importBusy, !isReadOnly else { return false }
        guard preview.canImport else { importError = preview.summary; return false }
        importBusy = true
        importError = nil
        defer { importBusy = false }
        let original = configuration
        var source: SubscriptionSource?
        var secrets: [String: String] = [:]
        if let url = pendingSubscriptionURL {
            let ref = "subscription-\(UUID().uuidString)"
            source = SubscriptionSource(name: pendingSubscriptionName, displayHost: url.host ?? "订阅", urlReference: ref, updatedAt: Date(), allowCrossOriginRedirects: pendingAllowRedirects, formatPreference: pendingSubscriptionFormat)
            secrets[ref] = url.absoluteString
        }
        do {
            var merge = try await mergeImported(preview, source: source, base: original)
            secrets.merge(merge.secrets) { _, new in new }
            if var source {
                source.automaticGroups = merge.groups
                merge.configuration.subscriptions.append(source)
            }
            if merge.configuration.profiles.isEmpty {
                guard !dnsResolvers.isEmpty, let first = merge.nodes.first else { importError = "请填写场景名称并选择默认 DNS。"; return false }
                let name = profileName.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !name.isEmpty else { importError = "请为新场景填写名称。"; return false }
                let dns = DNSPolicy(name: "默认解析", domains: ["."], mode: .publicOnly, publicResolvers: dnsResolvers)
                let profile = NetworkProfile(name: name, defaultAction: .proxy, defaultProxyID: first.id, dnsPolicies: [dns], icon: "network", tint: "blue", defaultProxyTCPOnly: first.kind == .http || first.kind == .https)
                merge.configuration.profiles.append(profile)
                merge.configuration.selectedProfileID = profile.id
            }
            guard configuration == original else { importError = "工作区在导入期间发生了更改，请重新确认。"; return false }
            guard await commitBulk(merge.configuration, newSecrets: secrets) else { importError = saveError; return false }
            pendingNodeImport = nil
            pendingSubscriptionURL = nil
            pendingSubscriptionName = ""
            pendingAllowRedirects = false
            pendingSubscriptionFormat = .automatic
            showNodeImport = false
            showSubscriptionImport = false
            if original.profiles.isEmpty && managesSystemProxy {
                firstConnectionGuide = true
                section = .overview
            } else {
                section = .proxies
            }
            notice = "已导入 \(merge.nodes.count) 个节点；运行快照未改变。"
            return true
        } catch { importError = importMessage(error); return false }
    }

    func refreshSubscription(_ source: SubscriptionSource) async -> Bool {
        guard !isSampleWorkspace, !isReadOnly, !refreshingSourceIDs.contains(source.id), !bulkCommitInFlight,
              let current = configuration.subscriptions.first(where: { $0.id == source.id }), let reference = current.urlReference else { return false }
        refreshingSourceIDs.insert(source.id)
        defer { refreshingSourceIDs.remove(source.id) }
        do {
            let vault = credentialVault
            let raw = try await Task.detached { try vault.password(for: reference) }.value
            guard let raw, let url = URL(string: raw) else { throw WorkspaceOperationError("订阅链接需要重新设置。") }
            let fetched = try await SubscriptionFetcher.fetch(url: url, allowCrossOriginRedirects: current.allowCrossOriginRedirects == true, format: current.formatPreference ?? .automatic)
            let preview = try NodeImporter.preview(text: fetched.body, sourceName: current.name)
            guard preview.canImport else { throw WorkspaceOperationError("订阅更新未包含可导入节点，已保留原节点。" + preview.summary) }
            let original = configuration
            var merge = try await mergeImported(preview, source: current, base: original)
            guard let index = merge.configuration.subscriptions.firstIndex(where: { $0.id == source.id }) else { return false }
            merge.configuration.subscriptions[index].updatedAt = Date()
            merge.configuration.subscriptions[index].automaticGroups = merge.groups
            if case .automatic(let id)? = original.preferences.defaultProxySelection,
               original.automaticGroups(for: current).contains(where: { $0.id == id }),
               !merge.groups.contains(where: { $0.id == id }),
               let replacement = merge.groups.first {
                merge.configuration.preferences.defaultProxySelection = .automatic(replacement.id)
            }
            merge.configuration.subscriptions[index].lastError = merge.retainedOldCount > 0 ? "保留了 \(merge.retainedOldCount) 个仍被场景引用的旧节点，请检查。" : nil
            guard configuration == original else { notice = "工作区正在变化，本次更新未覆盖任何内容。"; return false }
            guard await commitBulk(merge.configuration, newSecrets: merge.secrets) else { return false }
            notice = "订阅已更新；正在运行的连接不会自动重启。"
            return true
        } catch {
            var candidate = configuration
            if let index = candidate.subscriptions.firstIndex(where: { $0.id == source.id }) {
                candidate.subscriptions[index].lastError = importMessage(error)
                _ = commitChanges(candidate)
            }
            notice = "订阅更新未完成，上一份节点已保留。"
            return false
        }
    }

    @discardableResult
    func removeSubscription(_ id: UUID) -> Bool {
        guard !refreshingSourceIDs.contains(id) else { saveError = "请等待这个订阅更新结束。"; return false }
        let ids = Set(configuration.proxies.filter { $0.sourceID == id }.map(\.id))
        let used = referencedProxyIDs(in: configuration).union(appliedProxies.map(\.id))
        guard ids.isDisjoint(with: used) else { saveError = "订阅中的节点仍被场景或运行快照引用，请先更换出口。"; return false }
        var candidate = configuration
        candidate.proxies.removeAll { $0.sourceID == id }
        candidate.subscriptions.removeAll { $0.id == id }
        return commitChanges(candidate)
    }

    @discardableResult
    func saveSubscription(_ source: SubscriptionSource) -> Bool {
        var candidate = configuration
        guard let index = candidate.subscriptions.firstIndex(where: { $0.id == source.id }) else { return false }
        candidate.subscriptions[index] = source
        return commitChanges(candidate)
    }

    func setSubscriptionAutoRefresh(_ id: UUID, enabled: Bool) {
        guard var source = configuration.subscriptions.first(where: { $0.id == id }) else { return }
        source.autoRefresh = enabled
        _ = saveSubscription(source)
    }

    func refreshAllSubscriptions() async {
        for source in configuration.subscriptions { _ = await refreshSubscription(source) }
    }

    func referencedProxyIDs(in config: AppConfiguration) -> Set<UUID> {
        var ids = Set(config.profiles.flatMap { profile -> [UUID] in
            profile.rules.compactMap(\.proxyID) + [profile.defaultProxyID].compactMap { $0 } + (profile.defaultProxyGroup?.members ?? [])
        })
        if let selection = config.preferences.defaultProxySelection { ids.formUnion(config.proxyIDs(for: selection)) }
        return ids
    }

    struct NodeMerge {
        var configuration: AppConfiguration
        var secrets: [String: String]
        var nodes: [ProxyEndpoint]
        var retainedOldCount: Int
        var groups: [AutomaticProxyGroup]
    }

    func mergeImported(_ preview: NodeImportPreview, source: SubscriptionSource?, base: AppConfiguration) async throws -> NodeMerge {
        let prior = base.proxies.filter { $0.sourceID == source?.id && $0.sourceIdentity != nil }
        let incomingKeys = Set(preview.nodes.map(\.identityKey))
        let refs = Set(prior.filter { node in node.sourceIdentity.map { incomingKeys.contains($0) } == true }.flatMap(\.secretReferences))
        let oldValues: [String: String]
        if isSampleWorkspace {
            oldValues = sampleSecrets
        } else {
            let vault = credentialVault
            oldValues = try await Task.detached {
                var values: [String: String] = [:]
                for reference in refs { if let value = try vault.password(for: reference) { values[reference] = value } }
                return values
            }.value
        }
        var nodes: [ProxyEndpoint] = []
        var secrets: [String: String] = [:]
        var updatedIDs = Set<UUID>()
        for item in preview.nodes {
            var proxy = item.proxy
            let existing = prior.first { $0.sourceIdentity == item.identityKey }
            if let existing { proxy.id = existing.id }
            proxy.sourceID = source?.id
            proxy.sourceIdentity = item.identityKey
            if let credential = item.credentialValue() {
                if let oldRef = existing?.credentialReference, oldValues[oldRef] == credential {
                    proxy.credentialReference = oldRef
                } else {
                    let ref = "node-\(UUID().uuidString)"
                    proxy.credentialReference = ref
                    secrets[ref] = credential
                }
            } else { proxy.credentialReference = nil }
            if let credential = item.obfsCredentialValue() {
                if let oldRef = existing?.obfsPasswordReference, oldValues[oldRef] == credential {
                    proxy.obfsPasswordReference = oldRef
                } else {
                    let ref = "node-obfs-\(UUID().uuidString)"
                    proxy.obfsPasswordReference = ref
                    secrets[ref] = credential
                }
            } else { proxy.obfsPasswordReference = nil }
            updatedIDs.insert(proxy.id)
            nodes.append(proxy)
        }
        var candidate = base
        var retained = 0
        if let source {
            let protected = referencedProxyIDs(in: base).union(appliedProxies.map(\.id))
            candidate.proxies.removeAll { proxy in
                guard proxy.sourceID == source.id else { return false }
                if updatedIDs.contains(proxy.id) { return true }
                if protected.contains(proxy.id) { retained += 1; return false }
                return true
            }
        } else {
            candidate.proxies.removeAll { updatedIDs.contains($0.id) }
        }
        candidate.proxies.append(contentsOf: nodes)
        var groups: [AutomaticProxyGroup] = []
        if let source {
            let mappedIDs = Dictionary(uniqueKeysWithValues: zip(preview.nodes.map(\.id), nodes.map(\.id)))
            for var group in preview.automaticGroups {
                group.members = group.members.compactMap { mappedIDs[$0] }
                guard !group.members.isEmpty else { continue }
                if let previous = source.automaticGroups?.first(where: { $0.name == group.name && $0.strategy == group.strategy }) {
                    group.id = previous.id
                }
                groups.append(group)
            }
            let previousIDs = Set([source.id] + (source.automaticGroups ?? []).map(\.id))
            let members = nodes.map(\.id)
            if groups.isEmpty {
                groups = [.init(id: source.id, name: "自动选择", strategy: .fastest, members: members)]
            }
            for index in candidate.profiles.indices {
                guard let prior = candidate.profiles[index].defaultProxyGroup, previousIDs.contains(prior.id) else { continue }
                let updated = groups.first { $0.id == prior.id } ?? groups[0]
                candidate.profiles[index].defaultProxyGroup = updated
                candidate.profiles[index].defaultProxyTCPOnly = nodes.contains {
                    updated.members.contains($0.id) && [.http, .https].contains($0.kind)
                }
            }
        }
        return NodeMerge(configuration: candidate, secrets: secrets, nodes: nodes, retainedOldCount: retained, groups: groups)
    }

    func subscriptionGroups(_ source: SubscriptionSource) -> [AutomaticProxyGroup] {
        configuration.automaticGroups(for: source)
    }

    func commitBulk(_ input: AppConfiguration, newSecrets: [String: String], expectedBaseline: AppConfiguration? = nil) async -> Bool {
        let candidate = workspaceWithDefaultProxy(input)
        guard !isReadOnly, !bulkCommitInFlight else { saveError = "工作区正在保存，请稍后重试。"; return false }
        guard canCommitSystemBoundChanges(candidate) else { return false }
        if let expectedBaseline, configuration != expectedBaseline {
            saveError = "检查期间工作区已变化，请重新检查迁移内容后再保存。"; return false
        }
        if isSampleWorkspace { return commitChanges(candidate, newSecrets: newSecrets) }
        let errors = PolicyValidator.validate(configuration: candidate).filter { $0.severity == .error }
        guard errors.isEmpty else { saveError = errors.map(\.message).joined(separator: "\n"); return false }
        bulkCommitInFlight = true
        defer { bulkCommitInFlight = false }
        let repository = repository
        let removed = Array(secretReferences(in: configuration).subtracting(secretReferences(in: candidate)))
        do {
            let task = Task.detached(priority: .userInitiated) {
                try repository.commit(candidate, newSecrets: newSecrets, removedSecretRefs: removed)
            }
            bulkCommitTask = task
            defer { bulkCommitTask = nil }
            let result = try await task.value
            configuration = candidate
            configurationCredentialsDidChange(references: Set(newSecrets.keys))
            appearance = candidate.preferences.appearance
            saveError = nil
            if !result.cleanupWarnings.isEmpty { notice = "已保存，部分旧凭据清理待重试。" }
            return true
        } catch {
            if let error = error as? ConfigurationStoreError { saveError = error.localizedDescription + "\n原工作区与节点已保留。" }
            else { saveError = "保存未完成，原工作区与节点已保留。" }
            return false
        }
    }

    func importMessage(_ error: Error) -> String {
        if let value = error as? NodeImportError { return value.localizedDescription }
        if let value = error as? SubscriptionFetchError { return value.localizedDescription }
        if let value = error as? WorkspaceOperationError { return value.localizedDescription }
        if error is CancellationError { return "已取消" }
        return "导入或更新未完成，请检查来源后重试。原配置不会被覆盖。"
    }
}
