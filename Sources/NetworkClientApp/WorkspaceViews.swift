import SwiftUI
import NetworkPolicy

struct OverviewView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme
    @State private var showsScenes = false
    private var running: Bool { store.hasActiveRuntime }
    private var summaryProfile: NetworkProfile? { running ? store.appliedProfile : store.profile.map { store.runtimeProfile($0) } }
    private var editingDifferentScene: Bool { running && store.appliedProfile?.id != store.profile?.id }
    private var connectionColor: Color {
        switch store.networkAccess.phase {
        case .verifiedLocal, .verifiedSystem: Veyra.accent
        case .failed, .systemSetupRequired, .protectedDisconnected: .orange
        case .preparing, .verifyingProxy, .verifyingRoute, .retrying, .preparingSystem, .verifyingSystem, .unlockingNetwork: Veyra.accent
        case .inactive, .localReady, .systemReadyUnverified: .secondary
        }
    }
    var body: some View {
        PageScroll {
            connectionStrip
            if store.firstConnectionGuide && !store.systemProxyEnabled && !store.isSampleWorkspace {
                Panel(padding: 12) {
                    HStack {
                        Text(store.defaultProxySelection == nil ? "场景已建好。添加节点后即可开启代理。" : "场景和默认节点已就绪。点上方「开启代理」开始使用。")
                            .font(Veyra.caption).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button { store.section = .proxies } label: {
                            Label(store.defaultProxySelection == nil ? "添加节点" : "查看节点", systemImage: "arrow.up.right")
                        }.veyraAction()
                    }
                }
            }
            HStack(alignment: .top, spacing: Veyra.sectionGap) {
                currentScene.frame(maxWidth: .infinity, alignment: .topLeading)
                networkActivity.frame(maxWidth: .infinity, alignment: .topLeading)
            }
            automation
            HStack(spacing: 9) {
                workspaceLink("代理", count: store.configuration.proxies.count, icon: "network", section: .proxies) { store.showNodeImport = true }
                workspaceLink("规则", count: store.profile?.rules.count ?? 0, icon: "line.3.horizontal.decrease", section: .rules) { store.newRule() }
                workspaceLink("场景", count: store.configuration.profiles.count, icon: "square.stack.3d.up", section: .profiles) { store.newProfile() }
            }
            HStack {
                Button { store.section = .activity } label: { Label("最近活动", systemImage: "clock.arrow.circlepath") }
                Spacer()
                Button("查看生成配置") { store.showConfiguration = true }
            }.veyraAction()
            if store.managesSystemProxy {
                EmptyView()
            } else if store.configuration.preferences.systemAccess.mode == .localProxy {
                DisclosureGroup("本地服务详情") { RuntimeView().padding(.top, 8) }
                    .font(Veyra.caption).foregroundStyle(.secondary)
            } else {
                Button("系统接入与网络保护设置") { store.section = .settings }
                    .veyraAction()
            }
        }
    }
    private var connectionStrip: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 14) {
                runtimeSummary.frame(maxWidth: .infinity, alignment: .leading)
                runtimeControls
            }
            if let status = store.runtimeStatus, status.state == .failed || status.state == .unknown {
                Text(status.message).font(Veyra.caption)
                    .foregroundStyle(status.state == .failed ? Color.orange : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
        }.padding(20).frame(maxWidth: .infinity, alignment: .leading)
            .background {
                let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
                shape.fill(Veyra.statusSurface)
                    .overlay {
                        shape.fill(LinearGradient(colors: [.clear, Veyra.accent.opacity(colorScheme == .dark ? 0.19 : 0.09)],
                                                  startPoint: .leading, endPoint: .trailing))
                    }
                    .overlay(shape.strokeBorder(Veyra.accent.opacity(colorScheme == .dark ? 0.36 : 0.19), lineWidth: 0.75))
            }
    }
    private var runtimeSummary: some View {
        HStack(alignment: .center, spacing: 14) {
            let color = store.networkAccess.phase == .inactive ? Veyra.accentLabel(in: colorScheme) : connectionColor
            Image(systemName: "power").font(.system(size: 23, weight: .semibold))
                .foregroundStyle(color).frame(width: 51, height: 51)
                .background(Veyra.surface, in: Circle())
                .overlay(Circle().strokeBorder(color.opacity(0.16), lineWidth: 0.75))
            VStack(alignment: .leading, spacing: 5) {
                Text(store.runtimeTitle).font(.system(size: 22, weight: .semibold))
                    .fixedSize(horizontal: false, vertical: true)
                Text(store.runtimeSubtitle).font(Veyra.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
    private var runtimeControls: some View {
        HStack(spacing: 8) {
            if store.managesSystemProxy {
                if store.runtimeOperation {
                    ProgressView().controlSize(.small).accessibilityLabel("正在切换系统代理")
                }
                if store.systemProxyEnabled {
                    Button { store.setSystemProxy(false) } label: { Label("关闭代理", systemImage: "stop.fill") }
                        .veyraAction().disabled(store.connectionActionBusy)
                } else {
                    Button { store.setSystemProxy(true) } label: { Label("开启代理", systemImage: "play.fill") }
                        .veyraAction(.primary).disabled(!store.canStart || store.connectionActionBusy)
                }
            } else if store.runtimeOperation {
                ProgressView().controlSize(.small).accessibilityLabel("正在更新连接")
                Button("取消操作") { store.cancelRuntimeOperation() }.veyraAction()
                    .disabled(store.shutdownInProgress)
            } else {
                Button { store.startOrApply() } label: {
                    Label(store.runtimeButtonTitle, systemImage: running ? "arrow.clockwise" : "play.fill")
                }.veyraAction(.primary)
                    .disabled(!store.canStart || store.isReadOnly || store.connectionActionBusy)
                if running {
                    Button(store.hasSystemCaptureSession ? "断开并保留保护" : "停止") { store.stopManagedRuntime() }.veyraAction()
                        .disabled(store.isReadOnly || store.bulkCommitInFlight || store.connectionActionBusy)
                }
            }
        }.fixedSize()
    }
    private var currentScene: some View {
        Panel {
            VStack(alignment: .leading, spacing: 11) {
                cardHeading(running ? "当前场景" : "待连接场景", icon: "square.stack.3d.up", color: Veyra.accentLabel(in: colorScheme))
                sceneChoices
                Label(routeDescription, systemImage: "arrow.turn.up.right")
                    .font(Veyra.caption.weight(.medium)).foregroundStyle(.secondary).lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 9).padding(.vertical, 7)
                    .background(Veyra.insetSurface, in: RoundedRectangle(cornerRadius: 8))
                    .help(routeDescription)
                if editingDifferentScene {
                    Label("编辑：\(store.editingProfileName)", systemImage: "pencil")
                        .font(Veyra.caption).foregroundStyle(.orange).lineLimit(1)
                        .help("编辑场景与运行场景不同；选择不会自动应用。")
                } else if !store.managesSystemProxy && store.hasUnappliedChanges {
                    Label("有未应用的更改", systemImage: "pencil.circle").font(Veyra.caption).foregroundStyle(.orange)
                }
                if store.managesSystemProxy {
                    HStack {
                        Button {
                            store.section = .proxies
                        } label: {
                            HStack(spacing: 4) {
                                Text("更换节点")
                                Image(systemName: "chevron.right").font(.system(size: 9))
                            }
                        }.veyraAction()
                        if let node = store.configuration.proxies.first(where: { $0.id == store.selectedProxyID }) {
                            Button {
                                Task { await store.testProxy(node) }
                            } label: {
                                Label(store.nodeStatusText(node.id) == "未测试" ? "测速" : store.nodeStatusText(node.id), systemImage: "speedometer")
                            }.veyraAction().disabled(store.connectionActionBusy || store.nodeTests[node.id]?.testing == true)
                        }
                    }.controlSize(.small)
                } else {
                    Button("选择出口") { store.section = .proxies }.veyraAction()
                }
            }.frame(maxWidth: .infinity, minHeight: 137, alignment: .topLeading)
        }
    }
    @ViewBuilder private var sceneChoices: some View {
        let profiles = store.configuration.profiles
        if profiles.count == 2 {
            HStack(spacing: 5) {
                ForEach(profiles) { profile in
                    let active = profile.id == summaryProfile?.id
                    Button { store.activateProfile(profile.id) } label: {
                        HStack(spacing: 4) {
                            if active { Image(systemName: "checkmark").font(.system(size: 9, weight: .semibold)) }
                            Text(profile.name).lineLimit(1)
                        }
                        .font(Veyra.caption.weight(active ? .semibold : .medium))
                        .foregroundStyle(active ? Veyra.accent : Color.primary)
                        .padding(.horizontal, 8).padding(.vertical, 6)
                        .frame(maxWidth: .infinity)
                        .background(active ? Veyra.accent.opacity(0.13) : Color.primary.opacity(0.035),
                                    in: RoundedRectangle(cornerRadius: 6))
                    }.buttonStyle(.plain).help(profile.name)
                        .accessibilityAddTraits(active ? .isSelected : [])
                        .disabled(store.connectionActionBusy)
                }
            }
        } else {
            HStack(spacing: 8) {
                Text(summaryProfile?.name ?? "尚未选择场景").font(.system(size: 17, weight: .semibold)).lineLimit(1)
                if profiles.count > 2 {
                    Button("切换…") { showsScenes = true }
                        .veyraAction().disabled(store.connectionActionBusy)
                        .popover(isPresented: $showsScenes, arrowEdge: .bottom) {
                            ScrollView {
                                VStack(alignment: .leading, spacing: 4) {
                                    ForEach(profiles) { profile in
                                        Button {
                                            showsScenes = false
                                            store.activateProfile(profile.id)
                                        } label: {
                                            HStack {
                                                Text(profile.name).lineLimit(1)
                                                Spacer()
                                                if profile.id == summaryProfile?.id { Image(systemName: "checkmark") }
                                            }.padding(5).contentShape(Rectangle())
                                        }.buttonStyle(.plain)
                                    }
                                }.padding(10)
                            }.frame(width: 214, height: min(250, CGFloat(profiles.count * 31 + 14)))
                        }
                }
            }
        }
    }
    private var routeDescription: String {
        guard let profile = summaryProfile else { return "先创建场景，再选择默认出口。" }
        guard profile.defaultAction == .proxy else { return "默认\(profile.defaultAction.title)" }
        if let group = profile.defaultProxyGroup { return "默认代理 · \(group.name)" }
        let name = running ? store.appliedProxies.first(where: { $0.id == profile.defaultProxyID })?.name ?? "未选择出口" : store.proxyName(profile.defaultProxyID)
        return "默认代理 · \(name)\(profile.defaultProxyTCPOnly ? " · 仅 TCP" : "")"
    }
    private var automation: some View {
        Panel(padding: 12) {
            HStack(spacing: 10) {
                IconTile(icon: "bolt.fill", color: Veyra.accentLabel(in: colorScheme), size: 32)
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text("自动切换").font(.subheadline.weight(.semibold))
                        Text(store.configuration.preferences.automationEnabled ? "已开启" : "手动")
                            .font(Veyra.caption).foregroundStyle(.secondary)
                    }.lineLimit(1)
                    Text(store.automationStatusText).font(Veyra.caption).foregroundStyle(.secondary)
                        .lineLimit(2).help(store.automationStatusText)
                }
                Spacer(minLength: 8)
                Button { store.section = .automation } label: {
                    Label("管理自动化", systemImage: "chevron.right").lineLimit(1)
                }.veyraAction()
            }
        }
    }
    private var networkActivity: some View {
        Panel {
            VStack(alignment: .leading, spacing: 9) {
                cardHeading("本地活动", icon: "waveform.path", color: .indigo)
                HStack(spacing: 8) {
                    activityMetric("连接", icon: "arrow.left.arrow.right", value: store.activeConnectionCount.map(String.init) ?? "—")
                    activityMetric("上传", icon: "arrow.up", value: store.trafficUpText)
                    activityMetric("下载", icon: "arrow.down", value: store.trafficDownText)
                }
                HStack(spacing: 12) {
                    Button("查看连接") { store.section = .diagnostics }
                    Button("流量") { store.section = .traffic }
                }.veyraAction()
                if store.activeConnectionCount == nil {
                    Text(activityHint).font(Veyra.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }.frame(maxWidth: .infinity, minHeight: 137, alignment: .topLeading)
        }
    }

    private func activityMetric(_ title: String, icon: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: icon).font(Veyra.caption).foregroundStyle(.secondary).lineLimit(1)
            Text(value).font(.system(size: 15, weight: .semibold)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.67)
        }.frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 8).padding(.vertical, 7)
            .background(Veyra.insetSurface, in: RoundedRectangle(cornerRadius: 8))
    }
    private func cardHeading(_ title: String, icon: String, color: Color) -> some View {
        HStack(spacing: 8) {
            IconTile(icon: icon, color: color, size: 30)
            Text(title).font(.subheadline.weight(.semibold)).lineLimit(1)
        }
    }
    private var activityHint: String {
        if !store.configuration.preferences.connectionMonitoringEnabled { return "连接记录已关闭。" }
        if store.isSampleWorkspace { return "示例不生成模拟流量。" }
        return running ? "等待本地代理数据。" : "连接后显示实测数据。"
    }
    private func workspaceLink(_ title: String, count: Int, icon: String, section: AppSection, add: @escaping () -> Void) -> some View {
        HStack(spacing: 6) {
            Button { store.section = section } label: {
                HStack(spacing: 7) {
                    Image(systemName: icon).foregroundStyle(Veyra.accentLabel(in: colorScheme))
                    Text(title)
                    Spacer(minLength: 0)
                    Text("\(count)").font(.system(size: 15, weight: .semibold)).monospacedDigit()
                }.padding(.vertical, 10).contentShape(Rectangle())
            }.buttonStyle(.plain)
            Button(action: add) { Image(systemName: "plus") }
                .veyraAction(.icon).disabled(store.isReadOnly || store.connectionActionBusy)
                .accessibilityLabel("添加\(title)")
        }.padding(.horizontal, 10).frame(maxWidth: .infinity)
            .background(Veyra.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(Veyra.separator, lineWidth: 0.5))
    }
}


struct ProxiesView: View {
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var store: AppStore
    @State private var selectedSource: UUID?
    @State private var search = ""
    @State private var batchRunning = false
    @State private var deletingNode: ProxyEndpoint?
    @State private var deletingSource: SubscriptionSource?

    private var source: SubscriptionSource? { store.configuration.subscriptions.first { $0.id == selectedSource } }
    private var sources: [SubscriptionSource] { source.map { [$0] } ?? store.configuration.subscriptions }
    private var locked: Bool { store.isReadOnly || store.connectionActionBusy || batchRunning }
    private var nodes: [ProxyEndpoint] {
        store.configuration.proxies.filter { node in
            (source == nil || node.sourceID == source?.id) &&
                (search.isEmpty || node.name.localizedCaseInsensitiveContains(search) || node.host.localizedCaseInsensitiveContains(search))
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                if store.managesSystemProxy {
                    Label("全局默认出口", systemImage: "arrow.up.right")
                        .font(Veyra.body).fontWeight(.medium)
                        .help("未命中分流规则时使用这里选择的节点或自动组。")
                }
                Spacer()
                SearchField(prompt: "搜索节点", text: $search).frame(maxWidth: 220)
                Button { test(nodes) } label: {
                    HStack(spacing: 6) {
                        if batchRunning { ProgressView().controlSize(.small) }
                        else { Image(systemName: "speedometer") }
                        Text(batchRunning ? "测速中…" : "批量测速")
                    }.font(Veyra.body.weight(.medium))
                }.veyraAction()
                    .disabled(locked || store.isSampleWorkspace || nodes.isEmpty)
                Menu {
                    Button("添加订阅…") { store.showSubscriptionImport = true }
                    Button("导入节点…") { store.showNodeImport = true }
                    Button("手动添加…") { store.proxyToEdit = ProxyEndpoint(name: "", host: "") }
                } label: { Label("添加", systemImage: "plus") }
                    .menuStyle(.button).veyraAction(.primary).disabled(locked).fixedSize()
            }.controlSize(.regular)
            HStack(alignment: .top, spacing: 0) {
                sourceList.frame(width: 175)
                Divider()
                detail
            }.background(Veyra.surface, in: RoundedRectangle(cornerRadius: Veyra.radius))
                .clipShape(RoundedRectangle(cornerRadius: Veyra.radius))
                .overlay(RoundedRectangle(cornerRadius: Veyra.radius).strokeBorder(Veyra.separator, lineWidth: 0.5))
        }.padding(Veyra.pageGutter)
        .confirmationDialog("删除节点？", isPresented: Binding(get: { deletingNode != nil }, set: { if !$0 { deletingNode = nil } })) {
            Button("删除节点", role: .destructive) { if let id = deletingNode?.id { _ = store.deleteProxy(id) }; deletingNode = nil }
        } message: { Text(deletingNode?.name ?? "") }
        .confirmationDialog("移除订阅和它的节点？", isPresented: Binding(get: { deletingSource != nil }, set: { if !$0 { deletingSource = nil } })) {
            Button("移除订阅", role: .destructive) {
                if let id = deletingSource?.id, store.removeSubscription(id) { selectedSource = nil }
                deletingSource = nil
            }
        } message: { Text(deletingSource?.name ?? "") }
    }

    private var sourceList: some View {
        NativePageScroll {
            VStack(alignment: .leading, spacing: 5) {
                sourceButton(nil, name: "全部节点", icon: "network", count: store.configuration.proxies.count)
                Divider().padding(.vertical, 4)
                Text("订阅").font(Veyra.caption).foregroundStyle(.secondary).padding(.leading, 9)
                ForEach(store.configuration.subscriptions) { item in
                    sourceButton(item.id, name: item.name, icon: "antenna.radiowaves.left.and.right",
                                 count: store.configuration.proxies.filter { $0.sourceID == item.id }.count)
                }
                Button { store.showSubscriptionImport = true } label: {
                    Label("添加订阅", systemImage: "plus")
                }.veyraAction().disabled(locked)
            }.padding(9).frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

    private func sourceButton(_ id: UUID?, name: String, icon: String, count: Int) -> some View {
        let selected = selectedSource == id
        return Button { selectedSource = id } label: {
            HStack(spacing: 7) {
                Image(systemName: icon).frame(width: 17)
                Text(name).lineLimit(1)
                Spacer(minLength: 0)
                Text(count.formatted()).font(Veyra.caption.monospacedDigit()).foregroundStyle(.secondary)
            }.padding(8).frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
                .background(selected ? Veyra.accent.opacity(0.12) : .clear, in: RoundedRectangle(cornerRadius: 6))
        }.font(Veyra.body).buttonStyle(.plain).accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var detail: some View {
        NativePageScroll {
            LazyVStack(alignment: .leading, spacing: 0) {
                if let source { subscriptionHeader(source) }
                ForEach(sources) { item in
                    let groupNodes = nodes.filter { $0.sourceID == item.id }
                    if !groupNodes.isEmpty {
                        if source == nil {
                            HStack {
                                Text(item.name).font(.system(size: 13, weight: .semibold))
                                Spacer()
                                refreshButton(item)
                            }.padding(.horizontal, 15).padding(.vertical, 9)
                        }
                        if search.isEmpty {
                            ForEach(store.subscriptionGroups(item)) { group in groupRow(group) }
                        }
                        ForEach(groupNodes) { node in nodeRow(node) }
                    }
                }
                let manual = nodes.filter { $0.sourceID == nil }
                if !manual.isEmpty {
                    Text("手动节点").font(.system(size: 13, weight: .semibold)).padding(15)
                    ForEach(manual) { node in nodeRow(node) }
                }
                if nodes.isEmpty {
                    EmptyState(icon: "network", title: search.isEmpty ? "还没有节点" : "没有匹配的节点",
                               detail: search.isEmpty ? "添加订阅或导入节点后可在这里测速和切换。" : "换一个名称或服务器地址搜索。")
                        .padding(.vertical, 50).frame(maxWidth: .infinity)
                }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(.bottom, 10)
        }
    }

    private func subscriptionHeader(_ source: SubscriptionSource) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 10) {
                Text(source.name).font(.system(size: 16, weight: .semibold)).lineLimit(1)
                Spacer()
                refreshButton(source)
                Menu {
                    Toggle("自动更新订阅", isOn: Binding(get: { source.autoRefresh }, set: { store.setSubscriptionAutoRefresh(source.id, enabled: $0) }))
                    Picker("更新间隔", selection: Binding(get: { source.refreshInterval }, set: {
                        var draft = source
                        draft.refreshInterval = $0
                        _ = store.saveSubscription(draft)
                    })) {
                        Text("每小时").tag(TimeInterval(3600))
                        Text("每 6 小时").tag(TimeInterval(21600))
                        Text("每天").tag(TimeInterval(86400))
                    }
                    Divider()
                    Button("移除订阅…", role: .destructive) { deletingSource = source }
                } label: { Image(systemName: "ellipsis").frame(width: 22) }
                    .menuStyle(.button).menuIndicator(.hidden).veyraAction(.icon).fixedSize().disabled(locked)
            }
            if let date = source.updatedAt {
                Text("更新于 \(date.formatted(date: .abbreviated, time: .shortened))")
                    .font(Veyra.caption).foregroundStyle(.secondary)
            }
            if let error = source.lastError { Text(error).font(Veyra.caption).foregroundStyle(.orange).lineLimit(2) }
        }.padding(15)
    }

    private func refreshButton(_ source: SubscriptionSource) -> some View {
        let refreshing = store.refreshingSourceIDs.contains(source.id)
        return Button { Task { _ = await store.refreshSubscription(source) } } label: {
            if refreshing { ProgressView().controlSize(.mini).accessibilityLabel("更新中") }
            else { Label("更新", systemImage: "arrow.clockwise") }
        }.veyraAction()
            .disabled(locked || refreshing || store.isSampleWorkspace || source.urlReference == nil)
    }

    private func groupRow(_ group: AutomaticProxyGroup) -> some View {
        let selected = store.selectedProxyGroupID == group.id
        return HStack(spacing: 10) {
            selectionButton(selected, title: group.name, icon: "arrow.triangle.branch",
                            subtitle: group.strategy == .fallback ? "优先用列表中第一个可用节点" : "自动选延迟较低的节点") {
                _ = store.chooseAutomaticGroup(group)
            }
            let eligible = nodes.filter { group.members.contains($0.id) }
            Button { test(eligible) } label: {
                Label("组内测速", systemImage: "speedometer")
            }.veyraAction()
                .disabled(locked || store.isSampleWorkspace || eligible.isEmpty)
        }.padding(.horizontal, 15).padding(.vertical, 8)
            .background(Veyra.accent.opacity(selected ? 0.12 : 0.04))
    }

    private func nodeRow(_ node: ProxyEndpoint) -> some View {
        let selected = store.selectedProxyID == node.id
        return HStack(spacing: 10) {
            selectionButton(selected, title: node.name, icon: "circle", subtitle: node.kind.rawValue.uppercased()) {
                _ = store.chooseProxyAndConnect(node.id)
            }.help("\(node.host):\(node.port)")
            Button { Task { await store.testProxy(node) } } label: { latency(node) }
                .veyraAction()
                .disabled(locked || store.isSampleWorkspace || store.nodeTests[node.id]?.testing == true)
                .help(latencyHelp(node)).accessibilityLabel("测速 \(node.name)，\(store.nodeStatusText(node.id))")
            Menu {
                Button("编辑节点…") { store.proxyToEdit = node }
                Button("删除节点…", role: .destructive) { deletingNode = node }
            } label: { Image(systemName: "ellipsis").frame(width: 22, height: 29) }
                .menuStyle(.button).menuIndicator(.hidden).veyraAction(.icon).fixedSize().disabled(locked)
        }.padding(.horizontal, 15).padding(.vertical, 8)
            .background(selected ? Veyra.accent.opacity(0.08) : .clear)
            .overlay(alignment: .bottom) { Divider().padding(.leading, 45) }
    }

    private func selectionButton(_ selected: Bool, title: String, icon: String, subtitle: String,
                                 action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: selected ? "checkmark.circle.fill" : icon)
                    .foregroundStyle(selected ? Veyra.accent : Color.secondary)
                    .frame(width: 19)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.system(size: 13, weight: .medium)).lineLimit(1)
                    Text(subtitle).font(Veyra.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer(minLength: 0)
            }.frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        }.buttonStyle(VeyraControlStyle(horizontalPadding: 4))
            .disabled(locked || (!store.managesSystemProxy && store.profile == nil))
            .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func latency(_ node: ProxyEndpoint) -> some View {
        let result = store.nodeTests[node.id].flatMap { $0.testedProxy == node ? $0 : nil }
        let text = store.nodeStatusText(node.id)
        let succeeded = result?.milliseconds != nil
        let color: Color = succeeded ? Veyra.accentLabel(in: colorScheme) : (result?.message == nil || text == "已取消" ? .secondary : .orange)
        return HStack(spacing: 5) {
            if result?.testing == true { ProgressView().controlSize(.mini) }
            else {
                Image(systemName: succeeded ? "checkmark.circle.fill" : (color == .orange ? "exclamationmark.circle" : "speedometer"))
                    .foregroundStyle(color)
            }
            Text(text == "未测试" ? "测速" : text)
                .monospacedDigit().lineLimit(1)
                .foregroundStyle(text == "未测试" ? Color.primary : Color.secondary)
        }
    }

    private func latencyHelp(_ node: ProxyEndpoint) -> String {
        guard let result = store.nodeTests[node.id], result.testedProxy == node else { return "测速 \(node.name)" }
        if let host = result.probeHost { return "通过此节点访问 \(host) 的实测延迟。点击重测。" }
        if result.message == "测速超时" || result.message == "未取得测速响应" {
            return "本次 Google 和 Cloudflare 测速没有取得预期响应。点击重测。"
        }
        return "测速 \(node.name)"
    }

    private func test(_ eligible: [ProxyEndpoint]) {
        guard !locked, !store.isSampleWorkspace, !eligible.isEmpty else { return }
        batchRunning = true
        Task {
            defer { batchRunning = false }
            for node in eligible {
                guard !Task.isCancelled, !store.connectionActionBusy else { return }
                await store.testProxy(node)
            }
        }
    }
}

struct ProfilesView: View {
    @EnvironmentObject private var store: AppStore
    @State private var deleting: NetworkProfile?
    private var mutationDisabled: Bool { store.isReadOnly || store.connectionActionBusy }
    var body: some View {
        VStack(alignment: .leading, spacing: Veyra.sectionGap) {
            HStack(spacing: 12) {
                Text("\(store.configuration.profiles.count) 个场景").font(Veyra.caption).foregroundStyle(.secondary)
                Spacer()
                if !store.configuration.profiles.isEmpty {
                    Button { store.section = .automation } label: { Label("自动切换", systemImage: "bolt") }.veyraAction()
                }
                Button { store.newProfile() } label: { Label("新建场景", systemImage: "plus") }.veyraAction(.primary).disabled(mutationDisabled)
            }.controlSize(.small)
            if store.configuration.profiles.isEmpty {
                VStack(spacing: 0) {
                    EmptyState(icon: "square.stack.3d.up", title: "创建第一份场景", detail: "为一组默认出口、分流规则与 DNS 保存一个名字。")
                    Button("新建场景") { store.newProfile() }.veyraAction(.primary).disabled(mutationDisabled)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                NativePageScroll {
                    LazyVStack(spacing: 10) {
                        ForEach(store.configuration.profiles) { profile in profileRow(profile) }
                    }
                }
            }
        }.padding(Veyra.pageGutter)
        .confirmationDialog("删除场景？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
            Button("删除场景与关联自动化", role: .destructive) { if let id = deleting?.id { _ = store.removeProfile(id) }; deleting = nil }
        } message: { Text("此场景中的规则与 DNS 策略也将删除。正在运行的场景不能删除。") }
    }
    private func profileRow(_ profile: NetworkProfile) -> some View {
        let selected = store.configuration.selectedProfileID == profile.id
        let running = store.hasActiveRuntime && store.appliedProfile?.id == profile.id
        return Panel(padding: 12) {
            HStack(spacing: 11) {
                IconTile(icon: profileSymbol(profile), color: profileColor(profile), size: 34)
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(profile.name).font(.system(size: 13, weight: .semibold)).lineLimit(1).truncationMode(.middle).help(profile.name)
                        if selected { Text("编辑中").font(Veyra.caption).foregroundStyle(Veyra.accent).fixedSize() }
                        if running {
                            Label("运行中", systemImage: "circle.fill").font(Veyra.caption)
                                .foregroundStyle(Veyra.accent)
                                .fixedSize()
                        }
                    }
                    HStack(spacing: 9) {
                        Text("\(profile.rules.count) 条规则")
                        Text("·").foregroundStyle(.tertiary)
                        Text(store.managesSystemProxy ? "\(profile.dnsPolicies.count) 项 DNS 设置"
                             : (profile.defaultAction == .proxy ? "默认代理 · \(store.proxyName(profile.defaultProxyID))" : "默认\(profile.defaultAction.title)"))
                            .lineLimit(1).truncationMode(.middle)
                    }.font(Veyra.caption).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading)
                HStack(spacing: 7) {
                    Button(selected ? "编辑" : "选择编辑") {
                        if selected { store.profileToEdit = profile } else { store.selectProfile(profile.id) }
                    }.veyraAction().disabled(mutationDisabled)
                    Button("应用") { store.activateProfile(profile.id) }.veyraAction()
                        .disabled(mutationDisabled || store.isSampleWorkspace || !store.enginesAvailable)
                    Menu {
                        Button("编辑场景…") { store.profileToEdit = profile }
                        Button("复制场景") { store.selectProfile(profile.id); store.duplicateProfile() }
                        Divider()
                        Button("上移") { store.moveProfile(profile.id, direction: -1) }.disabled(store.configuration.profiles.first?.id == profile.id)
                        Button("下移") { store.moveProfile(profile.id, direction: 1) }.disabled(store.configuration.profiles.last?.id == profile.id)
                        Divider()
                        Button("删除场景…", role: .destructive) { deleting = profile }.disabled(running)
                    } label: { Image(systemName: "ellipsis").frame(width: 22, height: 26) }
                        .menuStyle(.button).menuIndicator(.hidden).veyraAction(.icon).fixedSize().disabled(mutationDisabled)
                }.controlSize(.small)
            }.frame(minHeight: 54)
        }
    }
}

struct ProfileEditor: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State var profile: NetworkProfile
    @State private var error: String?
    @State private var creatingProxy = false
    private let original: NetworkProfile
    init(profile: NetworkProfile) { _profile = State(initialValue: profile); original = profile }
    var body: some View {
        EditorShell(title: "场景设置", subtitle: "保存到工作区，不会自动应用。", error: error, isDirty: profile != original, canSave: !profile.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !store.isReadOnly && !store.connectionActionBusy, preferredWidth: 520, preferredHeight: 480, save: save) {
            Form {
                Section("基本信息") {
                    TextField("名称", text: $profile.name).textFieldStyle(.roundedBorder)
                    LabeledContent("图标") {
                        LazyVGrid(columns: Array(repeating: GridItem(.fixed(30), spacing: 5), count: 6), spacing: 5) {
                            ForEach(profileSymbols, id: \.self) { symbol in
                                Button { profile.icon = symbol } label: {
                                    Image(systemName: symbol).font(.system(size: 14))
                                        .frame(width: 30, height: 28)
                                        .foregroundStyle((profile.icon ?? profileSymbols[0]) == symbol ? Veyra.accent : Color.secondary)
                                        .background((profile.icon ?? profileSymbols[0]) == symbol ? Veyra.accent.opacity(0.12) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                                }.buttonStyle(.plain).accessibilityLabel("场景图标 \(symbol)")
                                    .accessibilityAddTraits((profile.icon ?? profileSymbols[0]) == symbol ? .isSelected : [])
                            }
                        }.fixedSize()
                    }
                    Picker("颜色", selection: Binding(get: { profile.tint == "green" ? "blue" : (profile.tint ?? "blue") }, set: { profile.tint = $0 })) {
                        Text("蓝色").tag("blue"); Text("橙色").tag("orange"); Text("粉色").tag("pink"); Text("石墨").tag("gray")
                    }
                }
                if !store.managesSystemProxy {
                  Section("默认连接") {
                    Picker("方式", selection: $profile.defaultAction) {
                        ForEach(RouteAction.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.pickerStyle(.segmented)
                        .help("仅用于没有匹配到分流规则的连接；规则和 DNS 在各自页面管理。")
                    if profile.defaultAction == .proxy {
                        LabeledContent("当前节点") {
                            Text(profile.defaultProxyGroup?.name ?? store.proxyName(profile.defaultProxyID)).lineLimit(1).truncationMode(.middle)
                                .help("沿用已选节点。可在代理页切换，或展开高级选项指定其他节点。")
                        }
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("当前出口 \(profile.defaultProxyGroup?.name ?? store.proxyName(profile.defaultProxyID))")
                        DisclosureGroup("高级选项") {
                            Picker("固定节点", selection: $profile.defaultProxyID) {
                                Text("请选择节点").tag(Optional<UUID>.none)
                                ForEach(store.configuration.proxies) { Text($0.name).tag(Optional($0.id)) }
                            }
                            DisclosureGroup("添加代理", isExpanded: $creatingProxy) {
                                ContextualProxyCreation { id in profile.defaultProxyID = id; creatingProxy = false }
                            }
                            Toggle("仅代理 TCP", isOn: $profile.defaultProxyTCPOnly)
                                .help("仅影响当前场景的默认出口，不覆盖规则。开启时不支持的 UDP 不会改为直连；HTTP / HTTPS 出口会自动开启。")
                        }
                    }
                  }
                }
            }.formStyle(.grouped).controlSize(.regular)
        }
        .onChange(of: profile.defaultAction) { _, action in
            if action == .proxy, profile.defaultProxyID == nil, profile.defaultProxyGroup == nil, let selected = store.selectedProxyID {
                profile.defaultProxyID = selected
                profile.defaultProxyTCPOnly = store.configuration.proxies.first(where: { $0.id == selected }).map { $0.kind == .http || $0.kind == .https } ?? false
            }
        }
        .onChange(of: profile.defaultProxyID) { _, id in
            if id != nil { profile.defaultProxyGroup = nil }
            if let kind = store.configuration.proxies.first(where: { $0.id == id })?.kind, kind == .http || kind == .https {
                profile.defaultProxyTCPOnly = true
            }
        }
    }
    private func save() {
        var updated = profile
        updated.name = updated.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !updated.name.isEmpty else { error = "请为配置填写一个名称。"; return }
        if updated.defaultAction != .proxy {
            updated.defaultProxyID = nil
            updated.defaultProxyGroup = nil
        }
        guard store.saveProfile(updated) else { error = store.saveError; return }
        dismiss()
    }
}

struct WelcomeView: View {
    @EnvironmentObject private var store: AppStore
    @State private var setup: SetupChoice?
    private enum SetupChoice: String, Identifiable { case manual, direct; var id: String { rawValue } }
    var body: some View {
        NativePageScroll {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    VeyraMark(size: 42, proxyEnabled: store.systemProxyEnabled)
                    VStack(alignment: .leading, spacing: 5) {
                        Text("设置第一条代理连接").font(.system(size: 23, weight: .semibold))
                        Text("用已有的订阅或节点开始，Veyra 会创建第一个场景。")
                            .font(Veyra.body).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Panel {
                    VStack(alignment: .leading, spacing: 15) {
                        setupStep("添加订阅或节点", detail: "已有 Clash 配置也可以直接导入。", icon: "square.and.arrow.down")
                        setupStep("确认默认节点", detail: "场景记录你的分流和 DNS 设置。平时可以只用一个场景。", icon: "point.3.connected.trianglepath.dotted")
                        setupStep("在概览开启代理", detail: "如果以后需要让某个应用直连，再到「规则」添加例外。", icon: "power")
                        Divider()
                        HStack(spacing: 10) {
                            Button { store.showSubscriptionImport = true } label: {
                                Label("添加订阅…", systemImage: "antenna.radiowaves.left.and.right")
                            }.veyraAction(.primary)
                            Button("导入节点…") { store.showNodeImport = true }.veyraAction()
                            Spacer()
                            Menu("其他方式") {
                                Button("导入 Clash 规则…") { store.showClashMigration = true }
                                Button("手动添加代理…") { setup = .manual }
                                Button("先创建场景…") { setup = .direct }
                            }.menuStyle(.button).veyraAction().fixedSize()
                        }.disabled(store.isReadOnly || store.connectionActionBusy)
                    }
                }
                Button("先看看示例") { store.enterExampleMode() }.buttonStyle(.link)
                    .disabled(store.isReadOnly || store.connectionActionBusy)
            }.frame(maxWidth: 560, alignment: .leading).padding(.vertical, 20).padding(.horizontal, Veyra.pageGutter).frame(maxWidth: .infinity)
        }.sheet(item: $setup) { choice in ManualSetupSheet(direct: choice == .direct).environmentObject(store) }
    }
    private func setupStep(_ title: String, detail: String, icon: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            IconTile(icon: icon, size: 30)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).fontWeight(.semibold)
                Text(detail).font(Veyra.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct ManualSetupSheet: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    let direct: Bool
    @State private var name = "默认场景"
    @State private var proxy = ProxyEndpoint(name: "", host: "")
    @State private var port = "1080"
    @State private var password = ""
    @State private var dns = "tls://223.5.5.5"
    @State private var customDNS = ""
    @State private var error: String?
    var body: some View {
        EditorShell(title: direct ? "创建第一个场景" : "添加第一个代理", subtitle: "选好默认 DNS 后保存。以后可以为不同场景单独设置。", error: error, isDirty: true, save: save) {
            Form {
                Section("配置") { TextField("配置名称", text: $name) }
                if !direct {
                    Section("代理服务器") {
                        TextField("节点名称", text: $proxy.name)
                        Picker("协议", selection: $proxy.kind) {
                            ForEach([ProxyKind.socks5, .http, .https], id: \.self) { Text($0.rawValue.uppercased()).tag($0) }
                        }
                        TextField("服务器地址", text: $proxy.host)
                        TextField("端口", text: $port)
                        TextField("用户名（可选）", text: $proxy.username)
                        SecureField("密码（可选）", text: $password)
                    }
                }
                Section("域名解析") { DefaultDNSPicker(selection: $dns, custom: $customDNS) }
            }.formStyle(.grouped)
        }
    }
    private func save() {
        let resolvers = dns == "custom" ? customDNS.split(separator: "\n").map(String.init) : [dns]
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { error = "请填写配置名称。"; return }
        if !direct {
            guard let number = Int(port), (1...65535).contains(number) else { error = "端口必须是 1-65535 之间的整数。"; return }
            proxy.port = number
            if let help = proxyFieldError(proxy) { error = help; return }
        }
        create(resolvers)
    }
    private func create(_ resolvers: [String]) {
        guard store.createInitialProfile(name: name, icon: direct ? "globe" : "network", proxy: direct ? nil : proxy, password: password, dnsResolvers: resolvers) else { error = store.saveError; return }
        password = ""; dismiss()
    }
}
