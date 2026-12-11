import SwiftUI
import NetworkPolicy
#if DEBUG
import AppKit
import QuartzCore
#endif

struct ContentView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @SceneStorage("veyra.sidebar.visible") private var showsSidebar = true
    @SceneStorage("veyra.sidebar.width") private var sidebarWidth = 184.0
    @GestureState private var sidebarDrag: CGFloat = 0
    @State private var confirmRecovery = false

    var body: some View {
        NavigationStack {
            HStack(spacing: 0) {
                // Keep the column at its full layout width. Only its visible
                // frame changes, so reopening does not rebuild the rows.
                sidebar
                    .frame(width: displayedSidebarWidth)
                    .overlay(alignment: .trailing) { sidebarDivider }
                    .frame(width: showsSidebar ? displayedSidebarWidth : 0, alignment: .trailing)
                    .clipped()
                    .allowsHitTesting(showsSidebar)
                    .disabled(!showsSidebar)
                    .accessibilityHidden(!showsSidebar)
                Group {
                    if store.needsSetup { WelcomeView() }
                    else {
                        switch store.section {
                        case .overview, .runtime: OverviewView()
                        case .proxies: ProxiesView()
                        case .rules: RulesView()
                        case .dns: DNSPoliciesView()
                        case .profiles: ProfilesView()
                        case .automation: AutomationView()
                        case .diagnostics: DiagnosticsView()
                        case .traffic: TrafficView()
                        case .activity: ActivityView()
                        case .settings: SettingsView()
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Veyra.canvas)
                .safeAreaInset(edge: .top, spacing: 0) {
                    if store.isSampleWorkspace { sampleStrip }
                }
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    if let error = store.saveError, presentation.wrappedValue == nil {
                        HStack(alignment: .top, spacing: 12) {
                            Label(error, systemImage: "exclamationmark.circle.fill")
                                .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 8)
                            Button { store.saveError = nil } label: { Image(systemName: "xmark") }
                                .buttonStyle(.plain).foregroundStyle(.secondary).accessibilityLabel("关闭保存错误")
                        }.font(Veyra.caption).padding(14).frame(maxWidth: .infinity, alignment: .leading)
                            .background(Veyra.surface).overlay(alignment: .top) { Divider() }
                    }
                }
            }.background(Veyra.canvas)
            .navigationTitle(store.needsSetup ? "欢迎使用 Veyra" : store.section.title)
            .toolbar { workspaceToolbar }
        }
        .font(Veyra.body).tint(Veyra.accent)
        .onAppear {
            AppDelegate.runtimeStore = store
            DevelopmentChecks.captureIfRequested(store: store)
        }
        #if DEBUG
        .task {
            if CommandLine.arguments.contains("--sidebar-animation-check") { await checkSidebarAnimation() }
        }
        #endif
        .sheet(item: presentation) { sheet in
            Group {
                switch sheet {
                case .rule(let value): RuleEditor(rule: value)
                case .dns(let value): DNSPolicyEditor(policy: value)
                case .proxy(let value): ProxyEditor(proxy: value)
                case .profile(let value): ProfileEditor(profile: value)
                case .nodeImport: SingleImportFlowSheet()
                case .configuration: ConfigurationPreviewView()
                case .workspaceImport: WorkspaceImportReview()
                case .clashMigration: ClashMigrationView()
                }
            }.environmentObject(store)
        }
        .alert("操作未完成", isPresented: Binding(get: { store.errorMessage != nil }, set: { if !$0 { store.errorMessage = nil } })) {
            Button("好") { store.errorMessage = nil }
        } message: { Text(store.errorMessage ?? "") }
        .confirmationDialog("新建本地工作区？", isPresented: $confirmRecovery, titleVisibility: .visible) {
            Button("新建工作区", role: .destructive) { store.recoverWithNewWorkspace() }
            Button("取消", role: .cancel) {}
        } message: { Text("将退出只读恢复模式。原始文件会由恢复流程保留，不会启动代理。") }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                VeyraMark(size: 29, proxyEnabled: store.systemProxyEnabled)
                Text("Veyra").font(.system(size: 18, weight: .semibold))
                Spacer()
            }.padding(.horizontal, 15).padding(.top, 17).padding(.bottom, 15)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    sidebarRow(.overview)
                    sidebarSection("工作区", [.proxies, .rules, .dns, .profiles, .automation])
                    sidebarSection("监控", [.diagnostics, .traffic, .activity])
                    sidebarRow(.settings)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
            }
            .onMoveCommand(perform: moveSidebarSelection)
            VStack(alignment: .leading, spacing: 6) {
                if store.isReadOnly && !store.isSampleWorkspace {
                    Button("新建工作区…") { confirmRecovery = true }.buttonStyle(.link)
                }
                HStack(spacing: 6) {
                    Circle().fill(sessionColor).frame(width: 6, height: 6)
                    Text(runtimeContextDescription(store)).lineLimit(1)
                }.font(Veyra.caption.weight(.medium)).foregroundStyle(.secondary)
                    .padding(.horizontal, 9).padding(.vertical, 5)
                    .background(Veyra.insetSurface, in: Capsule())
                    .help(store.runtimeTitle)
            }.fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 12).padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
        }.veyraNavigationSurface(cornerRadius: 18)
            .overlay(RoundedRectangle(cornerRadius: 18)
                .strokeBorder(.white.opacity(colorScheme == .dark ? 0.09 : 0.82), lineWidth: 0.75)
                .allowsHitTesting(false))
            .shadow(color: .black.opacity(colorScheme == .dark ? 0.17 : 0.065), radius: 10, x: 0, y: 4)
            .padding(.leading, 9).padding(.trailing, 4).padding(.vertical, 9)
    }

    private var displayedSidebarWidth: CGFloat {
        clampSidebarWidth(sidebarWidth + sidebarDrag)
    }

    private func clampSidebarWidth(_ width: CGFloat) -> CGFloat { min(232, max(164, width)) }

    private var sidebarDivider: some View {
        Rectangle()
            .fill(.clear)
            .frame(width: 8)
            .contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: 1, coordinateSpace: .global)
                .updating($sidebarDrag) { value, position, _ in position = value.translation.width }
                .onEnded { value in
                    sidebarWidth = clampSidebarWidth(sidebarWidth + value.translation.width)
                })
            .accessibilityLabel("侧边栏宽度")
            .accessibilityValue("\(Int(displayedSidebarWidth)) 点")
            .accessibilityAdjustableAction { direction in
                switch direction {
                case .increment: sidebarWidth = clampSidebarWidth(sidebarWidth + 8)
                case .decrement: sidebarWidth = clampSidebarWidth(sidebarWidth - 8)
                @unknown default: break
                }
            }
    }

    private func sidebarSection(_ title: String, _ sections: [AppSection]) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(Veyra.caption).foregroundStyle(.secondary)
                .padding(.leading, 10)
                .accessibilityAddTraits(.isHeader)
            ForEach(sections) { sidebarRow($0) }
        }
    }

    private func moveSidebarSelection(_ direction: MoveCommandDirection) {
        guard showsSidebar, !store.needsSetup else { return }
        let sections: [AppSection] = [.overview, .proxies, .rules, .dns, .profiles, .automation, .diagnostics, .traffic, .activity, .settings]
        guard let current = sections.firstIndex(of: store.section == .runtime ? .overview : store.section) else { return }
        let next: Int
        switch direction {
        case .up: next = current - 1
        case .down: next = current + 1
        default: return
        }
        if sections.indices.contains(next) { store.section = sections[next] }
    }

    private var sessionColor: Color {
        switch store.networkAccess.phase {
        case .verifiedLocal, .verifiedSystem: Veyra.accent
        case .failed, .systemSetupRequired, .protectedDisconnected: .orange
        case .preparing, .verifyingProxy, .verifyingRoute, .retrying, .preparingSystem, .verifyingSystem, .unlockingNetwork: Veyra.accent
        case .inactive, .localReady, .systemReadyUnverified: .secondary
        }
    }

    private func sidebarRow(_ section: AppSection) -> some View {
        let selected = (store.section == .runtime ? .overview : store.section) == section
        return Button { store.section = section } label: {
            Label {
                Text(section.title).font(.system(size: 13, weight: selected ? .semibold : .medium))
            } icon: {
                Image(systemName: section.icon).font(.system(size: 14)).frame(width: 20)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .foregroundStyle(selected ? Color.white : Color.primary)
        }
        .buttonStyle(VeyraControlStyle(appearance: selected ? .navigationSelection : .quiet, height: 32, horizontalPadding: 10))
        .accessibilityAddTraits(selected ? .isSelected : [])
        .disabled(store.needsSetup && section != .overview)
    }

    @ToolbarContentBuilder private var workspaceToolbar: some ToolbarContent {
        ToolbarItem(placement: .navigation) {
            let title = showsSidebar ? "收起侧边栏" : "展开侧边栏"
            Button {
                setSidebarVisible(!showsSidebar)
            } label: {
                Label(title, systemImage: "sidebar.left")
            }
            .labelStyle(.iconOnly)
            .help(title)
            .keyboardShortcut("s", modifiers: [.control, .command])
        }
        ToolbarItem(placement: .automatic) {
            if case .installing(let status) = store.releaseUpdate {
                ProgressView().controlSize(.small).help(status).accessibilityLabel(status)
            } else if let update = store.releaseUpdate.candidate, !store.isSampleWorkspace {
                Button { Task { await store.installAvailableUpdate() } } label: {
                    Label("更新至 \(update.manifest.version)", systemImage: "arrow.down.circle")
                }.help(store.releaseUpdate.status ?? "安装新版 Veyra")
                    .disabled(store.isReadOnly || store.connectionActionBusy)
            }
        }
        ToolbarItem(placement: .primaryAction) {
            if !store.needsSetup {
                Menu {
                    Button("查看配置…") { store.showConfiguration = true }
                    Divider()
                    Button("导入 Clash 规则…") { store.showClashMigration = true }
                        .disabled(store.isReadOnly || store.importBusy || store.runtimeOperation || store.bulkCommitInFlight)
                    Button("恢复 Veyra 配置备份…") { store.importConfiguration() }
                        .disabled(store.isReadOnly || store.importBusy || store.runtimeOperation || store.bulkCommitInFlight)
                    Button("备份 Veyra 配置…") { store.exportConfiguration() }
                } label: { Label("更多操作", systemImage: "ellipsis.circle") }.menuIndicator(.hidden)
            }
        }
    }

    private func setSidebarVisible(_ visible: Bool, completion: @escaping () -> Void = {}) {
        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.22)) {
            showsSidebar = visible
        } completion: {
            completion()
        }
    }

    #if DEBUG
    @MainActor private func checkSidebarAnimation() async {
        NSApp.activate(ignoringOtherApps: true)
        guard let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }), !reduceMotion else {
            print("SKIP sidebar animation check: no visible window or Reduce Motion is enabled")
            exit(2)
        }
        let original = showsSidebar
        showsSidebar = false
        let sample = SidebarFrameSample()
        let link = window.displayLink(target: sample, selector: #selector(SidebarFrameSample.frame(_:)))
        link.add(to: .main, forMode: .common)
        try? await Task.sleep(for: .milliseconds(250))
        var expand: [Double] = [], collapse: [Double] = []
        for _ in 0..<5 {
            for visible in [true, false] {
                sample.times = [CACurrentMediaTime()]
                await withCheckedContinuation { continuation in
                    setSidebarVisible(visible) { continuation.resume() }
                }
                sample.times.append(CACurrentMediaTime())
                let longest = zip(sample.times, sample.times.dropFirst()).map { ($1 - $0) * 1000 }.max() ?? 0
                if visible { expand.append(longest) } else { collapse.append(longest) }
                try? await Task.sleep(for: .milliseconds(100))
            }
        }
        link.invalidate()
        showsSidebar = original
        print(String(format: "Sidebar main-thread frame gaps, 5 cycles: first expand %.1f ms, expand median %.1f ms, collapse median %.1f ms",
                     expand[0], expand.sorted()[2], collapse.sorted()[2]))
        exit(0)
    }

    @MainActor private final class SidebarFrameSample: NSObject {
        var times: [CFTimeInterval] = []
        @objc func frame(_ displayLink: CADisplayLink) { times.append(CACurrentMediaTime()) }
    }
    #endif
    private var sampleStrip: some View {
        HStack(spacing: 8) {
            Image(systemName: "eye")
            Text("示例工作区").fontWeight(.medium)
            Text("修改不保存，不建立真实连接").foregroundStyle(.secondary)
            Spacer()
            Button("退出示例") { store.leaveExampleMode() }.veyraAction()
        }.font(Veyra.caption).padding(.horizontal, Veyra.pageGutter).padding(.vertical, 7)
            .background(Veyra.accent.opacity(0.05)).overlay(alignment: .bottom) { Divider() }
    }

    private enum Sheet: Identifiable {
        case rule(RoutingRule), dns(DNSPolicy), proxy(ProxyEndpoint), profile(NetworkProfile)
        case nodeImport, configuration, workspaceImport, clashMigration
        var id: String {
            switch self {
            case .rule(let value): "rule-\(value.id)"
            case .dns(let value): "dns-\(value.id)"
            case .proxy(let value): "proxy-\(value.id)"
            case .profile(let value): "profile-\(value.id)"
            case .nodeImport: "node-import"
            case .configuration: "configuration"
            case .workspaceImport: "workspace-import"
            case .clashMigration: "clash-migration"
            }
        }
    }
    private var presentation: Binding<Sheet?> {
        Binding(get: {
            if let value = store.ruleToEdit { return .rule(value) }
            if let value = store.dnsToEdit { return .dns(value) }
            if let value = store.proxyToEdit { return .proxy(value) }
            if let value = store.profileToEdit { return .profile(value) }
            if store.showClashMigration { return .clashMigration }
            if store.showNodeImport || store.showSubscriptionImport { return .nodeImport }
            if store.showConfiguration { return .configuration }
            if store.showImportConfirmation { return .workspaceImport }
            return nil
        }, set: { value in
            guard value == nil else { return }
            store.ruleToEdit = nil; store.dnsToEdit = nil; store.proxyToEdit = nil; store.profileToEdit = nil
            if store.showNodeImport || store.showSubscriptionImport { store.cancelNodeImport() }
            store.showConfiguration = false
            store.showClashMigration = false
            store.showImportConfirmation = false; store.pendingImport = nil
        })
    }
}

@MainActor
private func runtimeContextDescription(_ store: AppStore) -> String {
    if store.isReadOnly { return "只读工作区" }
    if store.isSampleWorkspace { return "示例工作区" }
    if store.runtimeOperation { return "正在更新连接" }
    if store.runtimeStatus?.state == .unknown { return "状态未确认" }
    switch store.networkAccess.phase {
    case .verifiedLocal: return store.managesSystemProxy ? "代理已连通" : "本地链路已验证"
    case .verifiedSystem: return "系统链路已验证"
    case .failed: return "链路待检查"
    case .retrying: return "正在重试链路检查"
    case .preparing, .verifyingProxy, .verifyingRoute, .preparingSystem, .verifyingSystem: return "正在验证连接"
    case .localReady: return store.managesSystemProxy ? "代理已开启，待验证网络" : "本地入口就绪"
    case .systemReadyUnverified: return "系统已接入，待验证"
    case .systemSetupRequired: return "需要设置系统接入"
    case .protectedDisconnected: return "已断开，保护仍保留"
    case .unlockingNetwork: return "正在解锁网络"
    case .inactive: return "尚未连接"
    }
}

// Page-local only: selecting the editing scene never applies it to a running session.
// Rules, DNS and Proxies share this control; unrelated pages have no global context bar.
struct EditingSceneSelector: View {
    @EnvironmentObject private var store: AppStore
    private var differentRunningScene: Bool {
        store.hasActiveRuntime && store.appliedProfile?.id != store.profile?.id
    }
    var body: some View {
        HStack(spacing: 7) {
            Menu {
                ForEach(store.configuration.profiles) { profile in
                    Button { store.selectProfile(profile.id) } label: {
                        if store.configuration.selectedProfileID == profile.id {
                            Label(profile.name, systemImage: "checkmark")
                        } else { Text(profile.name) }
                    }
                }
            } label: {
                Label(store.editingProfileName, systemImage: "square.stack.3d.up")
                    .lineLimit(1).truncationMode(.middle)
            }
            .menuStyle(.borderlessButton)
            .frame(maxWidth: 230, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
            .disabled(store.isReadOnly || store.connectionActionBusy || store.bulkCommitInFlight)
            .help("编辑场景：\(store.editingProfileName)。选择只切换编辑对象，不会应用。")
            .accessibilityLabel("编辑场景：\(store.editingProfileName)")
            if differentRunningScene {
                Image(systemName: "arrow.triangle.branch").foregroundStyle(.orange)
                    .help("正在运行：\(store.runningProfileName)")
                    .accessibilityLabel("编辑与运行场景不同")
            } else if !store.managesSystemProxy && store.hasUnappliedChanges {
                Image(systemName: "pencil.circle").foregroundStyle(.orange)
                    .help("此场景有未应用的更改；请到概览应用并验证。")
                    .accessibilityLabel("有未应用的更改")
            }
            if store.isReadOnly {
                Image(systemName: "lock").foregroundStyle(.secondary).accessibilityLabel("只读")
            }
        }.font(Veyra.caption).controlSize(.small)
    }
}

struct WorkspaceImportReview: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        EditorShell(title: "恢复 Veyra 配置备份", subtitle: "查看备份包含的内容，再决定是否替换当前配置。", error: store.saveError, saveTitle: "替换并恢复", save: {
            if store.confirmImport() { dismiss() }
        }) {
            Form {
                if let imported = store.pendingImport {
                    Section("文件包含") {
                        LabeledContent("场景", value: "\(imported.profiles.count) 个")
                        LabeledContent("代理节点", value: "\(imported.proxies.count) 个")
                        LabeledContent("规则", value: "\(imported.profiles.reduce(0) { $0 + $1.rules.count }) 条")
                        LabeledContent("DNS 设置", value: "\(imported.profiles.reduce(0) { $0 + $1.dnsPolicies.count }) 项")
                        ForEach(imported.profiles) { Text($0.name) }
                    }
                    Section {
                        Label("恢复会替换所有已保存的场景、规则和节点设置。", systemImage: "exclamationmark.triangle")
                        Text("备份会省略节点密码和订阅链接。恢复后可能需要重新填写。")
                            .foregroundStyle(.secondary)
                        Button("先备份当前配置…") { store.exportConfiguration() }.veyraAction()
                    }
                }
            }.formStyle(.grouped)
        }
    }
}
