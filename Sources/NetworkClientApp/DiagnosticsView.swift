import AppKit
import SwiftUI
import NetworkPolicy
import NetworkRuntime

struct DiagnosticsView: View {
    @EnvironmentObject private var store: AppStore
    @State private var showsRuleCheck = false
    @State private var search = ""
    @State private var application: String?
    @State private var selected: RuntimeConnection?

    var body: some View {
        let all = store.trafficHistory.connections
        let presentation = MonitorPresentation(store: store)
        let apps = Dictionary(grouping: all.map { MonitorApplication.resolve($0.process) }, by: \.id)
            .compactMap { $0.value.first }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        let rows = all.filter { row in
            let app = MonitorApplication.resolve(row.process)
            return (application == nil || app.id == application) &&
                (search.isEmpty || [row.host, row.destination, app.name, MonitorPresentation.rule(row.rule),
                                    presentation.route(row.chain).title].contains { $0.localizedCaseInsensitiveContains(search) })
        }
        VStack(alignment: .leading, spacing: Veyra.sectionGap) {
            HStack {
                Button {
                    showsRuleCheck.toggle()
                } label: {
                    Label(showsRuleCheck ? "返回连接" : "规则检查", systemImage: showsRuleCheck ? "arrow.left" : "checkmark.shield")
                }.veyraAction()
                Spacer(minLength: 10)
                if !showsRuleCheck {
                    SearchField(prompt: "搜索域名、应用或出口", text: $search).frame(maxWidth: 260)
                }
            }.controlSize(.regular)
            if showsRuleCheck {
                RuleCheckView()
            } else {
                HStack(spacing: 10) {
                    MonitorFilterButton(title: "应用", icon: "square.grid.2x2",
                        options: apps.map { .init(id: $0.id, name: $0.name, path: $0.bundlePath) }, selection: $application)
                    Text(store.trafficHistory.connectionSummary(displayedCount: rows.count, filtered: hasFilters))
                        .font(Veyra.caption.weight(.medium)).lineLimit(1)
                    Spacer()
                    TrafficSampleStatus()
                    Button { store.section = .settings } label: { Image(systemName: "slider.horizontal.3") }
                        .veyraAction(.icon).help("采样设置").accessibilityLabel("采样设置")
                    Button { Task { await store.refreshTraffic() } } label: { Image(systemName: "arrow.clockwise") }
                        .veyraAction(.icon).help("刷新连接").accessibilityLabel("刷新连接").disabled(!store.canSampleTraffic)
                }.controlSize(.small)
                Panel(padding: 0) {
                    VStack(spacing: 0) {
                        HStack {
                            Text("连接目标").frame(maxWidth: .infinity, alignment: .leading)
                            Text("出口").frame(width: 112, alignment: .leading)
                            Text("流量").frame(width: 106, alignment: .trailing)
                        }.font(Veyra.caption.weight(.medium)).foregroundStyle(.secondary)
                            .padding(.horizontal, 14).padding(.vertical, 9)
                        Divider()
                        if rows.isEmpty {
                            EmptyState(icon: "point.3.connected.trianglepath.dotted",
                                       title: hasFilters ? "没有匹配的连接" : "暂无连接", detail: emptyDetail)
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        } else {
                            NativePageScroll {
                                LazyVStack(spacing: 0) {
                                    ForEach(rows) { row in
                                        connectionRow(row, route: presentation.route(row.chain))
                                        Divider().padding(.leading, 51)
                                    }
                                }
                            }
                        }
                    }
                }
                HStack {
                    Text(store.trafficScopeDescription)
                    Spacer()
                    if hasFilters { Button("清除筛选") { search = ""; application = nil }.veyraAction() }
                }.font(Veyra.caption).foregroundStyle(.secondary)
            }
        }.font(Veyra.body).padding(Veyra.pageGutter)
            .sheet(item: $selected) { row in
                ConnectionDetails(row: row, route: presentation.route(row.chain))
            }
    }

    private var hasFilters: Bool { !search.isEmpty || application != nil }
    private var emptyDetail: String {
        if hasFilters { return "更换筛选条件或搜索词。" }
        if !store.configuration.preferences.connectionMonitoringEnabled { return "连接采样已在网络设置中关闭。" }
        if !store.hasActiveRuntime { return "开始代理后，这里会显示经过 Veyra 的连接。" }
        return "等待应用发起连接。"
    }

    private func connectionRow(_ row: RuntimeConnection, route: MonitorRoute) -> some View {
        let app = MonitorApplication.resolve(row.process)
        return Button { selected = row } label: {
            HStack(spacing: 10) {
                ApplicationGlyph(path: app.bundlePath, size: 25)
                VStack(alignment: .leading, spacing: 4) {
                    Text(row.host.isEmpty ? row.destination : row.host).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                    Text("\(app.name) · \(MonitorPresentation.rule(row.rule))")
                        .font(Veyra.caption).foregroundStyle(.secondary).lineLimit(1)
                }.frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .leading, spacing: 3) {
                    if let action = route.action { RuleActionBadge(action: action) }
                    if route.title != route.kind {
                        Text(route.title).font(Veyra.caption).lineLimit(1).foregroundStyle(.secondary)
                    } else if route.action == nil {
                        Text(route.kind).font(Veyra.caption).foregroundStyle(.secondary)
                    }
                }.frame(width: 110, alignment: .leading)
                VStack(alignment: .trailing, spacing: 4) {
                    Label(AppStore.byteText(row.upload), systemImage: "arrow.up")
                    Label(AppStore.byteText(row.download), systemImage: "arrow.down")
                }.font(Veyra.caption).monospacedDigit().foregroundStyle(.secondary)
                    .frame(width: 86, alignment: .trailing)
                    .accessibilityLabel("上传 \(AppStore.byteText(row.upload))，下载 \(AppStore.byteText(row.download))")
                Image(systemName: "chevron.right").font(.system(size: 9)).foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }.padding(.horizontal, 14).padding(.vertical, 9).contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityHint("打开连接详情")
    }
}

private struct ConnectionDetails: View {
    @Environment(\.dismiss) private var dismiss
    let row: RuntimeConnection
    let route: MonitorRoute

    var body: some View {
        let app = MonitorApplication.resolve(row.process)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                ApplicationGlyph(path: app.bundlePath, size: 34)
                VStack(alignment: .leading, spacing: 4) {
                    Text(row.host.isEmpty ? row.destination : row.host).font(.headline)
                    Text(app.name).font(Veyra.caption).foregroundStyle(.secondary)
                }.textSelection(.enabled)
                Spacer()
                if let action = route.action { RuleActionBadge(action: action) }
            }
            Divider()
            LabeledContent("地址", value: "\(row.destination):\(row.port)")
            LabeledContent("规则", value: MonitorPresentation.rule(row.rule))
            LabeledContent("出口", value: route.title)
            LabeledContent("上传 · 下载", value: "\(AppStore.byteText(row.upload)) · \(AppStore.byteText(row.download))")
            DisclosureGroup("连接详情") {
                VStack(alignment: .leading, spacing: 5) {
                    if !row.process.isEmpty { Text(row.process) }
                    if !row.rule.isEmpty { Text(row.rule) }
                    if !row.chain.isEmpty { Text(row.chain.joined(separator: " → ")) }
                }.font(Veyra.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.top, 5)
            }
            HStack { Spacer(); Button("完成") { dismiss() }.veyraAction(.primary).keyboardShortcut(.defaultAction) }
        }.textSelection(.enabled).padding(20).frame(width: 440)
    }
}

private struct RuleCheckView: View {
    @EnvironmentObject private var store: AppStore
    @State private var domain = ""
    @State private var ip = ""
    @State private var port = "443"
    @State private var transport: TrafficProtocol = .tcp
    @State private var decision: PolicyDecision?
    @State private var error: String?
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Veyra.sectionGap) {
                Panel {
                    VStack(alignment: .leading, spacing: 18) {
                        Text("检查当前编辑配置的匹配结果").font(.system(size: 15, weight: .semibold))
                        Text("纯本地规则计算，不发送 DNS 或网络请求，也不验证远端可达性。")
                            .foregroundStyle(.secondary)
                        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 12) {
                            GridRow { Text("域名"); TextField("例如 example.org", text: $domain).textFieldStyle(.roundedBorder) }
                            GridRow { Text("目标 IP"); TextField("可选", text: $ip).textFieldStyle(.roundedBorder) }
                            GridRow { Text("端口"); TextField("443", text: $port).textFieldStyle(.roundedBorder).frame(width: 100) }
                            GridRow {
                                Text("协议")
                                Picker("协议", selection: $transport) { Text("TCP").tag(TrafficProtocol.tcp); Text("UDP").tag(TrafficProtocol.udp) }
                                    .labelsHidden().frame(width: 120)
                            }
                        }
                        InlineError(message: error)
                        HStack { Spacer(); Button("检查规则") { check() }.veyraAction(.primary) }
                    }
                }
                if let decision {
                    Panel {
                        VStack(alignment: .leading, spacing: 16) {
                            HStack {
                                Text("匹配结果").fontWeight(.semibold)
                                Spacer()
                                if decision.requiresEngine { Text("需引擎验证").foregroundStyle(.secondary) }
                                else { ActionLabel(action: decision.action) }
                            }
                            QuietRow(title: "规则", value: decision.ruleName)
                            if !decision.requiresEngine {
                                QuietRow(title: "代理", value: decision.action == .proxy ? store.proxyName(decision.proxyID) : "不使用代理")
                            }
                            QuietRow(title: "DNS", value: store.dnsName(decision.dnsPolicyID))
                            Text(decision.explanation).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                }
            }
        }
    }
    private func check() {
        guard let profile = store.profile else { return }
        guard !domain.isEmpty || !ip.isEmpty else { error = "请填写域名或目标 IP。"; return }
        guard let portNumber = Int(port), (1...65535).contains(portNumber) else { error = "端口必须是 1-65535 之间的整数。"; return }
        guard !domain.contains("://"), !domain.contains("/") else { error = "域名不应包含协议前缀或路径。"; return }
        error = nil
        decision = PolicyMatcher.evaluate(request: RequestContext(domain: domain, destinationIP: ip, port: portNumber, transport: transport), profile: profile)
    }
}

struct ConfigurationPreviewView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var tab = "Mihomo"
    private var result: Result<CompiledConfiguration, Error> {
        Result {
            guard let profile = store.profile else { throw PreviewError.noProfile }
            return try ConfigurationCompiler.compile(profile: store.runtimeProfile(profile), proxies: store.configuration.proxies, listeners: store.configuration.preferences.listeners)
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                VStack(alignment: .leading, spacing: 7) {
                    Text("配置预览").font(.system(size: 21, weight: .semibold))
                    Text("\(store.editingProfileName)，凭据已隐藏。").foregroundStyle(.secondary)
                }
                Spacer()
            }
            Picker("配置类型", selection: $tab) { Text("Mihomo").tag("Mihomo"); Text("CoreDNS").tag("CoreDNS") }.pickerStyle(.segmented)
            switch result {
            case .success(let compiled):
                ScrollView([.vertical, .horizontal]) {
                    Text(tab == "Mihomo" ? compiled.mihomo : compiled.coreDNS)
                        .font(.system(size: 12, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .topLeading).padding(16)
                }.background(Veyra.surface, in: RoundedRectangle(cornerRadius: 9))
                DisclosureGroup("校验说明") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("这是脱敏预览，不能代替真实服务校验。")
                        ForEach(Array(compiled.warnings.enumerated()), id: \.offset) { _, warning in Text(warning) }
                    }.font(Veyra.caption).foregroundStyle(.secondary).padding(.top, 8)
                }
                HStack {
                    Text("预览不会启动代理").font(Veyra.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("复制脱敏配置") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(tab == "Mihomo" ? compiled.mihomo : compiled.coreDNS, forType: .string)
                    }.veyraAction()
                    Button("完成") { dismiss() }.veyraAction(.primary).keyboardShortcut(.defaultAction)
                }
            case .failure(let error):
                VStack(alignment: .leading, spacing: 14) {
                    Label("请先修正配置", systemImage: "exclamationmark.circle").font(.headline)
                    Text(error.localizedDescription).textSelection(.enabled).foregroundStyle(.secondary)
                    Spacer()
                    HStack { Spacer(); Button("关闭") { dismiss() }.veyraAction(.primary).keyboardShortcut(.defaultAction) }
                }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }.font(Veyra.body).padding(24).frame(width: 800, height: 650).background(Veyra.canvas)
    }
    enum PreviewError: LocalizedError {
        case noProfile
        var errorDescription: String? { "请先选择一份配置。" }
    }
}
