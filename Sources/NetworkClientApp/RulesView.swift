import SwiftUI
import NetworkPolicy

enum RuleTarget: String, CaseIterable, Identifiable {
    case application, domain, ip, other
    var id: Self { self }

    init(_ kind: MatchKind) {
        switch kind {
        case .application: self = .application
        case .domain, .domainSuffix: self = .domain
        case .ipCIDR: self = .ip
        case .all: self = .other
        }
    }

    var title: String {
        switch self { case .application: "应用"; case .domain: "域名"; case .ip: "IP 地址"; case .other: "其他" }
    }
    var icon: String {
        switch self { case .application: "app"; case .domain: "globe"; case .ip: "number"; case .other: "line.3.horizontal.decrease" }
    }
    var kind: MatchKind {
        switch self { case .application: .application; case .domain: .domainSuffix; case .ip: .ipCIDR; case .other: .all }
    }
    var addTitle: String {
        switch self { case .application: "添加应用规则"; case .domain: "添加域名规则"; case .ip: "添加 IP 规则"; case .other: "添加其他规则" }
    }
    var emptyDetail: String {
        switch self {
        case .application: "选择微信、浏览器或其他应用，指定它的连接方式。"
        case .domain: "填写网站域名，例如 example.com，并选择直连、代理或阻止。"
        case .ip: "填写单个 IP 地址或网段，例如 192.168.1.0/24。"
        case .other: "端口、协议和所有连接的规则在这里设置。"
        }
    }
}

struct RuleTargetTabs: View {
    @Binding var selection: RuleTarget?
    var counts: [RuleTarget: Int] = [:]
    var body: some View {
        HStack(spacing: 3) {
            ForEach(RuleTarget.allCases) { target in
                let current = target == selection
                Button { selection = target } label: {
                    HStack(spacing: 5) {
                        Label(target.title, systemImage: target.icon)
                        if let count = counts[target], count > 0 {
                            Text(count.formatted()).monospacedDigit().foregroundStyle(.secondary)
                        }
                    }.font(Veyra.caption.weight(current ? .semibold : .medium))
                        .lineLimit(1).padding(.horizontal, 7).padding(.vertical, 6)
                        .frame(maxWidth: .infinity)
                        .foregroundStyle(current ? Veyra.accent : Color.primary)
                        .background(current ? Veyra.accent.opacity(0.13) : Color.clear, in: RoundedRectangle(cornerRadius: 5))
                        .contentShape(Rectangle())
                }.buttonStyle(.plain).accessibilityAddTraits(current ? .isSelected : [])
            }
        }.padding(3).background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 7))
    }
}

struct RulesView: View {
    @EnvironmentObject private var store: AppStore
    @State private var target: RuleTarget? = .application
    @State private var search = ""
    @State private var deleting: RoutingRule?
    private var filtered: [RoutingRule] {
        store.sortedRules.filter { rule in
            (target == nil || RuleTarget(rule.match.kind) == target) && (search.isEmpty || rule.name.localizedCaseInsensitiveContains(search) || rule.match.value.localizedCaseInsensitiveContains(search))
        }
    }
    var body: some View {
        SceneWorkspace {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text(store.editingProfileName).font(.headline).lineLimit(1)
                    Spacer(minLength: 4)
                    Button { store.showClashMigration = true } label: { Image(systemName: "square.and.arrow.down") }
                        .help("导入 Clash 规则").accessibilityLabel("导入 Clash 规则")
                        .disabled(store.isReadOnly || store.connectionActionBusy || store.importBusy)
                    Button { addRule() } label: { Label(target?.addTitle ?? "添加规则", systemImage: "plus") }
                        .disabled(editingDisabled).buttonStyle(.borderedProminent)
                }.controlSize(.small)
                if let state = store.applicationTrafficState.text {
                    Text(state).font(Veyra.caption).foregroundStyle(.secondary).lineLimit(2)
                }
                RuleTargetTabs(selection: $target, counts: Dictionary(grouping: store.sortedRules) { RuleTarget($0.match.kind) }
                    .mapValues(\.count))
                HStack(spacing: 8) {
                    Text(target?.title ?? "全部规则").font(Veyra.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Spacer(minLength: 2)
                    SearchField(prompt: target.map { "搜索\($0.title)规则" } ?? "搜索全部规则", text: $search)
                        .frame(maxWidth: 185)
                    Button(target == nil ? "按类型" : "全部顺序") { target = target == nil ? .application : nil }
                        .buttonStyle(.link).controlSize(.small)
                        .help("查看不同类型规则的实际匹配顺序")
                }
                Divider()
                rulesList
                Divider()
                HStack(spacing: 6) {
                    Text("\(filtered.count) 条规则").foregroundStyle(.secondary)
                    Spacer()
                    if store.managesSystemProxy {
                        Text("默认：\(store.defaultProxyName)").foregroundStyle(.secondary).lineLimit(1)
                        Button { store.section = .proxies } label: { Image(systemName: "arrow.up.right") }
                            .buttonStyle(.link).help("前往代理页").accessibilityLabel("前往代理页")
                    } else if let profile = store.profile {
                        ActionLabel(action: profile.defaultAction)
                    }
                }.font(Veyra.caption)
            }.padding(12)
        }.font(Veyra.body).padding(Veyra.pageGutter)
            .confirmationDialog("删除规则？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
                Button("删除规则", role: .destructive) { if let rule = deleting { _ = store.deleteRule(rule.id) }; deleting = nil }
            } message: { Text(deleting?.name ?? "") }
    }
    private var editingDisabled: Bool { store.isReadOnly || store.runtimeOperation || store.bulkCommitInFlight || store.profile == nil }
    private var hasFilters: Bool { !search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    private func addRule() { store.newRule(kind: target?.kind ?? .domainSuffix) }
    private func needsApp(_ rule: RoutingRule) -> Bool { rule.match.kind == .application && rule.match.applicationBundlePath == nil }
    private var rulesList: some View {
        Group {
            if filtered.isEmpty {
                VStack(spacing: 10) {
                    EmptyState(icon: target?.icon ?? "line.3.horizontal.decrease",
                               title: hasFilters ? "没有匹配的规则" : "还没有\(target?.title ?? "")规则",
                               detail: hasFilters ? "换一个关键词试试。" : (target?.emptyDetail ?? "普通连接会使用默认出口。"))
                    Button(hasFilters ? "清除搜索" : (target?.addTitle ?? "添加规则")) {
                        if hasFilters { search = "" }
                        else { addRule() }
                    }.buttonStyle(.borderedProminent).disabled(!hasFilters && editingDisabled)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                NativePageScroll {
                    LazyVStack(spacing: 0) {
                        ForEach(filtered) { rule in
                            ruleRow(rule)
                            Divider().padding(.leading, 41)
                        }
                    }
                }
            }
        }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: filtered.isEmpty ? .center : .topLeading)
    }

    private func ruleRow(_ rule: RoutingRule) -> some View {
        let active = rule.enabled && !needsApp(rule)
        return HStack(spacing: 8) {
            Toggle("启用 \(rule.name)", isOn: Binding(get: { rule.enabled }, set: { value in
                var draft = rule
                draft.enabled = value
                _ = store.saveRule(draft)
            })).toggleStyle(.switch).controlSize(.mini).labelsHidden().disabled(editingDisabled || needsApp(rule))
            Button { store.ruleToEdit = rule } label: {
                HStack(spacing: 8) {
                    if rule.match.kind == .application {
                        ApplicationGlyph(path: rule.match.applicationBundlePath)
                    } else {
                        Image(systemName: rule.match.kind.icon).foregroundStyle(.secondary).frame(width: 23)
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text(rule.name).fontWeight(.medium).lineLimit(1)
                        Text(ruleSubtitle(rule)).font(Veyra.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }.contentShape(Rectangle()).opacity(active ? 1 : 0.65)
            }.buttonStyle(.plain).disabled(editingDisabled).accessibilityHint("编辑规则")
            VStack(alignment: .trailing, spacing: 3) {
                RuleActionBadge(action: rule.action, enabled: active)
                if rule.action == .proxy {
                    Text(store.proxyName(rule.proxyID)).font(Veyra.caption).foregroundStyle(.secondary)
                        .lineLimit(1).frame(maxWidth: 86, alignment: .trailing)
                }
            }.help(rule.action == .proxy ? store.proxyName(rule.proxyID) : rule.action.title)
            Menu {
                Button("编辑规则…") { store.ruleToEdit = rule }
                Button("提高优先级") { store.moveRule(rule.id, direction: -1) }
                Button("降低优先级") { store.moveRule(rule.id, direction: 1) }
                Divider()
                Button("删除规则…", role: .destructive) { deleting = rule }
            } label: { Image(systemName: "ellipsis").frame(width: 22, height: 20) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().disabled(editingDisabled)
                .accessibilityLabel("规则操作")
        }.padding(.vertical, 8)
    }

    private func ruleSubtitle(_ rule: RoutingRule) -> String {
        if needsApp(rule) { return "请重新选择应用" }
        if rule.match.kind == .application { return rule.captureAllAppTraffic == true ? "应用全流量" : "应用" }
        return rule.match.kind == .all ? "所有连接" : rule.match.value
    }
}

struct SceneWorkspace<Content: View>: View {
    @EnvironmentObject private var store: AppStore
    @ViewBuilder var content: Content
    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Text("场景").font(Veyra.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Spacer()
                    Button { store.section = .profiles } label: { Image(systemName: "slider.horizontal.3") }
                        .buttonStyle(.borderless).controlSize(.small)
                        .help("管理场景").accessibilityLabel("管理场景")
                }.padding(.horizontal, 6)
                NativePageScroll {
                    VStack(spacing: 4) {
                        ForEach(store.configuration.profiles) { profile in
                            let selected = store.profile?.id == profile.id
                            let running = store.hasActiveRuntime && store.appliedProfile?.id == profile.id
                            Button { store.selectProfile(profile.id) } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    Label(profile.name, systemImage: profileSymbol(profile)).lineLimit(1)
                                    if running {
                                        Text("运行中").font(Veyra.caption).foregroundStyle(selected ? Veyra.accent : .secondary)
                                            .padding(.leading, 22)
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 7).padding(.horizontal, 6)
                                .background(selected ? Veyra.accent.opacity(0.12) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                                .contentShape(Rectangle())
                            }.buttonStyle(.plain).disabled(store.isReadOnly || store.connectionActionBusy)
                                .accessibilityAddTraits(selected ? .isSelected : []).help(profile.name)
                        }
                    }
                }
            }.padding(8).frame(width: 134).frame(maxHeight: .infinity, alignment: .topLeading)
                .background(Color.primary.opacity(0.025))
            Divider()
            content.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .background(Veyra.surface, in: RoundedRectangle(cornerRadius: Veyra.radius))
        .clipShape(RoundedRectangle(cornerRadius: Veyra.radius))
        .overlay(RoundedRectangle(cornerRadius: Veyra.radius).strokeBorder(Veyra.separator, lineWidth: 0.5))
    }
}

struct RuleActionBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let action: RouteAction
    var enabled = true

    var body: some View {
        Label(action.title, systemImage: action.icon)
            .font(Veyra.caption.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 7).padding(.vertical, 3)
            .background(color.opacity(0.13), in: RoundedRectangle(cornerRadius: 5))
            .fixedSize()
    }

    private var color: Color {
        guard enabled else { return .secondary }
        switch action {
        case .direct: return colorScheme == .dark ? Color(red: 0.43, green: 0.83, blue: 0.56) : Color(red: 0.08, green: 0.40, blue: 0.22)
        case .proxy: return colorScheme == .dark ? Color(red: 0.50, green: 0.72, blue: 1.0) : Veyra.accent
        case .block: return colorScheme == .dark ? Color(red: 1.0, green: 0.60, blue: 0.56) : Color(red: 0.69, green: 0.15, blue: 0.14)
        }
    }
}

enum DNSPreset: String, CaseIterable, Identifiable {
    case ali = "阿里 DNS", cloudflare = "Cloudflare", google = "Google DNS"

    var id: Self { self }
    var addresses: [String] {
        switch self {
        case .ali: ["tls://223.5.5.5", "tls://223.6.6.6"]
        case .cloudflare: ["tls://1.1.1.1", "tls://1.0.0.1"]
        case .google: ["tls://8.8.8.8", "tls://8.8.4.4"]
        }
    }

    static func provider(for resolvers: [String]) -> Self? {
        guard !resolvers.isEmpty else { return nil }
        return allCases.first { Set(resolvers).isSubset(of: Set($0.addresses)) }
    }
}

struct DNSPoliciesView: View {
    @EnvironmentObject private var store: AppStore
    @State private var deleting: DNSPolicy?
    private var editable: Bool { !store.isReadOnly && !store.connectionActionBusy && store.profile != nil }
    private var policies: [DNSPolicy] { store.profile?.dnsPolicies ?? [] }
    private var defaultPolicy: DNSPolicy? { policies.first { $0.domains.contains(".") } }
    private var exceptions: [DNSPolicy] { policies.filter { $0.id != defaultPolicy?.id } }

    var body: some View {
        SceneWorkspace {
            PageScroll {
                Text(store.editingProfileName).font(.headline)
                    .frame(maxWidth: .infinity, alignment: .leading)
                SectionHeading(title: "默认 DNS", subtitle: "Veyra 用它查找网站地址。普通使用选一个常用服务即可。") {
                    Menu("选择常用 DNS") {
                        ForEach(DNSPreset.allCases) { preset in
                            Button(preset.rawValue) { usePreset(preset) }
                        }
                        Divider()
                        Button("手动填写 DNS…") { editDefault() }
                    }.disabled(!editable)
                }
                if let defaultPolicy { policyRow(defaultPolicy, isDefault: true) }
                else { Panel { Label("这个场景尚未设置默认 DNS", systemImage: "globe").foregroundStyle(.secondary) } }
                SectionHeading(title: "指定网站的 DNS", subtitle: "例如，公司内部网站可以使用公司提供的 DNS。") {
                    Button { addPolicy() } label: { Label("添加域名", systemImage: "plus") }.disabled(!editable)
                }.padding(.top, 5)
                Panel(padding: 0) {
                    VStack(spacing: 0) {
                        if exceptions.isEmpty {
                            Text("未设置单独的域名。所有域名使用默认 DNS。")
                                .font(Veyra.caption).foregroundStyle(.secondary).padding(15)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        ForEach(exceptions) { policy in
                            policyRow(policy, isDefault: false)
                            if policy.id != exceptions.last?.id { Divider().padding(.leading, 41) }
                        }
                    }
                }
            }
        }.padding(Veyra.pageGutter)
        .confirmationDialog("删除这项 DNS 设置？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
            Button("删除 DNS 设置", role: .destructive) { if let id = deleting?.id { _ = store.deleteDNS(id) }; deleting = nil }
        } message: { Text("如果有分流规则使用它，请先修改相应的规则。") }
    }

    private func editDefault() {
        store.dnsToEdit = defaultPolicy ?? DNSPolicy(name: "默认 DNS", domains: ["."], mode: .publicOnly, publicResolvers: [])
    }

    private func addPolicy() {
        store.dnsToEdit = DNSPolicy(name: "", domains: [], mode: .internalOnly, internalResolvers: [], publicResolvers: [])
    }

    private func usePreset(_ preset: DNSPreset) {
        var policy = defaultPolicy ?? DNSPolicy(name: preset.rawValue, domains: ["."])
        policy.name = preset.rawValue
        policy.mode = .publicOnly
        policy.internalResolvers = []
        policy.publicResolvers = preset.addresses
        if !store.saveDNS(policy) { store.errorMessage = store.saveError }
    }

    @ViewBuilder private func policyRow(_ policy: DNSPolicy, isDefault: Bool) -> some View {
        if isDefault { Panel(padding: 14) { policyContent(policy, isDefault: true) } }
        else { policyContent(policy, isDefault: false).padding(14) }
    }

    private func policyContent(_ policy: DNSPolicy, isDefault: Bool) -> some View {
        let primary = policy.mode == .publicOnly ? policy.publicResolvers : policy.internalResolvers
        let provider = DNSPreset.provider(for: primary)
        let allEncrypted = !primary.isEmpty && primary.allSatisfy { $0.hasPrefix("tls://") || $0.hasPrefix("https://") }
        let serverSummary = provider?.rawValue ?? "\(primary.count) 台服务器"
        let mode = provider == nil ? policy.mode.title : "加密查询"
        let summary = isDefault
            ? "\(primary.count) 台服务器 · \(allEncrypted ? "加密查询" : mode)"
            : "\(serverSummary) · \(allEncrypted ? "加密查询" : mode)"
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: isDefault ? "globe" : "building.2")
                    .foregroundStyle(.secondary).frame(width: 18)
                VStack(alignment: .leading, spacing: 4) {
                    Text(isDefault ? (provider?.rawValue ?? "自定义 DNS") : policy.domains.joined(separator: "、"))
                        .fontWeight(.medium).lineLimit(2)
                    Text(summary).font(Veyra.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("编辑") { store.dnsToEdit = policy }.disabled(!editable)
                Menu { Button("删除这项设置…", role: .destructive) { deleting = policy } } label: {
                    Image(systemName: "ellipsis").frame(width: 22).accessibilityLabel("DNS 设置操作")
                }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().disabled(!editable)
            }.controlSize(.small)
            DisclosureGroup("服务器详情") {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(Array(primary.enumerated()), id: \.offset) { _, address in
                        Text(address).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                    }
                    if policy.mode == .internalFirst {
                        Text("备用 DNS：\(policy.publicResolvers.joined(separator: "、"))").textSelection(.enabled)
                    }
                    Text("缓存时间：\(policy.minimumTTL)–\(policy.maximumTTL) 秒")
                }.padding(.top, 5)
            }.font(Veyra.caption).foregroundStyle(.secondary).padding(.leading, 28)
        }
    }
}
