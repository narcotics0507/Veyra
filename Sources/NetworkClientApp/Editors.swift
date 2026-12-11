import AppKit
import Network
import SwiftUI
import UniformTypeIdentifiers
import NetworkPolicy

struct RuleEditor: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var rule: RoutingRule
    @State private var port: String
    @State private var priority: String
    @State private var error: String?
    @State private var advanced = false
    @State private var creatingProxy = false
    @State private var creatingDNS = false
    @FocusState private var focus: Field?
    private enum Field { case name, match, port, priority }
    private let original: RoutingRule

    init(rule: RoutingRule) {
        _rule = State(initialValue: rule)
        _port = State(initialValue: rule.match.destinationPort.map(String.init) ?? "")
        _priority = State(initialValue: String(rule.priority))
        original = rule
    }
    private var dirty: Bool {
        rule != original || port != (original.match.destinationPort.map(String.init) ?? "") || priority != String(original.priority)
    }
    private var draft: RoutingRule {
        var value = rule
        value.name = value.name.trimmingCharacters(in: .whitespacesAndNewlines)
        value.match.value = value.match.value.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.match.kind == .ipCIDR { value.match.value = Self.ipRange(value.match.value) }
        if category == .domain {
            if hasDomainWildcard { value.match.kind = .domainWildcard }
            else if value.match.kind == .domainWildcard { value.match.kind = .domainSuffix }
        }
        if value.name.isEmpty { value.name = suggestedName }
        value.match.destinationPort = Int(port)
        value.priority = Int(priority) ?? -1
        if value.match.kind == .application {
            value.dnsPolicyID = nil
            if value.match.applicationBundlePath == nil { value.enabled = false }
        } else { value.match.applicationBundlePath = nil }
        if value.match.kind == .all { value.match.value = "" }
        // Do not coerce nil to true: nil is an intentional legacy no-resolve value.
        if value.match.kind != .ipCIDR { value.match.noResolve = nil }
        if value.action != .proxy { value.proxyID = nil }
        if value.match.kind != .application || value.action != .proxy { value.captureAllAppTraffic = nil }
        if value.captureAllAppTraffic == true {
            value.match.destinationPort = nil
            value.match.transport = .any
        }
        return value
    }
    private var issues: [ValidationIssue] {
        let profile = NetworkProfile(name: "规则检查", rules: [draft], dnsPolicies: store.profile?.dnsPolicies ?? [])
        return PolicyValidator.validate(profile: profile, proxies: store.configuration.proxies)
            .filter { $0.severity == .error && $0.id.contains(".rules[0].") }
    }
    private func issue(_ key: String) -> String? { issues.first { $0.id.hasSuffix(key) }?.message }
    private var portValid: Bool { port.isEmpty || editorInteger(port, range: 1...65535) != nil }
    private var priorityValid: Bool { editorInteger(priority, range: 0...1_000_000) != nil }
    private var canSave: Bool { !store.isReadOnly && portValid && priorityValid && issues.isEmpty &&
        (rule.match.kind != .application || rule.match.applicationBundlePath != nil) }

    private var suggestedName: String {
        if let path = rule.match.applicationBundlePath, rule.match.kind == .application {
            return MonitorApplication.resolve(path).name
        }
        if rule.match.kind == .all { return "所有连接" }
        if rule.match.kind == .mihomo { return String(rule.match.value.prefix(80)) }
        return rule.match.value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var category: RuleTarget { RuleTarget(rule.match.kind) }
    private var hasDomainWildcard: Bool { rule.match.value.contains("*") || rule.match.value.contains("?") }

    static func ipRange(_ input: String) -> String {
        if IPv4Address(input) != nil { return input + (input.hasSuffix(".0") ? "/24" : "/32") }
        if IPv6Address(input) != nil { return input + "/128" }
        let octets = input.split(separator: ".", omittingEmptySubsequences: false)
        if octets.count == 4, let wildcard = octets.firstIndex(of: "*"),
           octets[wildcard...].allSatisfy({ $0 == "*" }) {
            let address = (octets[..<wildcard].map(String.init) +
                           Array(repeating: "0", count: 4 - wildcard)).joined(separator: ".")
            if IPv4Address(address) != nil { return "\(address)/\(wildcard * 8)" }
        }
        return input
    }

    var body: some View {
        EditorShell(title: category.addTitle.replacingOccurrences(of: "添加", with: original.name.isEmpty ? "添加" : "编辑"),
                    subtitle: "选目标，再选直连、代理或阻止。", error: error, isDirty: dirty,
                    canSave: canSave, preferredWidth: 520, preferredHeight: advanced ? 600 : 492, save: save) {
            Form {
                Section("目标类型") {
                    RuleTargetTabs(selection: Binding(get: { category }, set: { selection in
                        if let selection { selectTarget(selection) }
                    }))
                    switch category {
                    case .application:
                        Button { pickApplication() } label: {
                            if let path = rule.match.applicationBundlePath {
                                HStack(spacing: 8) {
                                    ApplicationGlyph(path: path)
                                    Text(MonitorApplication.resolve(path).name)
                                    Spacer()
                                    Text("更换应用")
                                }
                            } else {
                                Label("选择应用…", systemImage: "folder")
                            }
                        }.buttonStyle(.borderless)
                    case .domain:
                        TextField("网站域名", text: $rule.match.value, prompt: Text("example.com 或 *.example.com"))
                            .focused($focus, equals: .match)
                        if hasDomainWildcard {
                            FieldCaption(text: "按通配符匹配。* 代表任意数量的字符，? 代表一个字符。")
                        } else {
                            Toggle("包含子域名", isOn: Binding(get: { rule.match.kind != .domain }, set: {
                                rule.match.kind = $0 ? .domainSuffix : .domain
                            }))
                        }
                        EditorFieldMessage(message: rule.match.value.isEmpty ? nil : issue(".match"))
                    case .ip:
                        TextField("IP 地址或网段", text: $rule.match.value, prompt: Text("192.168.0.0 或 192.168.0.*"))
                            .focused($focus, equals: .match)
                        let input = rule.match.value.trimmingCharacters(in: .whitespacesAndNewlines)
                        let range = Self.ipRange(input)
                        if (input.hasSuffix(".0") || input.contains("*")) && range != input {
                            FieldCaption(text: "将匹配整个 \(range) 网段。")
                        }
                        EditorFieldMessage(message: rule.match.value.isEmpty ? nil : issue(".match"))
                    case .other:
                        Toggle("使用 Mihomo 条件", isOn: Binding(get: { rule.match.kind == .mihomo }, set: { enabled in
                            rule.match = RuleMatch(kind: enabled ? .mihomo : .all, value: "")
                            rule.dnsPolicyID = nil
                            port = ""
                        }))
                        if rule.match.kind == .mihomo {
                            TextField("Mihomo 匹配条件", text: $rule.match.value, prompt: Text("GEOSITE,cn"), axis: .vertical)
                                .focused($focus, equals: .match)
                            FieldCaption(text: "填写条件，例如 GEOSITE,cn 或 GEOIP,CN。连接方式在下方选择。")
                            EditorFieldMessage(message: rule.match.value.isEmpty ? nil : issue(".match"))
                        } else {
                            FieldCaption(text: "默认匹配所有连接。可以在更多选项里限定端口和协议。")
                        }
                    }
                }
                Section("连接方式") {
                    Picker("如何连接", selection: $rule.action) {
                        ForEach(RouteAction.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.pickerStyle(.segmented)
                    if rule.action == .proxy {
                        Picker("代理", selection: $rule.proxyID) {
                            Text("请选择代理").tag(Optional<UUID>.none)
                            ForEach(store.configuration.proxies) { Text($0.name).tag(Optional($0.id)) }
                        }
                        DisclosureGroup("添加一个代理", isExpanded: $creatingProxy) {
                            ContextualProxyCreation { id in rule.proxyID = id; creatingProxy = false }
                        }
                        if rule.match.kind == .application && store.managesSystemProxy {
                            Toggle("接管此应用的所有 TCP 和 UDP", isOn: Binding(
                                get: { rule.captureAllAppTraffic == true },
                                set: { rule.captureAllAppTraffic = $0 ? true : nil }))
                            FieldCaption(text: "使用 ProxyBridge 网络扩展，包含应用自行建立的连接。保留本机回环连接供登录回调等功能使用。")
                            EditorFieldMessage(message: issue(".appTraffic"))
                        }
                    }
                }
                Section {
                    DisclosureGroup("更多选项", isExpanded: $advanced) {
                        TextField("规则名称（可选）", text: $rule.name, prompt: Text(suggestedName.isEmpty ? "按目标自动命名" : suggestedName))
                            .focused($focus, equals: .name)
                        EditorFieldMessage(message: rule.name.isEmpty ? nil : issue(".name"))
                        Toggle("启用规则", isOn: $rule.enabled)
                        if category == .ip {
                            Toggle("先解析域名再匹配 IP", isOn: Binding(get: { rule.match.noResolve == false }, set: { rule.match.noResolve = !$0 }))
                        }
                        if rule.match.kind != .mihomo {
                            TextField("目标端口", text: $port, prompt: Text("可选，1–65535")).focused($focus, equals: .port)
                                .disabled(draft.captureAllAppTraffic == true)
                            EditorFieldMessage(message: portValid || port.isEmpty ? nil : "目标端口应为 1–65535 之间的整数。")
                            Picker("传输协议", selection: $rule.match.transport) {
                                Text("不限").tag(TrafficProtocol.any); Text("TCP").tag(TrafficProtocol.tcp); Text("UDP").tag(TrafficProtocol.udp)
                            }.disabled(draft.captureAllAppTraffic == true)
                        }
                        TextField("优先级", text: $priority, prompt: Text("0–1000000")).focused($focus, equals: .priority)
                        EditorFieldMessage(message: priorityValid || priority.isEmpty ? nil : "优先级应为 0–1000000 之间的整数。")
                        if rule.match.kind != .mihomo {
                            Picker("DNS 绑定", selection: $rule.dnsPolicyID) {
                                Text("按域名选择").tag(Optional<UUID>.none)
                                ForEach(store.profile?.dnsPolicies ?? []) { Text($0.name).tag(Optional($0.id)) }
                            }
                            DisclosureGroup("添加 DNS 策略", isExpanded: $creatingDNS) {
                                ContextualDNSCreation { id in rule.dnsPolicyID = id; creatingDNS = false }
                            }
                        }
                    }
                }
            }.formStyle(.grouped).autocorrectionDisabled().disabled(store.isReadOnly)
        }
        .onAppear { if category == .domain || category == .ip { focus = .match } }
        .onChange(of: rule) { _, _ in error = nil }
        .onChange(of: port) { _, _ in error = nil }
        .onChange(of: priority) { _, _ in error = nil }
    }
    private func save() {
        guard canSave else {
            if !portValid { advanced = true; focus = .port }
            else if !priorityValid { advanced = true; focus = .priority }
            else { focus = .match }
            return
        }
        guard store.saveRule(draft, placeByDefault: Int(priority) == original.priority) else { error = store.saveError; return }
        dismiss()
    }

    private func selectTarget(_ target: RuleTarget) {
        guard category != target else { return }
        rule.match.kind = target.kind
        rule.match.value = ""
        rule.match.applicationBundlePath = nil
        rule.match.noResolve = nil
        rule.captureAllAppTraffic = nil
        if target == .application { rule.dnsPolicyID = nil }
        focus = target == .domain || target == .ip ? .match : nil
    }

    private func pickApplication() {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.allowedContentTypes = [.application]
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        guard panel.runModal() == .OK, let url = panel.url?.resolvingSymlinksInPath(),
              let bundle = Bundle(url: url), let identifier = bundle.bundleIdentifier,
              url.pathExtension == "app", !url.path.contains(",") else { return }
        rule.match.value = identifier
        rule.match.applicationBundlePath = url.path
        rule.dnsPolicyID = nil

    }
}

struct DNSPolicyEditor: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var policy: DNSPolicy
    @State private var domains: String
    @State private var minimumTTL: String
    @State private var maximumTTL: String
    @State private var error: String?
    @State private var advanced = false
    @FocusState private var focus: Field?
    private enum Field { case name, domains, minimumTTL, maximumTTL }
    private let original: DNSPolicy
    init(policy: DNSPolicy) {
        _policy = State(initialValue: policy)
        _domains = State(initialValue: policy.domains.joined(separator: "\n"))
        _minimumTTL = State(initialValue: String(policy.minimumTTL))
        _maximumTTL = State(initialValue: String(policy.maximumTTL))
        original = policy
    }
    private var draft: DNSPolicy {
        var value = policy
        value.name = value.name.trimmingCharacters(in: .whitespacesAndNewlines)
        value.minimumTTL = editorInteger(minimumTTL, range: 0...2_147_483_647) ?? -1
        value.maximumTTL = editorInteger(maximumTTL, range: 1...2_147_483_647) ?? -1
        value.domains = domains.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        if value.mode == .publicOnly { value.internalResolvers = [] }
        if value.mode == .internalOnly { value.publicResolvers = [] }
        return value
    }
    private var issues: [ValidationIssue] {
        PolicyValidator.validate(profile: NetworkProfile(name: "DNS 检查", dnsPolicies: [draft]), proxies: [])
            .filter { $0.severity == .error && $0.id.contains(".dnsPolicies[0].") }
    }
    private func issue(_ field: String) -> String? { issues.first { $0.id.contains(".dnsPolicies[0]." + field) }?.message }
    private var nameInvalid: Bool { !editorValidName(policy.name) }
    private var canSave: Bool { !store.isReadOnly && !nameInvalid && issues.isEmpty }
    private var dirty: Bool {
        policy != original || domains != original.domains.joined(separator: "\n") || minimumTTL != String(original.minimumTTL) || maximumTTL != String(original.maximumTTL)
    }
    var body: some View {
        EditorShell(title: domains == "." ? "默认 DNS" : "指定网站的 DNS",
                    subtitle: "选择 Veyra 用哪个 DNS 服务查找网站地址。", error: error, isDirty: dirty,
                    canSave: canSave, preferredWidth: 520, preferredHeight: advanced ? 600 : 540, save: save) {
            Form {
                Section("适用网站") {
                    TextField("名称", text: $policy.name, prompt: Text("例如公司内网")).focused($focus, equals: .name)
                    EditorFieldMessage(message: !policy.name.isEmpty && nameInvalid ? "名称最多 256 字节，不含换行或控制字符。" : nil)
                    if domains == "." {
                        LabeledContent("适用范围", value: "没有单独设置的网站")
                    } else {
                        TextField("域名", text: $domains, prompt: Text("例如 corp.example.com，每行一个"), axis: .vertical)
                            .lineLimit(2...4).focused($focus, equals: .domains)
                        EditorFieldMessage(message: domains.isEmpty ? nil : issue("domains"))
                    }
                }
                Section("选择 DNS") {
                    Picker("查询方式", selection: $policy.mode) {
                        ForEach(DNSMode.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    FieldCaption(text: policy.mode.detail)
                }
                if policy.mode != .publicOnly {
                    Section("指定的 DNS 服务器") {
                        OrderedResolverFields(values: $policy.internalResolvers)
                        EditorFieldMessage(message: policy.internalResolvers.allSatisfy { !$0.isEmpty } ? issue("internalResolvers") : nil)
                    }
                }
                if policy.mode != .internalOnly {
                    Section(policy.mode == .internalFirst ? "备用 DNS" : "公共 DNS") {
                        Menu("选用常用 DNS") {
                            ForEach(DNSPreset.allCases) { preset in
                                Button(preset.rawValue) { policy.publicResolvers = preset.addresses }
                            }
                        }.menuStyle(.button).veyraAction()
                        OrderedResolverFields(values: $policy.publicResolvers)
                        EditorFieldMessage(message: policy.publicResolvers.allSatisfy { !$0.isEmpty } ? issue("publicResolvers") : nil)
                        EditorFieldMessage(message: issue("resolverOverlap"))
                    }
                }
                Section {
                    DisclosureGroup("高级选项", isExpanded: $advanced) {
                        TextField("最短缓存时间（秒）", text: $minimumTTL, prompt: Text("0–2147483647")).focused($focus, equals: .minimumTTL)
                        TextField("最长缓存时间（秒）", text: $maximumTTL, prompt: Text("1–2147483647")).focused($focus, equals: .maximumTTL)
                        EditorFieldMessage(message: minimumTTL.isEmpty || maximumTTL.isEmpty ? nil : issue("ttl"))
                        FieldCaption(text: "控制 Veyra 保存 DNS 查询结果的时间。")
                    }
                }
            }.formStyle(.grouped).autocorrectionDisabled().disabled(store.isReadOnly)
        }
        .onAppear { focus = policy.name.isEmpty ? .name : .domains }
        .onChange(of: policy) { _, _ in error = nil }
        .onChange(of: domains) { _, _ in error = nil }
        .onChange(of: minimumTTL) { _, _ in error = nil }
        .onChange(of: maximumTTL) { _, _ in error = nil }
    }
    private func save() {
        guard canSave else { focus = nameInvalid ? .name : .domains; return }
        guard store.saveDNS(draft) else { error = store.saveError; return }
        dismiss()
    }
}

struct OrderedResolverFields: View {
    @Binding var values: [String]
    var body: some View {
        ForEach(values.indices, id: \.self) { index in
            HStack(spacing: 6) {
                Text("\(index + 1)").monospacedDigit().foregroundStyle(.secondary).frame(width: 18)
                TextField("", text: Binding(get: { values.indices.contains(index) ? values[index] : "" }, set: { if values.indices.contains(index) { values[index] = $0 } }), prompt: Text("DNS 服务器地址"))
                    .labelsHidden().textFieldStyle(.roundedBorder).autocorrectionDisabled().accessibilityLabel("DNS 服务器 \(index + 1)")
                Button { if index > 0, values.indices.contains(index) { values.swapAt(index, index - 1) } } label: { Image(systemName: "chevron.up") }
                    .disabled(index == 0).accessibilityLabel("提高查询顺序").help("提高查询顺序")
                Button { if index < values.count - 1 { values.swapAt(index, index + 1) } } label: { Image(systemName: "chevron.down") }
                    .disabled(index == values.count - 1).accessibilityLabel("降低查询顺序").help("降低查询顺序")
                Button { if values.indices.contains(index) { values.remove(at: index) } } label: { Image(systemName: "minus.circle") }
                    .accessibilityLabel("移除 DNS 服务器").help("移除 DNS 服务器")
            }.veyraAction(.icon)
        }
        Button { if values.count < 64 { values.append("") } } label: { Label("添加服务器", systemImage: "plus") }
            .veyraAction().disabled(values.count >= 64)
    }
}

struct ProxyEditor: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var proxy: ProxyEndpoint
    @State private var password = ""
    @State private var clearPassword = false
    @State private var obfsPassword = ""
    @State private var clearObfsPassword = false
    @State private var idleCheck: String
    @State private var idleTimeout: String
    @State private var minIdle: String
    @State private var port: String
    @State private var options: ProxyOptions
    @State private var error: String?
    @State private var protocolDrafts: [ProxyKind: ProtocolDraft] = [:]
    @State private var transportDrafts: [ProxyKind: [NodeTransport: ProxyOptions]] = [:]
    @FocusState private var focus: Field?
    private enum Field { case name, host, port }
    private struct ProtocolDraft {
        var options: ProxyOptions
        var username: String
        var obfsPassword: String
        var clearObfsPassword: Bool
        var idleCheck: String
        var idleTimeout: String
        var minIdle: String
        var alterID: String
    }
    private let original: ProxyEndpoint
    init(proxy: ProxyEndpoint) {
        _proxy = State(initialValue: proxy)
        _port = State(initialValue: String(proxy.port))
        _options = State(initialValue: proxy.options ?? ProxyOptions())
        _idleCheck = State(initialValue: proxy.options?.anyTLSIdleSessionCheckInterval.map(String.init) ?? "")
        _idleTimeout = State(initialValue: proxy.options?.anyTLSIdleSessionTimeout.map(String.init) ?? "")
        _minIdle = State(initialValue: proxy.options?.anyTLSMinIdleSession.map(String.init) ?? "")
        original = proxy
    }
    private var basic: Bool { [.socks5, .http, .https].contains(proxy.kind) }
    private var intrinsicTLS: Bool { [.trojan, .hysteria2, .anytls].contains(proxy.kind) }
    private var streamTransport: Bool { [.vmess, .vless, .trojan].contains(proxy.kind) }
    private var newTLSProtocol: Bool { [.hysteria2, .anytls].contains(proxy.kind) }
    private var dirty: Bool {
        proxy != original || port != String(original.port) || options != (original.options ?? ProxyOptions()) || (proxy.kind == .vmess && alterIDDraft != (original.options?.alterID.map(String.init) ?? "")) || !password.isEmpty || clearPassword || !obfsPassword.isEmpty || clearObfsPassword || idleCheck != (original.options?.anyTLSIdleSessionCheckInterval.map(String.init) ?? "") || idleTimeout != (original.options?.anyTLSIdleSessionTimeout.map(String.init) ?? "") || minIdle != (original.options?.anyTLSMinIdleSession.map(String.init) ?? "")
    }
    private var draftOptions: ProxyOptions {
        var value = options
        if proxy.kind == .anytls {
            value.anyTLSIdleSessionCheckInterval = Int(idleCheck)
            value.anyTLSIdleSessionTimeout = Int(idleTimeout)
            value.anyTLSMinIdleSession = Int(minIdle)
        }
        if proxy.kind == .vmess { value.alterID = Int(alterIDDraft) }
        if clearObfsPassword { value.hysteria2Obfs = nil }
        return value
    }
    private var draft: ProxyEndpoint {
        var value = proxy
        value.name = value.name.trimmingCharacters(in: .whitespacesAndNewlines)
        value.host = value.host.trimmingCharacters(in: .whitespacesAndNewlines)
        value.port = Int(port) ?? 0
        value.options = draftOptions == ProxyOptions() && basic ? nil : draftOptions
        if clearPassword { value.credentialReference = nil; value.username = "" }
        if proxy.kind != .hysteria2 || draftOptions.hysteria2Obfs == nil { value.obfsPasswordReference = nil }
        return value
    }
    private var issues: [ValidationIssue] {
        // Pure model validation uses a stand-in reference for newly typed obfs credentials;
        // it never reads the vault and never writes the stand-in into the saved endpoint.
        var value = draft
        if value.kind == .hysteria2, value.options?.hysteria2Obfs != nil, !obfsPassword.isEmpty {
            value.obfsPasswordReference = "draft-obfs-credential"
        }
        return PolicyValidator.validate(profile: NetworkProfile(name: "代理检查"), proxies: [value])
            .filter { $0.severity == .error && $0.id.hasPrefix("proxies[0].") }
    }
    private func issue(_ field: String) -> String? { issues.first { $0.id.contains("proxies[0]." + field) }?.message }
    private var sessionsValid: Bool {
        proxy.kind != .anytls || [idleCheck, idleTimeout, minIdle].allSatisfy { $0.isEmpty || editorInteger($0, range: 0...2_147_483_647) != nil }
    }
    private var canSave: Bool {
        !store.isReadOnly && editorInteger(port, range: 1...65535) != nil && sessionsValid && alterIDError == nil && proxyFieldError(draft) == nil && issues.isEmpty
    }
    var body: some View {
        EditorShell(title: "代理设置", subtitle: "凭据仅保存在本机。", error: error, isDirty: dirty, canSave: canSave, preferredWidth: 500, preferredHeight: 550, save: save) {
            Form {
                Section("服务器") {
                    TextField("名称", text: $proxy.name, prompt: Text("节点名称")).focused($focus, equals: .name)
                    EditorFieldMessage(message: proxy.name.isEmpty ? nil : issue("name"))
                    Picker("协议", selection: $proxy.kind) {
                        ForEach(ProxyKind.allCases, id: \.self) { Text($0.rawValue.uppercased()).tag($0) }
                    }
                    TextField("服务器", text: $proxy.host, prompt: Text("主机名或 IP")).focused($focus, equals: .host)
                    EditorFieldMessage(message: proxy.host.isEmpty ? nil : issue("host"))
                    TextField("端口", text: $port, prompt: Text("1–65535")).focused($focus, equals: .port)
                    EditorFieldMessage(message: port.isEmpty || editorInteger(port, range: 1...65535) != nil ? nil : "端口应为 1–65535 之间的整数。")
                    if proxy.kind == .https { FieldCaption(text: "HTTPS 加密到代理服务器的 TCP 连接，不支持 UDP。") }
                }
                Section("认证") {
                    if basic { TextField("用户名", text: $proxy.username, prompt: Text("可选")) }
                    EditorSecretField(title: basic ? "密码" : ([.vmess, .vless].contains(proxy.kind) ? "UUID" : "密码"), text: $password, prompt: proxy.credentialReference == nil ? (basic ? "可选" : "填写凭据") : "留空保留已保存的凭据")
                        .disabled(clearPassword)
                    if proxy.credentialReference != nil {
                        Toggle("移除已保存的凭据", isOn: $clearPassword)
                        if clearPassword { FieldCaption(text: "保存后删除此凭据；需要认证的节点将不可运行。") }
                    }
                    EditorFieldMessage(message: issue("username"))
                }
                if proxy.kind == .https {
                    Section {
                        DisclosureGroup("TLS 选项") {
                            TextField("服务器名称（SNI）", text: optional($options.serverName), prompt: Text("可选"))
                            EditorFieldMessage(message: issue("options.serverName"))
                        }
                    }
                }
                if !basic { protocolOptions }
                if proxy.kind == .hysteria2 { hysteriaOptions }
                if proxy.kind == .anytls { anyTLSOptions }
                if original.obfsPasswordReference != nil && proxy.kind != .hysteria2 {
                    Section { FieldCaption(text: "保存为其他协议时，将清除原 Hysteria2 混淆密码。") }
                }
                if options.skipCertificateVerify {
                    Section {
                        EditorFieldMessage(message: "此节点关闭了证书验证。恢复验证后才能保存。")
                        Button("恢复证书验证") { options.skipCertificateVerify = false }.veyraAction()
                    }
                }
            }.formStyle(.grouped).autocorrectionDisabled().disabled(store.isReadOnly)
        }
        .onAppear { focus = proxy.name.isEmpty ? .name : .host }
        .onChange(of: proxy.kind) { old, new in changeProtocol(from: old, to: new) }
        .onChange(of: proxy) { _, _ in error = nil }
        .onChange(of: options) { _, _ in error = nil }
        .onChange(of: port) { _, _ in error = nil }
        .onChange(of: password) { _, _ in error = nil }
        .onChange(of: obfsPassword) { _, _ in error = nil }
        .onChange(of: idleCheck) { _, _ in error = nil }
        .onChange(of: idleTimeout) { _, _ in error = nil }
        .onChange(of: minIdle) { _, _ in error = nil }
        .onDisappear {
            password = ""; obfsPassword = ""; protocolDrafts.removeAll(); transportDrafts.removeAll()
        }
    }
    private var protocolOptions: some View {
        Section("协议选项") {
            if [.shadowsocks, .vmess].contains(proxy.kind) {
                TextField("加密方式", text: optional($options.cipher), prompt: Text(proxy.kind == .vmess ? "auto" : "如 aes-128-gcm"))
                EditorFieldMessage(message: options.cipher == nil ? nil : issue("options.cipher"))
            }
            if [.vmess, .vless].contains(proxy.kind) { Toggle("启用 TLS", isOn: $options.tls) }
            if intrinsicTLS || options.tls || options.serverName != nil {
                TextField("服务器名称（SNI）", text: optional($options.serverName), prompt: Text("可选"))
                EditorFieldMessage(message: issue("options.serverName"))
            }
            if streamTransport {
                Picker("传输", selection: Binding(get: { options.transport }, set: { changeTransport(to: $0) })) {
                    ForEach(NodeTransport.allCases.filter { $0 != .xhttp || proxy.kind == .vless }, id: \.self) {
                        Text($0.rawValue.uppercased()).tag($0)
                    }
                }
                if options.transport == .ws {
                    TextField("WebSocket 路径", text: optional($options.wsPath), prompt: Text("/"))
                    TextField("WebSocket 主机", text: optional($options.wsHost), prompt: Text("可选"))
                    EditorFieldMessage(message: issue("options.ws"))
                }
                if options.transport == .grpc {
                    TextField("gRPC 服务名", text: optional($options.grpcServiceName), prompt: Text("可选"))
                    EditorFieldMessage(message: issue("options.grpc"))
                }
                if options.transport == .xhttp {
                    TextField("XHTTP 路径", text: optional($options.xhttpPath), prompt: Text("/"))
                    TextField("XHTTP Host", text: optional($options.xhttpHost), prompt: Text("可选"))
                    Picker("XHTTP 模式", selection: $options.xhttpMode) {
                        Text("自动").tag(Optional<XHTTPMode>.none)
                        ForEach(XHTTPMode.allCases.filter { $0 != .auto }, id: \.self) { Text($0.rawValue).tag(Optional($0)) }
                    }
                    EditorFieldMessage(message: issue("options.xhttp"))
                }
            }
            if newTLSProtocol {
                FieldCaption(text: proxy.kind == .hysteria2 ? "Hysteria2 使用 QUIC / TLS，UDP 固有开启；不支持 WS 或 gRPC。" : "AnyTLS 使用自身 TLS 传输，不支持 WS 或 gRPC。")
            }
            DisclosureGroup("高级协议选项") {
                if proxy.kind == .vmess {
                    TextField("Alter ID", text: Binding(get: { alterIDDraft }, set: { alterIDDraft = $0 }), prompt: Text("可选，0–65535"))
                    EditorFieldMessage(message: alterIDError)
                }
                if [.vmess, .vless].contains(proxy.kind) {
                    Picker("UDP 编码", selection: $options.packetEncoding) {
                        Text("内核默认").tag(Optional<PacketEncoding>.none)
                        Text("XUDP").tag(Optional(PacketEncoding.xudp))
                        Text("Packet address").tag(Optional(PacketEncoding.packetaddr))
                    }
                }
                if proxy.kind == .vless {
                    TextField("Flow", text: optional($options.flow), prompt: Text("可选"))
                    EditorFieldMessage(message: issue("options.flow"))
                    TextField("REALITY 公钥", text: optional($options.realityPublicKey), prompt: Text("可选"))
                    EditorFieldMessage(message: issue("options.realityPublicKey"))
                    TextField("REALITY Short ID", text: optional($options.realityShortID), prompt: Text("可选"))
                    EditorFieldMessage(message: issue("options.realityShortID"))
                }
                if [.vmess, .vless, .trojan, .anytls].contains(proxy.kind) {
                    TextField("客户端指纹", text: optional($options.clientFingerprint), prompt: Text("可选，如 chrome"))
                    EditorFieldMessage(message: issue("options.clientFingerprint") ?? issue("options.realityFingerprint"))
                }
                if intrinsicTLS || options.tls || options.alpn != nil {
                    TextField("ALPN", text: Binding(get: { (options.alpn ?? []).joined(separator: ",") }, set: {
                        options.alpn = $0.isEmpty ? nil : $0.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
                    }), prompt: Text("可选，逗号分隔"))
                    EditorFieldMessage(message: issue("options.alpn"))
                }
                if newTLSProtocol {
                    Picker("IP 版本偏好", selection: $options.ipVersion) {
                        Text("内核默认").tag(Optional<NodeIPVersion>.none)
                        ForEach(NodeIPVersion.allCases, id: \.self) { Text($0.rawValue).tag(Optional($0)) }
                    }
                    TextField("证书 SHA-256", text: optional($options.certificateFingerprint), prompt: Text("可选，证书固定"))
                    EditorFieldMessage(message: issue("options.certificateFingerprint"))
                    FieldCaption(text: "固定叶证书将验证摘要，替代常规 CA、主机名和有效期检查；不确定时留空。")
                }
                EditorFieldMessage(message: issue("options.realityServerName"))
            }
        }
    }
    // Keep numeric input as text until save, including incomplete or out-of-bounds drafts.
    @State private var alterIDText: String? = nil
    private var alterIDDraft: String {
        get { alterIDText ?? options.alterID.map(String.init) ?? "" }
        nonmutating set { alterIDText = newValue }
    }
    private var alterIDError: String? {
        guard proxy.kind == .vmess, !alterIDDraft.isEmpty, editorInteger(alterIDDraft, range: 0...65535) == nil else { return nil }
        return "Alter ID 应为 0–65535 之间的整数。"
    }
    private var hysteriaOptions: some View {
        Section("Hysteria2") {
            Toggle("Salamander 混淆", isOn: Binding(get: { options.hysteria2Obfs == .salamander && !clearObfsPassword }, set: { enabled in
                options.hysteria2Obfs = enabled ? .salamander : nil
                clearObfsPassword = !enabled && original.obfsPasswordReference != nil
                if !enabled { obfsPassword = "" }
            }))
            if options.hysteria2Obfs != nil && !clearObfsPassword {
                EditorSecretField(title: "混淆密码", text: $obfsPassword, prompt: proxy.obfsPasswordReference == nil ? "独立于主密码" : "留空保留已保存的混淆密码")
                if !obfsPassword.isEmpty || proxy.obfsPasswordReference != nil { EditorFieldMessage(message: issue("options.hysteria2Obfs")) }
            }
            if proxy.obfsPasswordReference != nil {
                Toggle("停用混淆并清除已保存的混淆密码", isOn: $clearObfsPassword)
                    .onChange(of: clearObfsPassword) { _, clear in
                        if clear { options.hysteria2Obfs = nil; obfsPassword = "" }
                        else if original.options?.hysteria2Obfs != nil { options.hysteria2Obfs = original.options?.hysteria2Obfs }
                    }
            }
            FieldCaption(text: "主密码与混淆密码独立保存，混淆模式须与服务端一致。")
            DisclosureGroup("带宽与端口跳跃") {
                TextField("上传带宽", text: optional($options.hysteria2Up), prompt: Text("可选，如 20 Mbps"))
                EditorFieldMessage(message: issue("options.hysteria2Up"))
                TextField("下载带宽", text: optional($options.hysteria2Down), prompt: Text("可选，如 100 Mbps"))
                EditorFieldMessage(message: issue("options.hysteria2Down"))
                TextField("跳跃端口", text: optional($options.hysteria2Ports), prompt: Text("可选，如 443,20000-20100"))
                EditorFieldMessage(message: issue("options.hysteria2Ports"))
                TextField("跳跃间隔（秒）", text: optional($options.hysteria2HopInterval), prompt: Text("可选，如 30 或 20-40"))
                EditorFieldMessage(message: issue("options.hysteria2HopInterval"))
                FieldCaption(text: "间隔为 0 或至少 5 秒，且需要服务端开放的端口列表。")
            }
        }
    }
    private var anyTLSOptions: some View {
        Section("AnyTLS") {
            Toggle("允许 UDP", isOn: Binding(get: { options.udp ?? true }, set: { options.udp = $0 }))
            DisclosureGroup("会话复用") {
                TextField("检查间隔（秒）", text: $idleCheck, prompt: Text("可选，内核默认"))
                TextField("空闲超时（秒）", text: $idleTimeout, prompt: Text("可选，内核默认"))
                TextField("最少空闲会话数", text: $minIdle, prompt: Text("可选，内核默认"))
                EditorFieldMessage(message: sessionsValid ? nil : "会话选项应留空或填写 0–2147483647 之间的整数。")
                Toggle("停用会话复用", isOn: Binding(get: { options.anyTLSDisableReuse ?? false }, set: { options.anyTLSDisableReuse = $0 }))
                FieldCaption(text: "检查间隔与超时为 0–5 秒时，固定版内核采用 30 秒。")
            }
        }
    }
    private func optional(_ binding: Binding<String?>) -> Binding<String> {
        Binding(get: { binding.wrappedValue ?? "" }, set: { binding.wrappedValue = $0.isEmpty ? nil : $0 })
    }
    private func changeProtocol(from old: ProxyKind, to new: ProxyKind) {
        protocolDrafts[old] = ProtocolDraft(options: options, username: proxy.username, obfsPassword: obfsPassword, clearObfsPassword: clearObfsPassword, idleCheck: idleCheck, idleTimeout: idleTimeout, minIdle: minIdle, alterID: alterIDDraft)
        let restored = protocolDrafts[new]
        options = restored?.options ?? ProxyOptions()
        proxy.username = restored?.username ?? (basic ? original.username : "")
        obfsPassword = restored?.obfsPassword ?? ""
        clearObfsPassword = restored?.clearObfsPassword ?? false
        idleCheck = restored?.idleCheck ?? ""; idleTimeout = restored?.idleTimeout ?? ""; minIdle = restored?.minIdle ?? ""
        alterIDText = restored?.alterID
        error = nil
    }
    private func changeTransport(to transport: NodeTransport) {
        transportDrafts[proxy.kind, default: [:]][options.transport] = options
        let restored = transportDrafts[proxy.kind]?[transport]
        options.transport = transport
        options.wsPath = transport == .ws ? restored?.wsPath : nil
        options.wsHost = transport == .ws ? restored?.wsHost : nil
        options.grpcServiceName = transport == .grpc ? restored?.grpcServiceName : nil
        options.xhttpPath = transport == .xhttp ? restored?.xhttpPath : nil
        options.xhttpHost = transport == .xhttp ? restored?.xhttpHost : nil
        options.xhttpMode = transport == .xhttp ? restored?.xhttpMode : nil
    }
    private func save() {
        guard canSave, alterIDError == nil else { return }
        var updated = draft
        if updated.kind == .vmess {
            var value = updated.options ?? ProxyOptions()
            value.alterID = Int(alterIDDraft)
            updated.options = value
        }
        guard store.saveProxy(updated, password: password, clearPassword: clearPassword, obfsPassword: obfsPassword, clearObfsPassword: clearObfsPassword) else { error = store.saveError; return }
        password = ""; obfsPassword = ""; protocolDrafts.removeAll(); transportDrafts.removeAll(); dismiss()
    }
}

func proxyFieldError(_ proxy: ProxyEndpoint) -> String? {
    if proxy.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "请填写节点名称。" }
    let host = proxy.host.trimmingCharacters(in: .whitespacesAndNewlines)
    if host.isEmpty { return "请填写服务器地址。" }
    if host.contains("://") || host.contains("/") || host.contains("@") || host.rangeOfCharacter(from: .whitespacesAndNewlines) != nil { return "服务器地址只需主机名或 IP，不包含链接、路径或认证信息。" }
    if !(1...65535).contains(proxy.port) { return "端口必须是 1-65535 之间的整数。" }
    return nil
}

struct ContextualProxyCreation: View {
    @EnvironmentObject private var store: AppStore
    var onCreated: (UUID) -> Void
    @State private var proxy = ProxyEndpoint(name: "", host: "")
    @State private var port = "1080"
    @State private var password = ""
    @State private var error: String?
    private var canSave: Bool {
        editorValidName(proxy.name) && !proxy.host.isEmpty && editorInteger(port, range: 1...65535) != nil && !store.isReadOnly
    }
    var body: some View {
        TextField("节点名称", text: $proxy.name, prompt: Text("名称"))
        Picker("协议", selection: $proxy.kind) {
            ForEach([ProxyKind.socks5, .http, .https], id: \.self) { Text($0.rawValue.uppercased()).tag($0) }
        }
        TextField("服务器", text: $proxy.host, prompt: Text("主机名或 IP"))
        TextField("端口", text: $port, prompt: Text("1–65535"))
        TextField("用户名", text: $proxy.username, prompt: Text("可选"))
        EditorSecretField(title: "密码", text: $password, prompt: "可选")
        EditorFieldMessage(message: error)
        Button("保存并选择此代理") {
            guard canSave, let number = editorInteger(port, range: 1...65535) else { return }
            var updated = proxy
            updated.name = updated.name.trimmingCharacters(in: .whitespacesAndNewlines)
            updated.host = updated.host.trimmingCharacters(in: .whitespacesAndNewlines)
            updated.port = number
            if let message = proxyFieldError(updated) { error = message; return }
            guard store.saveProxy(updated, password: password) else { error = store.saveError; return }
            password = ""; onCreated(proxy.id)
        }.veyraAction().disabled(!canSave)
        .onDisappear { password = "" }
    }
}
struct ContextualDNSCreation: View {
    @EnvironmentObject private var store: AppStore
    var onCreated: (UUID) -> Void
    @State private var name = ""
    @State private var domain = ""
    @State private var resolver = "tls://223.5.5.5"
    @State private var error: String?
    var body: some View {
        TextField("策略名称", text: $name, prompt: Text("名称"))
        TextField("匹配域名", text: $domain, prompt: Text("example.com"))
        TextField("公共上游", text: $resolver, prompt: Text("tls://1.1.1.1"))
        EditorFieldMessage(message: error)
        Button("保存并绑定此策略") {
            let policy = DNSPolicy(name: name.trimmingCharacters(in: .whitespacesAndNewlines), domains: [domain.trimmingCharacters(in: .whitespacesAndNewlines)], mode: .publicOnly, publicResolvers: [resolver])
            guard store.saveDNS(policy) else { error = store.saveError; return }
            onCreated(policy.id)
        }.veyraAction().disabled(store.isReadOnly || !editorValidName(name) || domain.isEmpty || resolver.isEmpty)
    }
}

// An empty field is an incomplete draft, not a sheet-wide error. Show only actionable
// local feedback next to entered values; commit failures remain in the fixed shell.
struct EditorFieldMessage: View {
    let message: String?
    var body: some View {
        if let message, !message.isEmpty {
            Text(message).font(Veyra.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct EditorSecretField: View {
    let title: String
    @Binding var text: String
    var prompt = ""
    @State private var revealed = false
    @FocusState private var focused: Bool
    var body: some View {
        LabeledContent(title) {
            HStack(spacing: 6) {
                Group {
                    if revealed { TextField("", text: $text, prompt: Text(prompt)) }
                    else { SecureField("", text: $text, prompt: Text(prompt)) }
                }.labelsHidden().textFieldStyle(.roundedBorder).autocorrectionDisabled()
                    .accessibilityLabel(title).focused($focused)
                Button { revealed.toggle(); focused = true } label: {
                    Image(systemName: revealed ? "eye.slash" : "eye").frame(width: 18)
                }.buttonStyle(.borderless).help(revealed ? "隐藏\(title)" : "显示\(title)")
                    .accessibilityLabel(revealed ? "隐藏\(title)" : "显示\(title)")
                    .disabled(text.isEmpty)
            }
        }
    }
}

private func editorInteger(_ text: String, range: ClosedRange<Int>) -> Int? {
    guard !text.isEmpty, text.utf8.allSatisfy({ (48...57).contains($0) }), let value = Int(text), range.contains(value) else { return nil }
    return value
}
private func editorValidName(_ text: String) -> Bool {
    !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && text.utf8.count <= 256 && !text.unicodeScalars.contains {
        CharacterSet.controlCharacters.contains($0) || $0.properties.generalCategory == .format || $0.properties.generalCategory == .lineSeparator || $0.properties.generalCategory == .paragraphSeparator
    }
}

struct EditorShell<Content: View>: View {
    @Environment(\.dismiss) private var dismiss
    let title: String
    let subtitle: String
    let error: String?
    var isDirty = false
    var saveTitle = "保存"
    var canSave = true
    // Defaults retain all existing EditorShell call sites, including profile editors.
    var preferredWidth: CGFloat = 520
    var preferredHeight: CGFloat = 520
    let save: () -> Void
    @ViewBuilder var content: Content
    @State private var confirmDiscard = false
    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.system(size: 17, weight: .semibold))
                if !subtitle.isEmpty { Text(subtitle).font(Veyra.caption).foregroundStyle(.secondary) }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 18).padding(.vertical, 15)
                .background(.regularMaterial)
            Divider()
            content.frame(maxWidth: .infinity, maxHeight: .infinity)
            if let error, !error.isEmpty {
                ScrollView { InlineError(message: error).padding(.horizontal, 16).padding(.vertical, 8) }.frame(maxHeight: 84)
            }
            Divider()
            HStack(spacing: 8) {
                Spacer()
                Button("取消") { cancel() }.keyboardShortcut(.cancelAction).veyraAction()
                Button(saveTitle, action: save).keyboardShortcut(.defaultAction).veyraAction(.primary).disabled(!canSave)
            }.padding(.horizontal, 18).padding(.vertical, 12).background(.regularMaterial)
        }.font(Veyra.body).frame(width: preferredWidth, height: min(preferredHeight, 600)).background(Veyra.canvas)
            .interactiveDismissDisabled(isDirty)
            .confirmationDialog("放弃尚未保存的修改？", isPresented: $confirmDiscard, titleVisibility: .visible) {
                Button("放弃修改", role: .destructive) { dismiss() }
                Button("继续编辑", role: .cancel) {}
            }
    }
    private func cancel() { if isDirty { confirmDiscard = true } else { dismiss() } }
}
