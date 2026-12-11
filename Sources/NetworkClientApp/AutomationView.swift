import AppKit
import SwiftUI
import NetworkPolicy

struct AutomationView: View {
    @EnvironmentObject private var store: AppStore
    @State private var editing: AutomationRule?
    @State private var deleting: AutomationRule?
    @State private var showsOfficeSettings = false
    var body: some View {
        PageScroll {
            Panel {
                VStack(alignment: .leading, spacing: 12) {
                    Toggle(isOn: Binding(get: { store.configuration.preferences.automationEnabled }, set: { setEnabled($0) })) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("自动切换场景").fontWeight(.semibold)
                            Text("打开系统代理后，Veyra 会按下方的网络条件选择场景。")
                                .font(Veyra.caption).foregroundStyle(.secondary)
                        }
                    }.toggleStyle(.switch).disabled(store.isReadOnly)
                    Divider()
                    HStack(spacing: 12) {
                        Label(observationTitle, systemImage: "network").foregroundStyle(.secondary).lineLimit(1)
                        Spacer(minLength: 0)
                        if let locked = store.configuration.preferences.manualProfileLockID {
                            Text("固定在 \(store.configuration.profiles.first { $0.id == locked }?.name ?? "当前场景")")
                                .foregroundStyle(.secondary)
                            Button("恢复自动切换") { store.setManualLock(nil) }.veyraAction().disabled(store.isReadOnly)
                        } else if let profile = store.appliedProfile ?? store.profile {
                            Text("当前场景 \(profile.name)").foregroundStyle(.secondary).lineLimit(1)
                        }
                    }.controlSize(.small)
                    WiFiPermissionControl()
                    Divider()
                    HStack(alignment: .center, spacing: 10) {
                        Image(systemName: "building.2").foregroundStyle(Veyra.accent).frame(width: 22)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(store.officeWiFiName.map { "办公 Wi-Fi · \($0)" } ?? "办公与外出切换")
                                .fontWeight(.medium).lineLimit(1)
                            Text("只设置办公 Wi-Fi。连到其他 Wi-Fi 时自动使用外出场景。")
                                .font(Veyra.caption).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        Button("设置办公 Wi-Fi…") { showsOfficeSettings = true }
                            .veyraAction(.primary).controlSize(.regular).disabled(store.isReadOnly)
                    }
                }
            }
            HStack {
                Text("什么时候切换").fontWeight(.semibold)
                Spacer()
                Button { addAutomation() } label: { Label("自定义规则", systemImage: "plus") }.veyraAction()
                    .disabled(store.isReadOnly || store.configuration.profiles.isEmpty).controlSize(.small)
            }
            if store.configuration.automations.isEmpty {
                Panel {
                    VStack(spacing: 10) {
                        EmptyState(icon: "bolt", title: "还没有自动切换规则", detail: "可使用上方的办公 Wi-Fi 设置，或按其他网络条件新建规则。")
                    }.padding(.vertical, 20)
                }
            } else {
                Panel(padding: 0) {
                    VStack(spacing: 0) {
                        ForEach(store.configuration.automations) { rule in
                            automationCard(rule)
                            if rule.id != store.configuration.automations.last?.id { Divider().padding(.leading, 44) }
                        }
                    }
                }
            }
            DisclosureGroup("切换与隐私说明") {
                VStack(alignment: .leading, spacing: 6) {
                    Text("仅切换已运行的本地服务，不自动启动代理。条件未知或同优先级冲突时保持现状。")
                    Text("Wi-Fi 名称读取需要你主动授权；名称本身不能证明网络身份。")
                    Text("地址可达条件仅检查你填写的目标。关闭自动切换即停止这些观察。")
                }.font(Veyra.caption).foregroundStyle(.secondary).padding(.top, 6)
            }.font(Veyra.caption).foregroundStyle(.secondary)
        }
        .sheet(item: $editing) { AutomationEditor(rule: $0).environmentObject(store) }
        .sheet(isPresented: $showsOfficeSettings) { OfficeWiFiEditor(store: store).environmentObject(store) }
        .onAppear {
            store.refreshWiFiInAutomation()
            requestWiFiIfNeeded()
        }
        .confirmationDialog("删除自动化？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
            Button("删除自动化", role: .destructive) { if let id = deleting?.id { _ = store.removeAutomation(id) }; deleting = nil }
        } message: { Text(deleting?.name ?? "") }
    }
    private var observationTitle: String {
        if let ssid = store.wifiObservation.name { return "当前 Wi-Fi \(ssid)" }
        return store.networkFacts.interface?.title ?? "当前网络待识别"
    }
    private func addAutomation() {
        guard let id = store.configuration.selectedProfileID else { return }
        editing = AutomationRule(name: "", profileID: id,
                                 conditions: .init(mode: .all, conditions: [.ssid(store.wifiObservation.name ?? "")]))
    }
    private func setEnabled(_ enabled: Bool) {
        store.setAutomationEnabled(enabled)
        if enabled { requestWiFiIfNeeded() }
    }
    private func requestWiFiIfNeeded() {
        guard store.configuration.preferences.automationEnabled, store.wifiObservation.permission == .notRequested,
              store.configuration.automations.contains(where: { $0.enabled && usesWiFi($0) }) else { return }
        store.requestWiFiPermission(automatically: true)
    }
    private func usesWiFi(_ rule: AutomationRule) -> Bool {
        rule.wifiSSID != nil || (rule.requiresReview && rule.context != .unknown) ||
            rule.conditions?.conditions.contains { $0.wifiName != nil } == true
    }
    private func automationCard(_ rule: AutomationRule) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: usesWiFi(rule) ? "wifi" : "bolt").foregroundStyle(.secondary).frame(width: 18).padding(.top, 4)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(rule.name).fontWeight(.medium)
                    if rule.requiresReview || rule.conditions == nil { StatusPill(text: "待设置条件", color: .orange) }
                }
                Text(conditionSummary(rule.conditions)).font(Veyra.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if !rule.requiresReview && rule.conditions != nil {
                    Text(matchStatus(rule)).font(Veyra.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 8)
            Picker("切换到", selection: Binding(get: { rule.profileID }, set: { value in
                var draft = rule; draft.profileID = value; _ = store.saveAutomation(draft)
            })) {
                ForEach(store.configuration.profiles) { Text($0.name).tag($0.id) }
                if !store.configuration.profiles.contains(where: { $0.id == rule.profileID }) {
                    Text("场景已失效").tag(rule.profileID)
                }
            }.frame(width: 200).disabled(store.isReadOnly).controlSize(.small)
            if rule.requiresReview || rule.conditions == nil {
                Button(usesWiFi(rule) ? "设置 Wi-Fi…" : "设置条件…") { editing = rule }.veyraAction().disabled(store.isReadOnly)
            }
            Toggle("启用 \(rule.name)", isOn: Binding(get: { rule.enabled }, set: { value in var draft = rule; draft.enabled = value; _ = store.saveAutomation(draft) }))
                .labelsHidden().toggleStyle(.switch).controlSize(.small).disabled(store.isReadOnly || rule.requiresReview)
            Menu {
                Button("编辑条件…") { editing = rule }
                Button("删除自动化…", role: .destructive) { deleting = rule }
            } label: { Image(systemName: "ellipsis").frame(width: 20, height: 20) }
                .menuStyle(.button).menuIndicator(.hidden).veyraAction(.icon).fixedSize().disabled(store.isReadOnly)
        }.padding(12).font(Veyra.body)
    }
    private func matchStatus(_ rule: AutomationRule) -> String {
        guard rule.enabled, store.configuration.preferences.automationEnabled else { return "已暂停" }
        if usesWiFi(rule) {
            switch store.wifiObservation.permission {
            case .notRequested: return "等待 Wi-Fi 授权"
            case .denied, .restricted: return "Wi-Fi 名称无法读取，请检查定位权限"
            case .allowed: break
            }
        }
        switch AutomationMatcher.evaluate(rule: rule, facts: store.networkFacts).result {
        case .matched: return store.hasActiveRuntime ? "当前网络符合条件" : "已匹配，等待开启系统代理"
        case .notMatched: return "当前网络不符合条件"
        case .unknown: return "等待网络信息"
        }
    }
}

private struct OfficeWiFiEditor: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var ssid: String
    @State private var office: UUID?
    @State private var away: UUID?
    @State private var error: String?
    private let initialSSID: String
    private let initialOffice: UUID?
    private let initialAway: UUID?

    init(store: AppStore) {
        let profiles = store.configuration.profiles
        let configuredOffice = store.officeWiFiRule(.office)?.profileID
        let configuredAway = store.officeWiFiRule(.external)?.profileID
        initialSSID = store.officeWiFiName ?? ""
        let officeScene = configuredOffice ?? store.profile?.id ?? profiles.first?.id
        initialOffice = officeScene
        initialAway = configuredAway ?? profiles.first { $0.id != officeScene }?.id
        _ssid = State(initialValue: initialSSID)
        _office = State(initialValue: initialOffice)
        _away = State(initialValue: initialAway)
    }

    var body: some View {
        EditorShell(title: "办公与外出切换", subtitle: "一个 Wi-Fi 名称，两种场景。", error: error,
                    isDirty: ssid != initialSSID || office != initialOffice || away != initialAway,
                    saveTitle: "保存并启用", canSave: !store.isReadOnly && !ssid.isEmpty && ssid.utf8.count <= 32 &&
                        office != nil && away != nil && office != away, preferredHeight: 415, save: save) {
            Form {
                Section("办公 Wi-Fi") {
                    TextField("Wi-Fi 名称", text: $ssid, prompt: Text("输入公司的 Wi-Fi 名称"))
                    WiFiPermissionControl { ssid = $0 }
                    if ssid.utf8.count > 32 { FieldCaption(text: "Wi-Fi 名称最多 32 字节。") }
                }
                Section("自动切换到") {
                    scenePicker("连到办公 Wi-Fi", selection: $office)
                    scenePicker("连到其他任意 Wi-Fi", selection: $away)
                    FieldCaption(text: "断网或读不到 Wi-Fi 名称时，保留当前场景。")
                    if store.configuration.profiles.count < 2 {
                        Button("创建外出场景…") {
                            dismiss()
                            store.section = .profiles
                            store.newProfile()
                        }.veyraAction()
                    }
                }
            }.formStyle(.grouped).autocorrectionDisabled()
        }.onAppear {
            if store.refreshWiFiInAutomation().permission == .notRequested {
                store.requestWiFiPermission(automatically: true)
            }
        }
    }

    private func scenePicker(_ title: String, selection: Binding<UUID?>) -> some View {
        Picker(title, selection: selection) {
            Text("选择场景…").tag(Optional<UUID>.none)
            ForEach(store.configuration.profiles) { Text($0.name).tag(Optional($0.id)) }
        }
    }

    private func save() {
        guard let office, let away else { return }
        if store.saveOfficeWiFi(ssid, atOffice: office, away: away) { dismiss() }
        else { error = store.saveError }
    }
}

private func conditionSummary(_ group: NetworkConditionGroup?) -> String {
    guard let group, !group.conditions.isEmpty else { return "请选择具体的 Wi-Fi 名称或其他条件" }
    let pieces = group.conditions.map { condition -> String in
        switch condition {
        case .interface(let kind): return kind.title
        case .ssid(let name): return "Wi-Fi 为 \(name)"
        case .otherSSID(let name): return "已连接到「\(name)」以外的 Wi-Fi"
        case .reachable(let host, let port): return "\(host):\(port) 可达"
        }
    }
    return pieces.joined(separator: group.mode == .all ? "，且 " : "，或 ")
}

struct AutomationEditor: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var rule: AutomationRule
    @State private var mode: ConditionMatchMode
    @State private var conditions: [ConditionDraft]
    @State private var error: String?
    private let original: AutomationRule
    private var usesWiFiCondition: Bool { conditions.contains { $0.kind == "ssid" || $0.kind == "otherSSID" } }
    init(rule: AutomationRule) {
        _rule = State(initialValue: rule)
        _mode = State(initialValue: rule.conditions?.mode ?? .all)
        let initial = rule.context == .external ? NetworkCondition.otherSSID(rule.wifiSSID ?? "") : .ssid(rule.wifiSSID ?? "")
        let existing = rule.conditions?.conditions ?? []
        _conditions = State(initialValue: existing.isEmpty ? [ConditionDraft(initial)] : existing.map(ConditionDraft.init))
        original = rule
    }
    var body: some View {
        EditorShell(title: "自动切换场景", subtitle: "选好触发条件和要切换到的场景。", error: error, isDirty: true, save: save) {
            Form {
                Section("自动化") {
                    TextField("名称", text: $rule.name)
                    Toggle("启用", isOn: $rule.enabled)
                    Picker("切换到", selection: $rule.profileID) {
                        ForEach(store.configuration.profiles) { Text($0.name).tag($0.id) }
                    }
                }
                if original.requiresReview {
                    Section {
                        Label("为这条旧规则选好 Wi-Fi 或设置其他条件，然后保存。", systemImage: "info.circle")
                            .foregroundStyle(.secondary)
                    }
                }
                Section("满足条件") {
                    if conditions.count > 1 {
                        Picker("组合方式", selection: $mode) {
                            Text("满足全部条件").tag(ConditionMatchMode.all)
                            Text("满足任一条件").tag(ConditionMatchMode.any)
                        }
                    }
                    ForEach($conditions) { $condition in
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Picker("类型", selection: $condition.kind) {
                                    Text("连接指定 Wi-Fi").tag("ssid")
                                    Text("连接其他 Wi-Fi").tag("otherSSID")
                                    Text("网络接口类型").tag("interface")
                                    Text("地址可达").tag("reachable")
                                }
                                Button { conditions.removeAll { $0.id == condition.id } } label: { Image(systemName: "minus.circle") }.veyraAction(.icon).accessibilityLabel("删除条件")
                            }
                            switch condition.kind {
                            case "ssid", "otherSSID":
                                TextField(condition.kind == "otherSSID" ? "基准 Wi-Fi 名称" : "Wi-Fi 名称", text: $condition.value,
                                          prompt: Text("例如公司的 Wi-Fi 名称"))
                                if condition.kind == "otherSSID" {
                                    FieldCaption(text: "连到其他 Wi-Fi 才切换。断网或读取失败时保留当前场景。")
                                    if let office = store.officeWiFiName, !office.isEmpty {
                                        Button("使用办公 Wi-Fi「\(office)」") { condition.value = office }.veyraAction()
                                    }
                                }
                                WiFiPermissionControl { condition.value = $0 }
                            case "reachable":
                                TextField("主机名或 IP", text: $condition.value)
                                TextField("TCP 端口", text: $condition.port)
                                FieldCaption(text: "仅向你填写的地址发起可达性检查，不发送业务内容。")
                            default:
                                Picker("接口", selection: $condition.interface) {
                                    ForEach(NetworkInterfaceKind.allCases, id: \.self) { Text($0.title).tag($0) }
                                }
                                if condition.interface == .wifi {
                                    FieldCaption(text: "这个条件匹配所有 Wi-Fi。区分公司和家里请选「连接指定 Wi-Fi」。")
                                }
                            }
                        }.padding(.vertical, 5)
                    }
                    Button { conditions.append(ConditionDraft()) } label: { Label("添加条件", systemImage: "plus") }.veyraAction()
                }
                Section {
                    DisclosureGroup("高级选项") {
                        TextField("优先级", value: $rule.priority, format: .number.grouping(.never))
                        FieldCaption(text: "数字越小越优先。同优先级有多个不同配置匹配时保持当前状态。")
                    }
                }
            }.formStyle(.grouped)
        }
        .onAppear { prepareWiFiCondition() }
        .onChange(of: usesWiFiCondition) { _, _ in prepareWiFiCondition() }
        .onChange(of: store.wifiObservation) { previous, observation in
            if previous.name == nil && observation.permission == .allowed { fillWiFiIfEmpty(observation) }
        }
    }
    private func prepareWiFiCondition() {
        guard usesWiFiCondition else { return }
        let observation = store.refreshWiFiInAutomation()
        if observation.permission == .notRequested {
            store.requestWiFiPermission(automatically: true)
        }
        fillWiFiIfEmpty(observation)
    }
    private func fillWiFiIfEmpty(_ observation: WiFiObservation) {
        guard let name = observation.name, conditions.count == 1,
              conditions[0].kind == "ssid", conditions[0].value.isEmpty else { return }
        conditions[0].value = name
    }
    private func save() {
        guard !conditions.isEmpty else { error = "请至少添加一个明确的网络条件。"; return }
        var values: [NetworkCondition] = []
        for condition in conditions {
            switch condition.kind {
            case "ssid", "otherSSID":
                let value = condition.value
                guard !value.isEmpty else { error = "请填写 Wi-Fi 名称。"; return }
                values.append(condition.kind == "otherSSID" ? .otherSSID(value) : .ssid(value))
            case "reachable":
                let host = condition.value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !host.isEmpty, !host.contains("://"), !host.contains("/"), let port = Int(condition.port), (1...65535).contains(port) else { error = "可达性条件需要有效的主机名或 IP，以及 1-65535 的 TCP 端口。"; return }
                values.append(.reachable(host: host, port: port))
            default: values.append(.interface(condition.interface))
            }
        }
        rule.conditions = NetworkConditionGroup(mode: mode, conditions: values)
        if rule.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            rule.name = store.configuration.profiles.first { $0.id == rule.profileID }.map { "切换到 \($0.name)" } ?? "自动切换"
        }
        rule.requiresReview = false
        guard store.saveAutomation(rule) else { error = store.saveError; return }
        dismiss()
    }
}
private struct ConditionDraft: Identifiable {
    let id = UUID()
    var kind = "ssid"
    var interface: NetworkInterfaceKind = .wifi
    var value = ""
    var port = "443"
    init() {}
    init(_ condition: NetworkCondition) {
        switch condition {
        case .interface(let kind): self.kind = "interface"; self.interface = kind
        case .ssid(let value): self.kind = "ssid"; self.value = value
        case .otherSSID(let value): self.kind = "otherSSID"; self.value = value
        case .reachable(let host, let port): self.kind = "reachable"; self.value = host; self.port = String(port)
        }
    }
}

private struct WiFiPermissionControl: View {
    @EnvironmentObject private var store: AppStore
    @State private var useAfterAuthorization = false
    var choose: ((String) -> Void)?

    var body: some View {
        HStack(spacing: 10) {
            switch store.wifiObservation.permission {
            case .notRequested:
                Text("macOS 需要定位授权才能读取 Wi-Fi 名称。").foregroundStyle(.secondary)
                Button("允许读取 Wi-Fi…") {
                    useAfterAuthorization = choose != nil
                    store.requestWiFiPermission()
                }.veyraAction(.primary)
            case .allowed:
                if let choose {
                    Text(store.wifiObservation.name.map { "当前 Wi-Fi \($0)" } ?? "已授权 · 暂未读到 Wi-Fi")
                        .foregroundStyle(.secondary)
                    Button("使用当前 Wi-Fi") {
                        if let name = store.refreshWiFiInAutomation().name { choose(name) }
                    }.veyraAction().disabled(store.wifiObservation.name == nil)
                } else {
                    Text("Wi-Fi 名称读取已授权")
                }
            case .denied:
                Text("定位权限未开启，Wi-Fi 条件暂时无法匹配。").foregroundStyle(.secondary)
                Button("打开定位服务") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                        NSWorkspace.shared.open(url)
                    }
                }.veyraAction()
            case .restricted:
                Text("系统限制了 Wi-Fi 名称读取")
            }
        }.font(Veyra.caption).controlSize(.small)
            .disabled(store.isSampleWorkspace || store.isReadOnly)
            .onChange(of: store.wifiObservation) { _, observation in
                guard useAfterAuthorization else { return }
                if let name = observation.name, observation.permission == .allowed {
                    choose?(name)
                    useAfterAuthorization = false
                } else if observation.permission == .denied || observation.permission == .restricted {
                    useAfterAuthorization = false
                }
            }
    }
}
