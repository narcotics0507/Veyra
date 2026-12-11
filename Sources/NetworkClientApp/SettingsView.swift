import AppKit
import SwiftUI
import NetworkPolicy

struct SettingsView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme
    @State private var tab = "general"
    @State private var mixedPort = ""
    @State private var httpPort = ""
    @State private var socksPort = ""
    @State private var dnsPort = ""
    @State private var corePort = ""
    @State private var controllerPort = ""
    @State private var error: String?
    @State private var saved = false
    @State private var confirmExample = false
    @State private var confirmRecovery = false
    private var stopped: Bool { !store.runtimeOperation && !store.hasActiveRuntime && !store.hasSystemCaptureSession && (store.runtimeStatus == nil || store.runtimeStatus?.state == .stopped) }

    var body: some View {
        let formShape = RoundedRectangle(cornerRadius: Veyra.radius, style: .continuous)
        VStack(spacing: Veyra.sectionGap) {
            HStack(spacing: 5) {
                settingsTab("通用", icon: "gearshape", tag: "general")
                settingsTab("网络", icon: "network", tag: "network")
                settingsTab("数据与诊断", icon: "doc.text.magnifyingglass", tag: "privacy")
                settingsTab("关于", icon: "info.circle", tag: "about")
            }.padding(5).veyraNavigationSurface()
            Group {
                switch tab {
                case "network": network
                case "privacy": privacy
                case "about": about
                default: general
                }
            }.scrollContentBackground(.hidden)
                .background(Veyra.surface, in: formShape)
                .clipShape(formShape)
                .overlay(formShape.strokeBorder(Veyra.separator, lineWidth: 0.5))
            InlineError(message: error)
        }.font(Veyra.body).frame(maxWidth: 760).padding(Veyra.pageGutter)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .onAppear { loadPorts() }
            .onChange(of: mixedPort) { _, _ in saved = false }
            .onChange(of: httpPort) { _, _ in saved = false }
            .onChange(of: socksPort) { _, _ in saved = false }
            .onChange(of: dnsPort) { _, _ in saved = false }
            .onChange(of: corePort) { _, _ in saved = false }
            .onChange(of: controllerPort) { _, _ in saved = false }
            .confirmationDialog("进入示例工作区？", isPresented: $confirmExample, titleVisibility: .visible) {
                Button("浏览示例") { store.enterExampleMode() }
            } message: { Text("你自己的工作区会保留。示例中的修改不会写入磁盘，也不能建立真实连接。") }
            .confirmationDialog("新建工作区？", isPresented: $confirmRecovery, titleVisibility: .visible) {
                Button("新建工作区", role: .destructive) { store.recoverWithNewWorkspace() }
            } message: { Text("原始配置由恢复流程保留，新工作区从空白开始。") }
    }

    private func settingsTab(_ title: String, icon: String, tag: String) -> some View {
        Button { tab = tag } label: {
            Label(title, systemImage: icon)
                .lineLimit(1)
                .foregroundStyle(tab == tag ? Veyra.accentLabel(in: colorScheme) : Color.primary)
        }.buttonStyle(VeyraControlStyle(appearance: tab == tag ? .selected : .quiet, height: 32, horizontalPadding: 11))
            .accessibilityAddTraits(tab == tag ? .isSelected : [])
    }

    private var general: some View {
        Form {
            Section("外观") {
                Picker("主题", selection: Binding(get: { store.appearance }, set: { store.setAppearance($0) })) {
                    Text("跟随系统").tag("system"); Text("浅色").tag("light"); Text("深色").tag("dark")
                }.disabled(store.isReadOnly)
                Toggle("在菜单栏显示 Veyra", isOn: preference(\.showMenuBar)).disabled(store.isReadOnly)
            }
            Section("自动化") {
                LabeledContent("网络条件观察", value: store.configuration.preferences.automationEnabled ? "已开启" : "已关闭")
                HStack {
                    Text(store.automationStatusText).font(Veyra.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("管理自动化") { store.section = .automation }
                        .veyraAction()
                }
            }
            Section("使用范围") {
                if store.managesSystemProxy {
                    LabeledContent("连接方式", value: "macOS 系统代理")
                    FieldCaption(text: "遵循系统代理设置的应用使用 Veyra。")
                } else {
                    LabeledContent("代理与 DNS", value: store.usesSystemTunnel ? "系统隧道" : "独立本地服务")
                }
            }
        }.formStyle(.grouped)
    }

    private var network: some View {
        Form {
            if !store.managesSystemProxy {
              Section("系统接入与网络保护") {
                LabeledContent("保存的连接方式", value: store.usesSystemTunnel ? "系统隧道（用户意向）" : "本地代理（旧工作区兼容）")
                LabeledContent("当前状态", value: store.networkAccess.title)
                FieldCaption(text: store.systemSetupMessage ?? "保存意向不等于安装或启用。旧工作区不会因升级自动申请权限；需要明确选择配套安装包并完成系统服务检查。")
                HStack {
                    Button("选择配套安装包…") { store.chooseSystemServiceInstaller() }.veyraAction()
                    Button("检查并使用系统接入") { store.completeSystemAccessSetup() }.veyraAction()
                }.disabled(store.isReadOnly || store.isSampleWorkspace || store.connectionActionBusy || store.hasActiveRuntime)
                if store.usesSystemTunnel {
                    LabeledContent("保护范围", value: "武装期间全局保护")
                    FieldCaption(text: "停止或退出只断开管理连接，不自动解除保护。需要恢复系统直连时，必须单独解除保护并完成管理员授权。系统接入未通过普通请求与受控隧道回执验证前，不显示已连接。")
                    Stepper("隧道 MTU：\(store.configuration.preferences.systemAccess.mtu)", value: Binding(
                        get: { store.configuration.preferences.systemAccess.mtu },
                        set: { store.updateSystemAccessMTU($0) }), in: 1280...1500, step: 20)
                        .disabled(!stopped || store.isReadOnly)
                }
                HStack {
                    Button("断开管理并保留保护") { store.stopManagedRuntime() }.veyraAction()
                        .disabled(!store.hasSystemCaptureSession || store.connectionActionBusy || store.isReadOnly)
                    Button("解除网络保护…", role: .destructive) { store.requestUnlockNetworkProtection() }.veyraAction()
                        .disabled(!store.systemProtectionNeedsUnlock || store.connectionActionBusy || store.isReadOnly)
                    if store.usesSystemTunnel {
                        Button("改用本地代理") { store.useLegacyLocalProxyMode() }.veyraAction()
                            .disabled(!stopped || store.systemProtectionNeedsUnlock || store.isReadOnly)
                    }
                }
              }
            }
            Section("连接与流量") {
                Toggle("采样当前服务处理的连接与流量", isOn: preference(\.connectionMonitoringEnabled)).disabled(!stopped || store.isReadOnly || store.systemProtectionNeedsUnlock)
                FieldCaption(text: stopped && !store.systemProtectionNeedsUnlock ? "仅在内存中保留当前连接与最近 120 次采样，不保存浏览历史。系统模式通过受限只读 IPC 返回服务处理的流量，非整机网卡统计；部分连接列表会标注返回数量。" : "请先停止服务；若系统代次或保护仍被保留，需明确解除保护后再更改绑定的采样设置。")
            }
            if store.usesSystemTunnel {
                let ports = EngineListenSettings.systemTunnel
                Section("系统隧道代理端口") {
                    LabeledContent("HTTP / SOCKS5 混合", value: "127.0.0.1:\(ports.mixedPort)")
                    LabeledContent("SOCKS5", value: "127.0.0.1:\(ports.socksPort ?? ports.mixedPort)")
                    LabeledContent("HTTP / HTTPS", value: "127.0.0.1:\(ports.httpPort ?? ports.mixedPort)")
                }
            }
            Section("本地代理模式端口") {
                TextField("HTTP / SOCKS5 混合", text: $mixedPort)
                TextField("HTTP / HTTPS（可选）", text: $httpPort)
                TextField("SOCKS5（可选）", text: $socksPort)
                TextField("DNS 入口", text: $dnsPort)
                TextField("DNS 上游服务", text: $corePort)
                TextField("采样接口（留空自动选择）", text: $controllerPort)
                HStack {
                    Text("127.0.0.1 · 端口 1024–65535，且互不相同").font(Veyra.caption).foregroundStyle(.secondary)
                    Spacer()
                    if saved { Label("已保存", systemImage: "checkmark").font(Veyra.caption).foregroundStyle(Veyra.accentLabel(in: colorScheme)) }
                    Button("保存端口") { savePorts() }.veyraAction(.primary).disabled(!portsDirty)
                }
            }.disabled(!stopped || store.isReadOnly)
            if !stopped {
                Section { Label("停止本地服务后才能修改端口。", systemImage: "info.circle").font(Veyra.caption).foregroundStyle(.secondary) }
            }
            Section {
                DisclosureGroup("诊断工具") {
                    Button("查看脱敏配置…") { store.showConfiguration = true }.veyraAction()
                    Button("检查本地服务") { store.revalidateManagedRuntime() }.veyraAction().disabled(store.runtimeOperation || store.runtimeStatus?.state != .running)
                    FieldCaption(text: "服务检查不代表远端代理可用；出口实测在代理页面执行。")
                }
            }
        }.formStyle(.grouped)
    }

    private var privacy: some View {
        Form {
            if !store.managesSystemProxy {
                Section("权限") {
                    LabeledContent("系统接入", value: store.networkAccess.phase == .verifiedSystem ? "当前代次已验证" : "尚未验证")
                    LabeledContent("网络保护", value: store.systemProtectionNeedsUnlock ? "未解除" : "未武装")
                }
            }
            Section("问题反馈") {
                Button { store.exportSupportLog() } label: {
                    Label("导出诊断日志…", systemImage: "square.and.arrow.up")
                }.veyraAction()
                FieldCaption(text: "可附在 GitHub Issue。日志只记录版本、连接状态和最近的诊断事件。")
            }
            Section("配置备份") {
                LabeledContent("保存范围", value: store.isSampleWorkspace ? "临时示例，不保存" : "仅此 Mac")
                FieldCaption(text: "备份场景、分流规则、DNS 和节点设置。恢复备份会替换当前保存的配置。")
                HStack {
                    Button { store.exportConfiguration() } label: { Label("备份配置…", systemImage: "square.and.arrow.up") }.veyraAction()
                    Button { store.importConfiguration() } label: { Label("恢复配置备份…", systemImage: "square.and.arrow.down") }.veyraAction()
                        .disabled(store.isReadOnly || store.runtimeOperation || store.importBusy || store.bulkCommitInFlight)
                }
                DisclosureGroup("备份详情") {
                    FieldCaption(text: "密码、UUID 与订阅地址独立保存在当前账户的本地数据中，不包含在默认导出中。")
                    Button("在 Finder 中显示本地配置") { NSWorkspace.shared.activateFileViewerSelecting([store.configurationStore.url]) }.veyraAction()
                        .disabled(store.isSampleWorkspace)
                }
            }
            Section("示例与恢复") {
                if store.isSampleWorkspace {
                    Button("返回我的工作区") { store.leaveExampleMode() }.veyraAction().disabled(store.demoMode)
                } else {
                    Button("浏览示例工作区…") { confirmExample = true }.veyraAction()
                        .disabled(store.runtimeOperation || store.runtimeStatus?.state == .running || store.bulkCommitInFlight)
                }
                if store.isReadOnly {
                    FieldCaption(text: "配置读取失败时保持只读，不覆盖原始文件。")
                    Button("新建工作区…") { confirmRecovery = true }.veyraAction().disabled(!store.loadFailed || store.shutdownInProgress)
                }
            }
        }.formStyle(.grouped)
    }

    private var about: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    VeyraMark(size: 36, proxyEnabled: store.systemProxyEnabled)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Veyra").fontWeight(.semibold)
                        Text("本地代理、分流规则与域名解析").font(Veyra.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "开发构建")
                        .font(Veyra.caption).foregroundStyle(.secondary)
                }.padding(.vertical, 4)
            }
            Section("组件") {
                LabeledContent("Mihomo 与 CoreDNS", value: store.enginesAvailable ? "安装可用" : "当前安装未包含")
                FieldCaption(text: "组件可用不表示服务已启动，也不表示互联网已连通。")
            }
            Section("软件更新") {
                if let updater = ReleaseUpdater.configured {
                    if let status = store.releaseUpdate.status {
                        FieldCaption(text: status)
                    }
                    HStack {
                        Button("检查更新") { Task { await store.checkForReleaseUpdate(using: updater) } }.veyraAction()
                            .disabled(store.releaseUpdate.busy || store.isSampleWorkspace)
                        if let candidate = store.releaseUpdate.candidate {
                            Button("更新至 \(candidate.manifest.version)") { Task { await store.installAvailableUpdate() } }
                                .veyraAction(.primary)
                                .disabled(store.connectionActionBusy || store.isReadOnly)
                        }
                    }
                    FieldCaption(text: "Veyra 打开时自动检查。选中更新后会下载并安装，macOS 可能要求管理员授权。")
                } else {
                    FieldCaption(text: "这份本地测试版尚未连接正式更新渠道。")
                }
            }
            Section {
                DisclosureGroup("开源许可") {
                    Text("Veyra 采用 GPLv3。内置组件的许可与来源随 App 分发。")
                        .font(Veyra.caption).foregroundStyle(.secondary)
                }
            }
        }.formStyle(.grouped)
    }

    private func preference(_ keyPath: WritableKeyPath<ProductPreferences, Bool>) -> Binding<Bool> {
        Binding(get: { store.configuration.preferences[keyPath: keyPath] }, set: { value in
            var preferences = store.configuration.preferences
            preferences[keyPath: keyPath] = value
            error = store.commitPreferences(preferences) ? nil : store.saveError
        })
    }
    private var portsDirty: Bool {
        let listeners = store.configuration.preferences.listeners
        return mixedPort != String(listeners.mixedPort) || httpPort != (listeners.httpPort.map(String.init) ?? "") ||
            socksPort != (listeners.socksPort.map(String.init) ?? "") || dnsPort != String(listeners.mihomoDNSPort) ||
            corePort != String(listeners.coreDNSPort) || controllerPort != (listeners.controllerPort.map(String.init) ?? "")
    }
    private func loadPorts() {
        let listeners = store.configuration.preferences.listeners
        mixedPort = String(listeners.mixedPort); dnsPort = String(listeners.mihomoDNSPort); corePort = String(listeners.coreDNSPort)
        httpPort = listeners.httpPort.map(String.init) ?? ""
        socksPort = listeners.socksPort.map(String.init) ?? ""
        controllerPort = listeners.controllerPort.map(String.init) ?? ""
    }
    private func savePorts() {
        guard stopped else { error = "请先停止代理。"; return }
        guard let mixed = Int(mixedPort), let dns = Int(dnsPort), let core = Int(corePort),
              [controllerPort, httpPort, socksPort].allSatisfy({ $0.isEmpty || Int($0) != nil }) else {
            error = "监听端口必须是有效整数。"; return
        }
        var preferences = store.configuration.preferences
        preferences.listeners = EngineListenSettings(mixedPort: mixed, mihomoDNSPort: dns, coreDNSPort: core,
                                                      controllerPort: Int(controllerPort), httpPort: Int(httpPort),
                                                      socksPort: Int(socksPort))
        do { try preferences.listeners.validate() } catch { self.error = error.localizedDescription; return }
        guard store.commitPreferences(preferences) else { error = store.saveError; return }
        error = nil; loadPorts(); saved = true
    }
}
