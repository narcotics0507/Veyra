import AppKit
import SwiftUI
import NetworkPolicy

@main
struct NetworkClientApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var scenePresentation: AppScenePresentation
    private var store: AppStore { scenePresentation.store }

    init() {
        var checking = CommandLine.arguments.contains("--self-check") || CommandLine.arguments.contains("--product-checks") || CommandLine.arguments.contains("--snapshot-dir") || CommandLine.arguments.contains("--design-previews") || CommandLine.arguments.contains("--quit-runtime-check") || CommandLine.arguments.contains(SystemServiceInspection.argument)
        #if DEBUG
        checking = checking || PhysicalSystemTrialCheck.requested || CommandLine.arguments.contains("--system-proxy-check") ||
            CommandLine.arguments.contains("--subscription-refresh-check") ||
            CommandLine.arguments.contains("--default-proxy-check") || CommandLine.arguments.contains("--port-conflict-check") ||
            CommandLine.arguments.contains("--proxybridge-check") || CommandLine.arguments.contains("--sidebar-animation-check") ||
            CommandLine.arguments.contains("--live-policy-check")
        #endif
        let isCheck = checking
        _scenePresentation = StateObject(wrappedValue: AppScenePresentation(
            store: IsolatedQAWorkspace.makeStoreIfRequested() ?? AppStore(demoMode: isCheck ? true : nil, managesSystemProxy: !isCheck)
        ) { enabled in
            if !isCheck, let icon = VeyraIcons.app(proxyEnabled: enabled) {
                NSApplication.shared.applicationIconImage = icon
            }
        })
        DevelopmentChecks.selfCheckIfRequested()
    }

    var body: some Scene {
        Window("Veyra", id: "main") {
            VeyraRootView().environmentObject(store)
                .frame(minWidth: 860, minHeight: 640)
                .preferredColorScheme(scenePresentation.snapshot.appearance == "dark" ? .dark : scenePresentation.snapshot.appearance == "light" ? .light : nil)
        }
        .defaultSize(width: 1000, height: 700)
        .windowToolbarStyle(.unifiedCompact)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("新建…") {
                    AppDelegate.openMainWindow?()
                    if store.section == .profiles { store.newProfile() }
                    else if store.section == .proxies { store.showNodeImport = true }
                    else { store.section = .rules; store.newRule() }
                }.keyboardShortcut("n")
            }
            CommandGroup(after: .importExport) {
                Button("导入节点…") { AppDelegate.openMainWindow?(); store.showNodeImport = true }.keyboardShortcut("i")
                Button("添加订阅…") { AppDelegate.openMainWindow?(); store.showSubscriptionImport = true }
                Divider()
                Button("恢复 Veyra 配置备份…") { AppDelegate.openMainWindow?(); store.importConfiguration() }.keyboardShortcut("o")
                Button("备份 Veyra 配置…") { store.exportConfiguration() }.keyboardShortcut("e", modifiers: [.command, .shift])
            }
            CommandGroup(replacing: .help) {
                Button("Veyra 使用与安全说明") {
                    if let url = Bundle.main.url(forResource: "QuickStart.zh-CN", withExtension: "txt") { NSWorkspace.shared.open(url) }
                    else { store.errorMessage = "请打开完整的 Veyra.app，或阅读安装包中的使用说明。" }
                }
            }
        }
        Settings {
            SettingsView().environmentObject(store)
                .tint(Veyra.accent)
                .frame(width: 720, height: 610)
                .preferredColorScheme(scenePresentation.snapshot.appearance == "dark" ? .dark : scenePresentation.snapshot.appearance == "light" ? .light : nil)
        }
        MenuBarExtra(isInserted: Binding(get: { scenePresentation.snapshot.showMenuBar }, set: { value in
            var preferences = store.configuration.preferences
            preferences.showMenuBar = value
            _ = store.commitPreferences(preferences)
            scenePresentation.refresh()
        })) {
            VeyraMenuBarContent(state: scenePresentation.snapshot.menu, store: store)
        } label: {
            (VeyraIcons.menuBar(proxyEnabled: scenePresentation.snapshot.systemProxyEnabled).map { Image(nsImage: $0) }
                ?? Image(systemName: "paperplane"))
                .renderingMode(.original)
                .accessibilityLabel("Veyra：\(scenePresentation.snapshot.runtimeTitle)")
        }
    }
}

private struct VeyraRootView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        ContentView().onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            store.refreshWiFiAfterActivation()
        }.onAppear {
            AppDelegate.runtimeStore = store
            AppDelegate.openMainWindow = {
                openWindow(id: "main")
                NSApplication.shared.activate(ignoringOtherApps: true)
            }
            store.startServicesIfAuthorized()
        }
    }
}

struct VeyraMenuBarContent: View {
    let state: AppScenePresentation.MenuState
    // Use the store for actions only. Observing its traffic samples recreates a tracking submenu.
    let store: AppStore
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Button("显示 Veyra") { openWindow(id: "main"); NSApplication.shared.activate(ignoringOtherApps: true) }
            .keyboardShortcut("0")
        Toggle("系统代理", isOn: Binding(get: { state.proxyEnabled }, set: { store.setSystemProxy($0) }))
            .disabled(!state.canToggleProxy)
        Menu(state.switchTitle) {
            Picker("场景", selection: Binding(get: { state.current?.id }, set: { id in
                if let id, !store.connectionActionBusy { store.activateProfile(id) }
            })) {
                ForEach(state.choices) { choice in Text(choice.name).tag(Optional(choice.id)) }
            }.pickerStyle(.inline).labelsHidden()
        }.disabled(!state.canSwitchScene)
        Divider()
        SettingsLink { Text("设置") }
        Button("退出") { NSApplication.shared.terminate(nil) }.keyboardShortcut("q")
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    static weak var runtimeStore: AppStore?
    static var openMainWindow: (() -> Void)?
    private var terminationPending = false
    private var terminationApproved = false

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        Self.trace("termination requested")
        if terminationApproved { return .terminateNow }
        guard let store = Self.runtimeStore else { return .terminateNow }
        if !store.hasManagedSession && !store.runtimeOperation && !store.bulkCommitInFlight && store.nodeTestTasks.isEmpty && !store.hasPendingConnectionCleanup {
            store.factsMonitor.stop()
            store.pendingFetchTask?.cancel()
            store.subscriptionMonitor?.cancel()
            return .terminateNow
        }
        guard !terminationPending else { return .terminateCancel }
        terminationPending = true
        Task { @MainActor in
            Self.trace("termination cleanup began")
            if await store.shutdownManagedRuntime() {
                Self.trace("termination cleanup confirmed")
                if CommandLine.arguments.contains("--quit-runtime-check") {
                    do { try NativeQuitChecks.verify(store) }
                    catch { print("FAIL native runtime termination verification: \(error)"); exit(1) }
                }
                terminationApproved = true
                Self.trace("termination approved after cleanup")
                sender.terminate(nil)
            } else {
                let alert = NSAlert()
                alert.messageText = "停止状态尚未确认"
                alert.informativeText = "可以取消退出继续检查。继续退出后，宿主会尝试清理自己的进程，但无法保证清理成功。现有 ClashParty 与系统网络设置不会被更改。"
                alert.addButton(withTitle: "取消退出")
                alert.addButton(withTitle: "仍然退出")
                let shouldQuit = alert.runModal() == .alertSecondButtonReturn
                terminationPending = false
                if shouldQuit { terminationApproved = true; sender.terminate(nil) }
            }
        }
        // Return to the event loop before awaiting MainActor cleanup; terminateLater
        // can hold an AppKit nested loop that starves the queued actor job.
        return .terminateCancel
    }

    static func trace(_ message: String) {
        guard CommandLine.arguments.contains("--snapshot-dir") || CommandLine.arguments.contains("--quit-runtime-check") else { return }
        FileHandle.standardError.write(Data(("SNAPSHOT " + message + "\n").utf8))
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { Self.openMainWindow?() }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
