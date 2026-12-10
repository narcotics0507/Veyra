import AppKit
import SwiftUI
import NetworkPolicy

@main
struct NetworkClientApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var scenePresentation: AppScenePresentation
    private var store: AppStore { scenePresentation.store }

    private static let menuBarIcon: NSImage? = {
        guard let url = Bundle.main.url(forResource: "VeyraMenuBarTemplate", withExtension: "png"),
              let image = NSImage(contentsOf: url) else { return nil }
        image.size = NSSize(width: 16, height: 16)
        image.isTemplate = true
        return image
    }()

    init() {
        var checking = CommandLine.arguments.contains("--self-check") || CommandLine.arguments.contains("--product-checks") || CommandLine.arguments.contains("--snapshot-dir") || CommandLine.arguments.contains("--design-previews") || CommandLine.arguments.contains("--quit-runtime-check") || CommandLine.arguments.contains(SystemServiceInspection.argument)
        #if DEBUG
        checking = checking || PhysicalSystemTrialCheck.requested || CommandLine.arguments.contains("--system-proxy-check") ||
            CommandLine.arguments.contains("--subscription-refresh-check") ||
            CommandLine.arguments.contains("--default-proxy-check") || CommandLine.arguments.contains("--port-conflict-check") ||
            CommandLine.arguments.contains("--proxybridge-check") || CommandLine.arguments.contains("--sidebar-animation-check") ||
            CommandLine.arguments.contains("--live-policy-check")
        #endif
        _scenePresentation = StateObject(wrappedValue: AppScenePresentation(store: IsolatedQAWorkspace.makeStoreIfRequested() ?? AppStore(demoMode: checking ? true : nil, managesSystemProxy: !checking)))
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
                .frame(width: 720, height: 610)
                .preferredColorScheme(scenePresentation.snapshot.appearance == "dark" ? .dark : scenePresentation.snapshot.appearance == "light" ? .light : nil)
        }
        MenuBarExtra(isInserted: Binding(get: { scenePresentation.snapshot.showMenuBar }, set: { value in
            var preferences = store.configuration.preferences
            preferences.showMenuBar = value
            _ = store.commitPreferences(preferences)
            scenePresentation.refresh()
        })) {
            VeyraMenuBarContent().environmentObject(store)
        } label: {
            (Self.menuBarIcon.map { Image(nsImage: $0) } ?? Image(systemName: "point.3.connected.trianglepath.dotted"))
                .renderingMode(.template)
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

private struct VeyraMenuBarContent: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Text("Veyra · \(store.runtimeTitle)")
        Text(store.runtimeSubtitle)
        Divider()
        Button("显示 Veyra") { openWindow(id: "main"); NSApplication.shared.activate(ignoringOtherApps: true) }
            .keyboardShortcut("0")
        if store.managesSystemProxy {
            Toggle("系统代理", isOn: Binding(get: { store.systemProxyEnabled }, set: { store.setSystemProxy($0) }))
                .disabled(store.connectionActionBusy || (!store.systemProxyEnabled && !store.canStart))
        } else if store.hasActiveRuntime {
            Button(store.hasSystemCaptureSession ? "断开并保持保护" : "停止本地代理") { store.stopManagedRuntime() }
                .disabled(store.runtimeOperation || store.connectionActionBusy)
            if store.hasUnappliedChanges {
                Button("应用已保存的更改") { store.startOrApply() }.disabled(store.runtimeOperation || store.connectionActionBusy)
            }
        } else {
            Button(store.runtimeButtonTitle) { store.startOrApply() }.disabled(!store.canStart || store.connectionActionBusy)
        }
        if !store.configuration.profiles.isEmpty {
            Menu("切换并应用场景") {
                ForEach(store.configuration.profiles) { profile in
                    Button(profile.name) { store.activateProfile(profile.id) }
                        .disabled(store.runtimeOperation || store.isSampleWorkspace)
                }
            }
        }
        if store.configuration.preferences.manualProfileLockID != nil {
            Button("解除场景锁定") { store.setManualLock(nil) }
        }
        Button("复制本地代理地址") {
            NSPasteboard.general.clearContents()
            let listeners = store.usesSystemTunnel ? EngineListenSettings.systemTunnel : store.activeLocalListeners
            NSPasteboard.general.setString("127.0.0.1:\(listeners.mixedPort)", forType: .string)
        }
        Divider()
        SettingsLink { Text("设置…") }
        Button("退出 Veyra") { NSApplication.shared.terminate(nil) }.keyboardShortcut("q")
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
        if let icon = VeyraMark.bundledImage { NSApplication.shared.applicationIconImage = icon }
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { Self.openMainWindow?() }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
