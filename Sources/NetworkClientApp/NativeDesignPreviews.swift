import AppKit
import SwiftUI
import NetworkRuntime
import NetworkPolicy

// Explicitly opt-in for the development export only. Actual app windows keep native scrolling.
private struct NativeDesignPreviewKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    var nativeDesignPreview: Bool {
        get { self[NativeDesignPreviewKey.self] }
        set { self[NativeDesignPreviewKey.self] = newValue }
    }
}

/// Exports actual page content, not window screenshots. Never queries a display or another app.
@MainActor
enum NativeDesignPreviews {
    static func write(store: AppStore, directory: URL) async throws -> Int {
        // Never mutate a real workspace, even if this development API is called accidentally.
        guard store.demoMode else { throw PreviewError.requiresDemoWorkspace }
        let manager = FileManager.default
        var isDirectory: ObjCBool = false
        if manager.fileExists(atPath: directory.path, isDirectory: &isDirectory) {
            guard isDirectory.boolValue, try manager.contentsOfDirectory(atPath: directory.path).isEmpty else {
                throw PreviewError.outputNotEmpty
            }
        } else {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true)
        }

        var count = 0
        for scheme in [ColorScheme.light, .dark] {
            let suffix = scheme == .dark ? "dark" : "light"
            try render(OverviewContent(), title: "概览", store: store, scheme: scheme,
                       to: directory.appendingPathComponent("overview-content-\(suffix).png"))
            count += 1
            await Task.yield()
            try render(ProfilesView(), title: "场景", store: store, scheme: scheme,
                       to: directory.appendingPathComponent("profiles-content-\(suffix).png"))
            count += 1
            await Task.yield()
            try render(WelcomeView(), title: "欢迎", store: store, scheme: scheme,
                       to: directory.appendingPathComponent("welcome-content-\(suffix).png"))
            count += 1
            await Task.yield()
            try renderProxyFixture(store: store, scheme: scheme, to: directory.appendingPathComponent("proxies-\(suffix).png"))
            try render(DNSPoliciesView(), title: "DNS", store: store, scheme: scheme,
                       to: directory.appendingPathComponent("dns-\(suffix).png"))
            try render(AutomationView(), title: "自动化", store: store, scheme: scheme,
                       to: directory.appendingPathComponent("automation-\(suffix).png"))
            try render(RulesView(), title: "规则", store: store, scheme: scheme,
                       to: directory.appendingPathComponent("rules-\(suffix).png"))
            count += 4
            count += try renderMonitoringFixtures(store: store, scheme: scheme, directory: directory, suffix: suffix)
            for (size, width) in [("compact", CGFloat(620)), ("normal", CGFloat(840))] {
                for fixture in OverviewFixture.allCases {
                    try renderOverviewFixture(fixture, store: store, scheme: scheme, width: width,
                                              to: directory.appendingPathComponent("overview-long-\(fixture.rawValue)-\(size)-\(suffix).png"))
                    count += 1
                    await Task.yield()
                }
            }
        }
        print("WROTE SwiftUI 内容布局预览：\(count) 张。复用实际页面，不是完整窗口截图；导出不等于视觉验收通过。")
        print("SKIP 原生侧栏、标题栏、材质合成、List / Table 及平台控件完整外观：需另行人工验收，未生成替代内容。")
        return count
    }

    private static func renderMonitoringFixtures(store: AppStore, scheme: ColorScheme, directory: URL, suffix: String) throws -> Int {
        let before = store.trafficHistory
        let events = store.supportEvents
        defer { store.trafficHistory = before; store.supportEvents = events }
        let rows = [
            RuntimeConnection(id: "1", host: "docs.example.net", destination: "192.0.2.10", port: 443,
                process: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                rule: "ProcessPathRegex", chain: ["DIRECT"], upload: 400, download: 62_500),
            RuntimeConnection(id: "2", host: "assets.example.net", destination: "192.0.2.20", port: 443,
                process: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
                rule: "Match", chain: store.configuration.proxies.first.map { ["proxy-" + $0.id.uuidString.lowercased()] } ?? [],
                upload: 46_000, download: 435_000)
        ]
        let generation = UUID()
        for index in 0..<32 {
            let snapshot = RuntimeTrafficSnapshot(sampledAt: Date().addingTimeInterval(Double(index - 31) * 1.5),
                uploadTotal: UInt64(index * 1000), downloadTotal: UInt64(index * 8000),
                upBytesPerSecond: Double((index * 187) % 3100), downBytesPerSecond: Double((index * index * 313) % 11_000),
                connections: rows, totalConnectionCount: nil, connectionListTruncated: false)
            _ = store.trafficHistory.record(snapshot, generationID: generation)
        }
        store.recordSupportEvent(.proxyStarted)
        store.recordSupportEvent(.policyUpdated)
        store.recordSupportEvent(.automationSwitch)
        try render(DiagnosticsView(), title: "连接", store: store, scheme: scheme,
                   to: directory.appendingPathComponent("connections-\(suffix).png"))
        try render(TrafficView(), title: "流量", store: store, scheme: scheme,
                   to: directory.appendingPathComponent("traffic-\(suffix).png"))
        try render(ActivityView(), title: "活动", store: store, scheme: scheme,
                   to: directory.appendingPathComponent("activity-\(suffix).png"))
        return 3
    }

    private static func renderProxyFixture(store: AppStore, scheme: ColorScheme, to url: URL) throws {
        let original = store.configuration
        let originalTests = store.nodeTests
        defer { store.configuration = original; store.nodeTests = originalTests }
        var configuration = original
        var subscription = SubscriptionSource(name: "示例订阅", displayHost: "example.net")
        let firstProxy = configuration.proxies.first
        for title in ["北美 · 西岸", "东亚 · 首尔", "东亚 · 东京"] {
            configuration.proxies.append(ProxyEndpoint(name: title, host: "example.net", sourceID: subscription.id))
        }
        let members = configuration.proxies.filter { $0.sourceID == subscription.id }
        subscription.automaticGroups = [.init(name: "自动选择", strategy: .fallback, members: members.map(\.id))]
        configuration.subscriptions.append(subscription)
        store.configuration = configuration
        for (node, latency) in zip(members, [179, 423, 671]) {
            store.nodeTests[node.id] = .init(testing: false, milliseconds: latency, testedProxy: node)
        }
        if let firstProxy { store.nodeTests[firstProxy.id] = .init(testing: false, message: "测试未通过", testedProxy: firstProxy) }
        try render(ProxiesView(), title: "代理", store: store, scheme: scheme, to: url)
    }

    private enum OverviewFixture: String, CaseIterable {
        case unknown, unapplied
        var title: String {
            switch self {
            case .unknown: "长名称 · 状态与流量未知（预览数据）"
            case .unapplied: "长名称 · 运行与编辑分离（预览数据）"
            }
        }
    }

    // Fixtures are in-memory only. Restore synchronously before yielding to the next export;
    // no commit, service startup, credential lookup, network sampling or engine operation occurs.
    private static func renderOverviewFixture(_ fixture: OverviewFixture, store: AppStore,
                                               scheme: ColorScheme, width: CGFloat, to url: URL) throws {
        guard store.demoMode, !store.configuration.profiles.isEmpty else {
            throw PreviewError.requiresDemoWorkspace
        }
        let configuration = store.configuration
        let runtimeStatus = store.runtimeStatus
        let networkAccess = store.networkAccess
        let runtimeOperation = store.runtimeOperation
        let appliedProfile = store.appliedProfile
        let appliedProxies = store.appliedProxies
        let appliedListeners = store.appliedListeners
        let activeConnectionCount = store.activeConnectionCount
        let trafficUpText = store.trafficUpText
        let trafficDownText = store.trafficDownText
        let trafficTotalText = store.trafficTotalText
        let automationStatusText = store.automationStatusText
        defer {
            store.configuration = configuration
            store.runtimeStatus = runtimeStatus
            store.runtimeOperation = runtimeOperation
            store.appliedProfile = appliedProfile
            store.appliedProxies = appliedProxies
            store.appliedListeners = appliedListeners
            store.activeConnectionCount = activeConnectionCount
            store.trafficUpText = trafficUpText
            store.trafficDownText = trafficDownText
            store.trafficTotalText = trafficTotalText
            store.automationStatusText = automationStatusText
            store.networkAccess = networkAccess
        }
        var previewConfiguration = configuration
        previewConfiguration.profiles[0].name = "研发联调与跨区域测试 · 东京 / 新加坡备用出口（尚未应用）"
        previewConfiguration.selectedProfileID = previewConfiguration.profiles[0].id
        store.configuration = previewConfiguration
        store.runtimeOperation = false
        store.activeConnectionCount = nil
        store.trafficUpText = "—"
        store.trafficDownText = "—"
        store.trafficTotalText = "—"
        store.automationStatusText = "等待网络条件确认；不会自动应用"
        switch fixture {
        case .unknown:
            store.appliedProfile = nil
            store.runtimeStatus = EngineRuntimeStatus(state: .unknown, message: "尚未确认本地服务状态；未知流量不显示为零。")
            store.networkAccess = NetworkAccessPresentation(phase: .inactive)
        case .unapplied:
            var runningProfile = previewConfiguration.profiles.last!
            runningProfile.name = "办公网络 · 当前正在运行的稳定出口（与编辑场景不同）"
            store.appliedProfile = runningProfile
            store.appliedListeners = store.effectiveListeners
            store.runtimeStatus = EngineRuntimeStatus(state: .running, profileID: runningProfile.id, message: "仅用于内容布局预览，没有启动服务。")
            store.networkAccess = NetworkAccessPresentation(phase: .localReady, profileID: runningProfile.id,
                                                             message: "预览数据：本地入口就绪，未验证链路；没有启动服务。")
        }
        try render(OverviewContent(), title: fixture.title, store: store, scheme: scheme,
                   width: width, height: 620, to: url)
    }

    private struct OverviewContent: View {
        var body: some View {
            OverviewView().frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private static func render<Content: View>(_ content: Content, title: String, store: AppStore,
                                              scheme: ColorScheme, width: CGFloat = 840,
                                              height: CGFloat = 620, to url: URL) throws {
        let renderer = ImageRenderer(content:
            ContentPreview(title: title, content: content, width: width, height: height)
                .environmentObject(store)
                .environment(\.nativeDesignPreview, true)
                .environment(\.colorScheme, scheme)
                .font(Veyra.body)
                .tint(Veyra.accent)
        )
        renderer.scale = 2
        renderer.isOpaque = true
        renderer.proposedSize = ProposedViewSize(width: width, height: nil)

        // Keep semantic NSColor resolution in sync with the SwiftUI appearance during this export.
        // performAsCurrentDrawingAppearance restores the caller's drawing appearance afterwards.
        var image: CGImage?
        if let appearance = NSAppearance(named: scheme == .dark ? .darkAqua : .aqua) {
            appearance.performAsCurrentDrawingAppearance { image = renderer.cgImage }
        } else {
            image = renderer.cgImage
        }
        guard let image, image.width > 0, image.height > 0,
              let data = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else {
            throw PreviewError.renderFailed(title)
        }
        try data.write(to: url, options: .withoutOverwriting)
    }

    private struct ContentPreview<Content: View>: View {
        let title: String
        let content: Content
        let width: CGFloat
        let height: CGFloat
        var body: some View {
            VStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 5) {
                    Text("SwiftUI 内容布局预览 · \(title)").font(.system(size: 13, weight: .semibold))
                    Text("实际页面内容 · 宽 \(Int(width)) pt · 不是完整窗口截图")
                        .font(Veyra.caption).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Veyra.pageGutter).padding(.vertical, 12)
                Divider()
                content.frame(width: width, height: height, alignment: .topLeading).clipped()
                Divider()
                Text("仅核对内容布局，不代表完整窗口验收。原生平台控件、侧栏、标题栏、材质与滚动仍需人工检查；导出保留渲染器限制，不用替代外观掩盖。")
                    .font(Veyra.caption).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Veyra.pageGutter).padding(.vertical, 12)
            }.frame(width: width).background(Veyra.canvas)
        }
    }

    private enum PreviewError: LocalizedError {
        case outputNotEmpty
        case requiresDemoWorkspace
        case renderFailed(String)
        var errorDescription: String? {
            switch self {
            case .requiresDemoWorkspace: "内容预览仅接受显式启用的内存示例工作区，不读取或修改实际配置。"
            case .outputNotEmpty: "请选择新的或空的布局预览输出目录，不覆盖现有文件。"
            case .renderFailed(let title): "无法生成“\(title)”的 SwiftUI 内容布局预览；未生成替代界面。"
            }
        }
    }
}
