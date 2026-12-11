import Combine
import Foundation
import NetworkPolicy
import NetworkRuntime

/// Synthetic checks only: an injected configuration and memory vault, no local services.
@MainActor
enum AppScenePresentationChecks {
    @discardableResult
    static func run() throws -> Int {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("AppScenePresentationChecks-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        var configuration = AppConfiguration()
        configuration.preferences.appearance = "light"
        configuration.preferences.showMenuBar = false
        let store = AppStore(demoMode: true, configurationURL: root.appendingPathComponent("configuration.json"),
                             initialConfiguration: configuration, credentials: MemoryCredentialVault())
        var iconStates: [Bool] = []
        let scene = AppScenePresentation(store: store) { iconStates.append($0) }
        var passed = 0
        func require(_ value: @autoclosure () -> Bool, _ name: String) throws {
            guard value() else { throw Failure(name: name) }
            passed += 1
        }
        try require(scene.store === store, "presentation owns the exact injected store")
        try require(scene.snapshot.appearance == "light" && !scene.snapshot.showMenuBar && scene.snapshot.runtimeTitle == store.runtimeTitle,
                    "initial snapshot captures the initialized store")

        var scenePublications = 0
        var storePublications = 0
        let sceneObservation = scene.$snapshot.dropFirst().sink { _ in scenePublications += 1 }
        let storeObservation = store.objectWillChange.sink { _ in storePublications += 1 }
        defer { sceneObservation.cancel(); storeObservation.cancel() }
        let generation = UUID()
        let origin = Date(timeIntervalSince1970: 1_700_000_000)
        for second in 0..<64 {
            store.trafficUpText = "0 B/s"
            store.trafficDownText = "0 B/s"
            store.trafficTotalText = "0 B"
            store.activeConnectionCount = 0
            store.trafficHistory.record(RuntimeTrafficSnapshot(sampledAt: origin.addingTimeInterval(Double(second)),
                                                               uploadTotal: 0, downloadTotal: 0,
                                                               upBytesPerSecond: 0, downBytesPerSecond: 0, connections: []),
                                        generationID: generation)
            scene.refresh()
        }
        try require(storePublications >= 64, "traffic fixture actually publishes store changes")
        try require(scenePublications == 0, "traffic publications and refreshes do not publish a scene snapshot")
        try require(store.trafficHistory.samples.count == 64 && store.trafficHistory.latest?.uploadRate == 0,
                    "all actual zero samples remain intact")

        var preferences = store.configuration.preferences
        preferences.appearance = "dark"
        try require(store.commitPreferences(preferences), "synthetic appearance preference commits in memory")
        try require(scene.snapshot.appearance == "light", "willSet notifications do not synchronously read computed store state")
        scene.refresh()
        try require(scene.snapshot.appearance == "dark" && scenePublications == 1, "appearance change publishes one final snapshot")
        preferences.showMenuBar = true
        try require(store.commitPreferences(preferences), "synthetic menu preference commits in memory")
        scene.refresh()
        try require(scene.snapshot.showMenuBar && scenePublications == 2, "menu insertion follows committed preferences")

        store.runtimeStatus = EngineRuntimeStatus(state: .unknown)
        scene.refresh()
        try require(scene.snapshot.runtimeTitle == "本地运行状态未确认" && scenePublications == 3, "runtime state updates the title")
        store.runtimeStatus = EngineRuntimeStatus(state: .stopping)
        scene.refresh()
        try require(scene.snapshot.runtimeTitle == "正在停止本地服务" && scenePublications == 4, "stopping title remains live")
        store.shutdownInProgress = true
        scene.refresh()
        try require(scene.snapshot.runtimeTitle == "正在退出" && scenePublications == 5, "shutdown title takes precedence")
        store.shutdownInProgress = false
        store.runtimeStatus = EngineRuntimeStatus(state: .running)
        store.networkAccess = NetworkAccessPresentation(phase: .verifiedLocal)
        scene.refresh()
        try require(scene.snapshot.runtimeTitle == "代理链路已验证" && scenePublications == 6, "network verification updates the title")
        store.runtimeStatus = EngineRuntimeStatus(state: .failed)
        store.networkAccess = NetworkAccessPresentation(phase: .failed)
        scene.refresh()
        let settledPublications = scenePublications
        try require(scene.snapshot.runtimeTitle == "代理链路尚未验证" && settledPublications == 7, "failed title is retained")
        store.networkAccess = NetworkAccessPresentation()
        store.networkAccess.phase = .failed
        store.networkAccess.message = "Synthetic monitoring failure"
        scene.refresh()
        scene.refresh()
        try require(scenePublications == settledPublications, "final-value refresh ignores transient inactive-to-failed titles and detail-only changes")

        store.bulkCommitInFlight = true
        preferences.showMenuBar = false
        try require(!store.commitPreferences(preferences), "busy commit rejects the menu preference without a file write")
        scene.refresh()
        try require(store.configuration.preferences.showMenuBar && scene.snapshot.showMenuBar && scenePublications == settledPublications,
                    "rejected preference commit preserves the authoritative menu snapshot")
        store.bulkCommitInFlight = false
        try require(!FileManager.default.fileExists(atPath: store.configurationStore.url.path), "fixture writes no configuration")
        try require(!store.servicesStarted && store.managedDriver == nil && store.runtimeTask == nil && store.runtimeMonitor == nil && store.subscriptionMonitor == nil,
                    "fixture starts no services, runtime, or polling tasks")
        try require(iconStates == [false], "unrelated scene updates leave the proxy icon alone")
        store.systemProxyEnabled = true
        scene.refresh()
        scene.refresh()
        store.systemProxyEnabled = false
        scene.refresh()
        try require(iconStates == [false, true, false] && !scene.snapshot.systemProxyEnabled,
                    "the Dock and menu scene follow each committed proxy state transition once")
        let office = NetworkProfile(name: "办公")
        let away = NetworkProfile(name: "外出")
        var workspace = store.configuration
        workspace.profiles = [office, away]
        workspace.selectedProfileID = office.id
        store.configuration = workspace
        scene.refresh()
        try require(scene.snapshot.menu.current?.id == office.id && scene.snapshot.menu.switchTitle == "切换场景 · 办公",
                    "the stopped menu shows the selected scene")
        store.appliedProfile = office
        store.systemProxyEnabled = true
        store.configuration.selectedProfileID = away.id
        scene.refresh()
        try require(scene.snapshot.menu.current?.id == office.id, "editing another scene does not move the running checkmark")
        let runningPublications = scenePublications
        for tick in 1...32 {
            store.trafficDownText = "\(tick) KB/s"
            scene.refresh()
        }
        try require(scenePublications == runningPublications, "live traffic does not invalidate an open scene menu")
        store.appliedProfile = away
        scene.refresh()
        try require(scene.snapshot.menu.choices.map(\.id) == [office.id, away.id] && scene.snapshot.menu.current?.id == away.id,
                    "a committed scene switch updates the checkmark by identity")
        return passed
    }

    private struct Failure: LocalizedError {
        let name: String
        var errorDescription: String? { "AppScenePresentation check failed: \(name)" }
    }
}
