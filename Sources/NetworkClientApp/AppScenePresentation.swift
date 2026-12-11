import Combine
import Foundation

/// Owns the one store without forwarding traffic-only changes to the App's scenes.
@MainActor
final class AppScenePresentation: ObservableObject {
    struct SceneChoice: Equatable, Identifiable {
        let id: UUID
        let name: String
    }

    struct MenuState: Equatable {
        let proxyEnabled: Bool
        let canToggleProxy: Bool
        let canSwitchScene: Bool
        let choices: [SceneChoice]
        let current: SceneChoice?

        var switchTitle: String { current.map { "切换场景 · " + $0.name } ?? "切换场景" }

        @MainActor init(_ store: AppStore) {
            proxyEnabled = store.systemProxyEnabled
            canToggleProxy = store.managesSystemProxy && !store.connectionActionBusy && (proxyEnabled || store.canStart)
            choices = store.configuration.profiles.map { SceneChoice(id: $0.id, name: $0.name) }
            canSwitchScene = !choices.isEmpty && !store.connectionActionBusy && !store.isSampleWorkspace && !store.isReadOnly
            // Browsing a different scene in the editor does not change the applied one.
            let profile = proxyEnabled ? store.appliedProfile : store.profile
            current = profile.map { SceneChoice(id: $0.id, name: $0.name) }
        }
    }

    struct Snapshot: Equatable {
        let appearance: String
        let showMenuBar: Bool
        let menu: MenuState
        var systemProxyEnabled: Bool { menu.proxyEnabled }
        let runtimeTitle: String
    }

    let store: AppStore
    @Published private(set) var snapshot: Snapshot
    private var observation: AnyCancellable?
    private let proxyStateChanged: (Bool) -> Void

    init(store: AppStore, proxyStateChanged: @escaping (Bool) -> Void = { _ in }) {
        self.store = store
        self.proxyStateChanged = proxyStateChanged
        snapshot = Self.capture(store)
        proxyStateChanged(snapshot.systemProxyEnabled)
        observation = store.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                // objectWillChange precedes assignment. Read final values on the next
                // main-run-loop turn, including any synchronous status transitions.
                MainActor.assumeIsolated { self?.refresh() }
            }
    }

    /// Also used after a menu preference commit, including a rejected commit.
    func refresh() {
        let next = Self.capture(store)
        guard next != snapshot else { return }
        let changedProxy = next.systemProxyEnabled != snapshot.systemProxyEnabled
        snapshot = next
        if changedProxy { proxyStateChanged(next.systemProxyEnabled) }
    }

    private static func capture(_ store: AppStore) -> Snapshot {
        Snapshot(appearance: store.appearance,
                 showMenuBar: store.configuration.preferences.showMenuBar,
                 menu: MenuState(store),
                 runtimeTitle: store.runtimeTitle)
    }
}
