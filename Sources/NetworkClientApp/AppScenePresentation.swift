import Combine
import Foundation

/// Owns the one store without forwarding traffic-only changes to the App's scenes.
@MainActor
final class AppScenePresentation: ObservableObject {
    struct Snapshot: Equatable {
        let appearance: String
        let showMenuBar: Bool
        let systemProxyEnabled: Bool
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
                 systemProxyEnabled: store.systemProxyEnabled,
                 runtimeTitle: store.runtimeTitle)
    }
}
