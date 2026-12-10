import Combine
import Foundation

/// Owns the one store without forwarding traffic-only changes to the App's scenes.
@MainActor
final class AppScenePresentation: ObservableObject {
    struct Snapshot: Equatable {
        let appearance: String
        let showMenuBar: Bool
        let runtimeTitle: String
    }

    let store: AppStore
    @Published private(set) var snapshot: Snapshot
    private var observation: AnyCancellable?

    init(store: AppStore) {
        self.store = store
        snapshot = Self.capture(store)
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
        if next != snapshot { snapshot = next }
    }

    private static func capture(_ store: AppStore) -> Snapshot {
        Snapshot(appearance: store.appearance,
                 showMenuBar: store.configuration.preferences.showMenuBar,
                 runtimeTitle: store.runtimeTitle)
    }
}
