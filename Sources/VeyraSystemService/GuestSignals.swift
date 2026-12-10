import Foundation
import Darwin

final class FirstShutdownSignal: @unchecked Sendable {
    private let lock = NSLock()
    private var accepted = false

    func claim() -> Bool {
        lock.withLock {
            guard !accepted else { return false }
            accepted = true
            return true
        }
    }
}

/// Registered only after serve's hard guest/root gate. Exit never unlocks or clears armed intent.
final class GuestSignalMonitor: @unchecked Sendable {
    private var sources: [any DispatchSourceSignal] = []
    init(dataPlane: GuestDataPlane) {
        let first = FirstShutdownSignal()
        for number in [SIGTERM, SIGINT] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .global(qos: .utility))
            source.setEventHandler {
                guard first.claim() else { return }
                Task {
                    do {
                        try GuestAuthority.require()
                        try await dataPlane.shutdownKeepingProtection()
                        exit(0)
                    } catch {
                        // Never remove PF or reset a journal merely to make process exit look successful.
                        exit(1)
                    }
                }
            }
            sources.append(source); source.resume()
        }
    }
    deinit { for source in sources { source.cancel() } }
}
