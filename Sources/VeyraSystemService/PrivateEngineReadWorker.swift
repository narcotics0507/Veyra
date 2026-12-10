import Foundation

/// One bounded, private OS queue handles potentially blocking fixed-controller reads. It never accepts
/// an executable, controller URL, arbitrary path/method, or data-plane mutation. Only Sendable typed
/// values leave the queue; raw core JSON stays inside the operation's closure.
final class PrivateEngineReadWorker: Sendable {
    private let queue = DispatchQueue(label: "org.networkclient.system.private-engine-reads", qos: .utility)
    func run<Result: Sendable>(_ work: @escaping @Sendable () throws -> Result) async throws -> Result {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do { continuation.resume(returning: try work()) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }
}
