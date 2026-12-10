import Foundation
import NetworkPolicy

/// A complete in-memory engine state that can be restored after a failed switch.
public enum EngineSnapshot: Sendable {
    case inactive
    case applied(profile: NetworkProfile, configuration: CompiledConfiguration)
    case managed(ManagedEngineToken)
}

/// Implementations must capture and restore the complete applied state, including
/// an inactive state. A throwing apply may have mutated state; a throwing restore
/// means the engine state is no longer confirmed. Use one coordinator per driver.
public protocol EngineDriver: Sendable {
    func snapshot() async throws -> EngineSnapshot
    func apply(profile: NetworkProfile, configuration: CompiledConfiguration) async throws
    func apply(profile: NetworkProfile, proxies: [ProxyEndpoint], configuration: CompiledConfiguration) async throws
    func healthCheck() async throws
    func restore(snapshot: EngineSnapshot) async throws
}

public extension EngineDriver {
    func apply(profile: NetworkProfile, proxies: [ProxyEndpoint], configuration: CompiledConfiguration) async throws {
        try await apply(profile: profile, configuration: configuration)
    }
}

/// A deterministic simulation only: no processes, sockets, or system configuration.
public actor SimulationDriver: EngineDriver {
    private var state: EngineSnapshot = .inactive
    private var healthCheckShouldFail = false

    public init() {}

    /// When true, all subsequent health checks fail until reset to false.
    public func setHealthCheckFailure(_ fail: Bool) {
        healthCheckShouldFail = fail
    }

    public func snapshot() async throws -> EngineSnapshot {
        try Task.checkCancellation()
        return state
    }

    public func apply(profile: NetworkProfile, configuration: CompiledConfiguration) async throws {
        try Task.checkCancellation()
        state = .applied(profile: profile, configuration: configuration)
    }

    public func healthCheck() async throws {
        try Task.checkCancellation()
        if healthCheckShouldFail {
            throw SimulationError.healthCheckFailed
        }
    }

    public func restore(snapshot: EngineSnapshot) async throws {
        state = snapshot
    }

    private enum SimulationError: Error, LocalizedError {
        case healthCheckFailed

        var errorDescription: String? { "Simulated engine health check failed." }
    }
}
