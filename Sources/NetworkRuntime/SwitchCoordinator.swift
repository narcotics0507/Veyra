import Foundation
import NetworkPolicy

public enum SwitchPhase: String, CaseIterable, Sendable {
    case idle, preparing, validating, applying, checking, committed, rollingBack, failed
}

public struct SwitchEvent: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let date: Date
    public let phase: SwitchPhase
    public let message: String

    public init(id: UUID = UUID(), date: Date = Date(), phase: SwitchPhase, message: String) {
        self.id = id
        self.date = date
        self.phase = phase
        self.message = message
    }
}

public struct SwitchResult: Sendable {
    public let success: Bool
    public let activeProfileID: UUID?
    public let events: [SwitchEvent]
    public let message: String
    public let engineError: EngineRuntimeError?
    public let rollbackFailed: Bool

    public init(success: Bool, activeProfileID: UUID?, events: [SwitchEvent], message: String,
                engineError: EngineRuntimeError? = nil, rollbackFailed: Bool = false) {
        self.success = success
        self.activeProfileID = activeProfileID
        self.events = events
        self.message = message
        self.engineError = engineError
        self.rollbackFailed = rollbackFailed
    }
}

public enum ProfileSwitchAuthorization: Sendable {
    case manual
    case automation(AutomationSelection)
}

public actor SwitchCoordinator {
    private let driver: any EngineDriver
    private var isSwitching = false
    private var activeProfileID: UUID?
    private let operationTimeout: Duration

    public private(set) var phase: SwitchPhase = .idle
    public private(set) var events: [SwitchEvent] = []
    public private(set) var lastResult: SwitchResult?

    public init(driver: any EngineDriver, operationTimeout: Duration = .seconds(30)) {
        self.driver = driver
        self.operationTimeout = operationTimeout
    }

    public func currentProfileID() -> UUID? {
        activeProfileID
    }

    /// Called after an explicit stop or lost host. Invalidates even an in-flight commit.
    public func invalidateActiveProfile(reason: String) {
        invalidationVersion += 1
        activeProfileID = nil
        emit(.failed, reason)
        _ = finish(success: false, message: reason)
    }

    private var invalidationVersion: UInt64 = 0

    public func switchProfile(
        to profile: NetworkProfile,
        proxies: [ProxyEndpoint],
        context: NetworkContext,
        allowManualOverride: Bool = false
    ) async -> SwitchResult {
        await performSwitch(to: profile, proxies: proxies, context: context, allowManualOverride: allowManualOverride, authorization: nil)
    }

    public func switchProfile(to profile: NetworkProfile, proxies: [ProxyEndpoint], authorization: ProfileSwitchAuthorization) async -> SwitchResult {
        await performSwitch(to: profile, proxies: proxies, context: .unknown, allowManualOverride: false, authorization: authorization)
    }

    private func performSwitch(to profile: NetworkProfile, proxies: [ProxyEndpoint], context: NetworkContext, allowManualOverride: Bool, authorization: ProfileSwitchAuthorization?) async -> SwitchResult {
        guard !isSwitching else {
            let message = "Another profile switch is already in progress."
            // A rejected caller must not replace the in-flight switch's UI state.
            return SwitchResult(
                success: false,
                activeProfileID: activeProfileID,
                events: [SwitchEvent(phase: .failed, message: message)],
                message: message
            )
        }

        isSwitching = true
        defer { isSwitching = false }
        events = []
        emit(.preparing, "Preparing profile \(profile.name).")

        let previousProfileID = activeProfileID
        let switchInvalidationVersion = invalidationVersion
        var previousState: EngineSnapshot?
        var attemptedApply = false

        do {
            try Task.checkCancellation()
            emit(.validating, "Validating network context and policy.")
            if let authorization {
                switch authorization {
                case .manual:
                    emit(.validating, "Explicit user profile selection authorized; policy validation is still required.")
                case .automation(let selection):
                    guard selection.state == .selected, selection.profileID == profile.id else {
                        throw SwitchFailure(message: "Automation did not select this profile unambiguously.")
                    }
                    emit(.validating, "Matching automation selection authorized; policy validation is still required.")
                }
            } else {
                let contextIsSafe = context != .unknown
                    && profile.context != .unknown
                    && profile.context == context
                guard contextIsSafe || allowManualOverride else {
                    throw SwitchFailure(message: "Unknown or mismatched network context; explicit manual override is required.")
                }
                if !contextIsSafe {
                    emit(.validating, "Explicit manual override accepted for unknown or mismatched network context.")
                }
            }

            let issues = PolicyValidator.validate(profile: profile, proxies: proxies)
            for issue in issues where issue.severity == .warning {
                emit(.validating, "Warning: \(issue.message)")
            }
            let errors = issues.filter { $0.severity == .error }
            guard errors.isEmpty else {
                throw SwitchFailure(message: "Policy validation failed: " + errors.map(\.message).joined(separator: "; "))
            }
            let configuration = try ConfigurationCompiler.compile(profile: profile, proxies: proxies)
            for warning in configuration.warnings {
                emit(.validating, "Compiler warning: \(warning)")
            }

            try Task.checkCancellation()
            let driver = self.driver
            previousState = try await Self.withDeadline(operationTimeout) { try await driver.snapshot() }
            try Task.checkCancellation()
            guard invalidationVersion == switchInvalidationVersion else { throw EngineRuntimeError.hostLost }
            emit(.applying, "Applying compiled configuration.")
            // Even a throwing apply may have partially mutated the driver's state.
            attemptedApply = true
            try await Self.withDeadline(operationTimeout) {
                try await driver.apply(profile: profile, proxies: proxies, configuration: configuration)
            }
            try Task.checkCancellation()
            emit(.checking, "Checking applied configuration health.")
            try await Self.withDeadline(operationTimeout) { try await driver.healthCheck() }
            try Task.checkCancellation()

            guard invalidationVersion == switchInvalidationVersion else { throw EngineRuntimeError.hostLost }
            activeProfileID = profile.id
            let message = "Profile \(profile.name) committed successfully."
            emit(.committed, message)
            return finish(success: true, message: message)
        } catch {
            let engineError = error as? EngineRuntimeError
            let failure = error is CancellationError
                ? "Profile switch was cancelled."
                : error.localizedDescription

            guard invalidationVersion == switchInvalidationVersion else {
                activeProfileID = nil
                let message = "Engine state was invalidated; no active profile is confirmed."
                emit(.failed, message)
                return finish(success: false, message: message)
            }
            if attemptedApply, let previousState {
                emit(.rollingBack, "Switch failed: \(failure) Restoring the previous engine state.")
                do {
                    // A detached cleanup task does not inherit the caller's cancellation.
                    // Await it fully before releasing the busy flag or returning a result.
                    let driver = self.driver
                    let timeout = operationTimeout
                    try await Task.detached {
                        try await Self.withDeadline(timeout) { try await driver.restore(snapshot: previousState) }
                    }.value
                    guard invalidationVersion == switchInvalidationVersion else { throw EngineRuntimeError.hostLost }
                    activeProfileID = previousProfileID
                    let restoration = previousProfileID == nil
                        ? "Previous engine state restored; no known-good active profile."
                        : "Previous active profile restored."
                    let message = "Switch failed: \(failure) \(restoration)"
                    emit(.failed, message)
                    return finish(success: false, message: message, engineError: engineError)
                } catch {
                    // Restoration was not confirmed: never report the old profile as active.
                    activeProfileID = nil
                    let message = "Switch failed: \(failure) Rollback failed: \(error.localizedDescription) Engine state is unknown; no active profile is confirmed."
                    emit(.failed, message)
                    return finish(success: false, message: message, engineError: engineError, rollbackFailed: true)
                }
            }

            let message = "Switch failed before applying: \(failure)"
            emit(.failed, message)
            return finish(success: false, message: message, engineError: engineError)
        }
    }

    /// Structured cancellation keeps the busy flag held until an operation has actually settled.
    /// Managed IPC additionally enforces a transport deadline and closes stdin on expiry.
    private nonisolated static func withDeadline<T: Sendable>(_ timeout: Duration, operation: @escaping @Sendable () async throws -> T) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await operation() }
            group.addTask { try await Task.sleep(for: timeout); throw EngineRuntimeError.deadlineExceeded }
            defer { group.cancelAll() }
            guard let result = try await group.next() else { throw EngineRuntimeError.deadlineExceeded }
            return result
        }
    }

    private func emit(_ phase: SwitchPhase, _ message: String) {
        self.phase = phase
        events.append(SwitchEvent(phase: phase, message: message))
    }

    private func finish(success: Bool, message: String, engineError: EngineRuntimeError? = nil, rollbackFailed: Bool = false) -> SwitchResult {
        let result = SwitchResult(success: success, activeProfileID: activeProfileID, events: events, message: message,
                                  engineError: engineError, rollbackFailed: rollbackFailed)
        lastResult = result
        return result
    }

    private struct SwitchFailure: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }
}
