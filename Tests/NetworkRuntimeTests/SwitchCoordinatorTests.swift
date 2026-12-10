import Foundation
import NetworkPolicy
import NetworkRuntime
import XCTest

@MainActor
final class SwitchCoordinatorTests: XCTestCase {
    func testSuccessfulSwitchCommitsAndExposesEvents() async throws {
        let driver = SimulationDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let profile = makeProfile("Office")

        let initialPhase = await coordinator.phase
        XCTAssertEqual(initialPhase, .idle)
        let result = await coordinator.switchProfile(to: profile, proxies: [], context: .office)

        XCTAssertTrue(result.success, result.message)
        XCTAssertEqual(result.activeProfileID, profile.id)
        XCTAssertEqual(result.events.first?.phase, .preparing)
        XCTAssertEqual(result.events.last?.phase, .committed)
        XCTAssertTrue(result.events.contains { $0.phase == .validating })
        XCTAssertTrue(result.events.contains { $0.phase == .applying })
        XCTAssertTrue(result.events.contains { $0.phase == .checking })
        let activeID = await coordinator.currentProfileID()
        let events = await coordinator.events
        let phase = await coordinator.phase
        let lastResult = await coordinator.lastResult
        XCTAssertEqual(activeID, profile.id)
        XCTAssertEqual(events, result.events)
        XCTAssertEqual(phase, .committed)
        XCTAssertEqual(lastResult?.activeProfileID, profile.id)
        let snapshot = try await driver.snapshot()
        guard case .applied(let appliedProfile, _) = snapshot else {
            return XCTFail("Successful switch must be applied in the driver.")
        }
        XCTAssertEqual(appliedProfile, profile)
    }

    func testUnknownAndMismatchedContextsBlockBeforeDriverAccess() async {
        let cases: [(NetworkContext, NetworkContext)] = [
            (.office, .unknown), (.unknown, .office), (.office, .external)
        ]
        for (profileContext, observedContext) in cases {
            let driver = ControlledDriver()
            let coordinator = SwitchCoordinator(driver: driver)
            let profile = makeProfile("Blocked", context: profileContext)
            let result = await coordinator.switchProfile(to: profile, proxies: [], context: observedContext)

            XCTAssertFalse(result.success)
            XCTAssertNil(result.activeProfileID)
            XCTAssertTrue(result.message.contains("manual override"))
            let counts = await driver.callCounts()
            XCTAssertEqual(counts.snapshot, 0)
            XCTAssertEqual(counts.apply, 0)
        }
    }

    func testExplicitManualOverridePermitsUnknownAndMismatchedContexts() async {
        let cases: [(NetworkContext, NetworkContext)] = [
            (.office, .unknown), (.unknown, .office), (.unknown, .unknown), (.office, .external)
        ]
        for (profileContext, observedContext) in cases {
            let coordinator = SwitchCoordinator(driver: SimulationDriver())
            let profile = makeProfile("Manual", context: profileContext)
            let result = await coordinator.switchProfile(
                to: profile, proxies: [], context: observedContext, allowManualOverride: true
            )
            XCTAssertTrue(result.success, result.message)
            XCTAssertEqual(result.activeProfileID, profile.id)
            XCTAssertTrue(result.events.contains { $0.message.contains("manual override accepted") })
        }
    }

    func testValidationFailureCannotApplyEvenWithManualOverride() async {
        let driver = ControlledDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        var invalid = makeProfile("Invalid")
        invalid.defaultAction = .proxy
        invalid.defaultProxyID = UUID()

        let result = await coordinator.switchProfile(
            to: invalid, proxies: [], context: .unknown, allowManualOverride: true
        )

        XCTAssertFalse(result.success)
        XCTAssertTrue(result.message.contains("Policy validation failed"), result.message)
        XCTAssertFalse(result.events.contains { $0.phase == .applying })
        let counts = await driver.callCounts()
        XCTAssertEqual(counts.snapshot, 0)
        XCTAssertEqual(counts.apply, 0)
    }

    func testRejectedContextPreservesPreviouslyCommittedProfile() async {
        let driver = ControlledDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let original = makeProfile("Original")
        let committed = await coordinator.switchProfile(to: original, proxies: [], context: .office)
        XCTAssertTrue(committed.success, committed.message)

        let result = await coordinator.switchProfile(to: makeProfile("Blocked"), proxies: [], context: .unknown)
        XCTAssertFalse(result.success)
        XCTAssertEqual(result.activeProfileID, original.id)
        let driverProfile = await driver.appliedProfileID()
        XCTAssertEqual(driverProfile, original.id)
        let counts = await driver.callCounts()
        XCTAssertEqual(counts.apply, 1)
        XCTAssertEqual(counts.restore, 0)
    }

    func testHealthCheckFailureRestoresKnownGoodConfiguration() async throws {
        let driver = SimulationDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let original = makeProfile("Original")
        let first = await coordinator.switchProfile(to: original, proxies: [], context: .office)
        XCTAssertTrue(first.success, first.message)
        let before = try await driver.snapshot()
        await driver.setHealthCheckFailure(true)
        var replacement = makeProfile("Replacement")
        replacement.defaultAction = .block

        let result = await coordinator.switchProfile(to: replacement, proxies: [], context: .office)

        XCTAssertFalse(result.success)
        XCTAssertEqual(result.activeProfileID, original.id)
        XCTAssertTrue(result.events.contains { $0.phase == .rollingBack })
        XCTAssertTrue(result.message.contains("Previous active profile restored"))
        let after = try await driver.snapshot()
        guard case .applied(let previousProfile, let previousConfiguration) = before,
              case .applied(let restoredProfile, let restoredConfiguration) = after else {
            return XCTFail("Known-good applied configuration should be restored.")
        }
        XCTAssertEqual(restoredProfile, previousProfile)
        XCTAssertEqual(restoredConfiguration.mihomo, previousConfiguration.mihomo)
        XCTAssertEqual(restoredConfiguration.coreDNS, previousConfiguration.coreDNS)
    }

    func testPartiallyMutatingApplyFailureRestoresKnownGoodProfile() async {
        let driver = ControlledDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let original = makeProfile("Original")
        let first = await coordinator.switchProfile(to: original, proxies: [], context: .office)
        XCTAssertTrue(first.success, first.message)
        await driver.setApplyFailure(true)

        let result = await coordinator.switchProfile(to: makeProfile("Replacement"), proxies: [], context: .office)

        XCTAssertFalse(result.success)
        XCTAssertEqual(result.activeProfileID, original.id)
        XCTAssertTrue(result.message.contains("Injected apply failure"))
        XCTAssertTrue(result.events.contains { $0.phase == .rollingBack })
        let profileID = await driver.appliedProfileID()
        let counts = await driver.callCounts()
        XCTAssertEqual(profileID, original.id)
        XCTAssertEqual(counts.apply, 2)
        XCTAssertEqual(counts.health, 1)
        XCTAssertEqual(counts.restore, 1)
    }

    func testFirstApplyFailureLeavesNoActiveProfileAndRestoresInactiveState() async throws {
        let driver = ControlledDriver()
        await driver.setApplyFailure(true)
        let coordinator = SwitchCoordinator(driver: driver)

        let result = await coordinator.switchProfile(to: makeProfile("First"), proxies: [], context: .office)

        XCTAssertFalse(result.success)
        XCTAssertNil(result.activeProfileID)
        let activeID = await coordinator.currentProfileID()
        XCTAssertNil(activeID)
        XCTAssertTrue(result.message.contains("no known-good active profile"))
        let snapshot = try await driver.snapshot()
        guard case .inactive = snapshot else {
            return XCTFail("A failed initial apply must restore the inactive engine state.")
        }
    }

    func testFirstHealthCheckFailureLeavesNoActiveProfile() async throws {
        let driver = SimulationDriver()
        await driver.setHealthCheckFailure(true)
        let coordinator = SwitchCoordinator(driver: driver)
        let result = await coordinator.switchProfile(to: makeProfile("First"), proxies: [], context: .office)

        XCTAssertFalse(result.success)
        XCTAssertNil(result.activeProfileID)
        let snapshot = try await driver.snapshot()
        guard case .inactive = snapshot else {
            return XCTFail("A failed initial health check must restore the inactive state.")
        }
    }

    func testRestoreFailureReportsUnknownStateWithoutClaimingRollbackSuccess() async {
        let driver = ControlledDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let original = makeProfile("Original")
        let first = await coordinator.switchProfile(to: original, proxies: [], context: .office)
        XCTAssertTrue(first.success, first.message)
        await driver.setHealthFailure(true)
        await driver.setRestoreFailure(true)

        let result = await coordinator.switchProfile(to: makeProfile("Replacement"), proxies: [], context: .office)

        XCTAssertFalse(result.success)
        XCTAssertNil(result.activeProfileID)
        XCTAssertTrue(result.message.contains("Rollback failed"), result.message)
        XCTAssertTrue(result.message.contains("state is unknown"))
        XCTAssertFalse(result.message.contains("Previous active profile restored"))
        let activeID = await coordinator.currentProfileID()
        let phase = await coordinator.phase
        XCTAssertNil(activeID)
        XCTAssertEqual(phase, .failed)
    }

    func testSnapshotFailureDoesNotApplyOrDiscardKnownGoodProfile() async {
        let driver = ControlledDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let original = makeProfile("Original")
        let first = await coordinator.switchProfile(to: original, proxies: [], context: .office)
        XCTAssertTrue(first.success, first.message)
        await driver.setSnapshotFailure(true)

        let result = await coordinator.switchProfile(to: makeProfile("Replacement"), proxies: [], context: .office)

        XCTAssertFalse(result.success)
        XCTAssertEqual(result.activeProfileID, original.id)
        XCTAssertFalse(result.events.contains { $0.phase == .applying })
        let counts = await driver.callCounts()
        XCTAssertEqual(counts.apply, 1)
        XCTAssertEqual(counts.restore, 0)
    }

    func testConcurrentSwitchIsRejectedWhileHealthCheckIsSuspended() async {
        let driver = ControlledDriver()
        await driver.gateNextHealthCheck()
        let coordinator = SwitchCoordinator(driver: driver)
        let profile = makeProfile("First")
        let operation = Task {
            await coordinator.switchProfile(to: profile, proxies: [], context: .office)
        }
        await driver.waitForHealthCheck()

        let rejected = await coordinator.switchProfile(to: makeProfile("Concurrent"), proxies: [], context: .office)
        let phaseWhileBusy = await coordinator.phase
        let inFlightEvents = await coordinator.events
        await driver.releaseHealthCheck()
        let committed = await operation.value

        XCTAssertFalse(rejected.success)
        XCTAssertTrue(rejected.message.contains("already in progress"))
        XCTAssertEqual(phaseWhileBusy, .checking)
        XCTAssertEqual(inFlightEvents.last?.phase, .checking)
        XCTAssertTrue(committed.success, committed.message)
        XCTAssertEqual(committed.activeProfileID, profile.id)
        let counts = await driver.callCounts()
        XCTAssertEqual(counts.apply, 1)
        let lastResult = await coordinator.lastResult
        XCTAssertEqual(lastResult?.activeProfileID, profile.id)
    }

    func testCancellationBeforeApplyDoesNotTouchDriver() async {
        let driver = ControlledDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let profile = makeProfile("Cancelled")
        let operation = Task {
            await coordinator.switchProfile(to: profile, proxies: [], context: .office)
        }
        operation.cancel()
        let result = await operation.value

        XCTAssertFalse(result.success)
        XCTAssertNil(result.activeProfileID)
        XCTAssertTrue(result.message.contains("cancelled"), result.message)
        XCTAssertFalse(result.events.contains { $0.phase == .rollingBack })
        let counts = await driver.callCounts()
        XCTAssertEqual(counts.snapshot, 0)
        XCTAssertEqual(counts.apply, 0)
        XCTAssertEqual(counts.restore, 0)
    }

    func testCancellationAfterApplyStillCompletesUncancelledRollback() async {
        let driver = ControlledDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let original = makeProfile("Original")
        let first = await coordinator.switchProfile(to: original, proxies: [], context: .office)
        XCTAssertTrue(first.success, first.message)
        await driver.gateNextHealthCheck()
        let replacement = makeProfile("Cancelled")
        let operation = Task {
            await coordinator.switchProfile(to: replacement, proxies: [], context: .office)
        }
        await driver.waitForHealthCheck()
        operation.cancel()
        await driver.releaseHealthCheck()
        let result = await operation.value

        XCTAssertFalse(result.success)
        XCTAssertTrue(result.message.contains("cancelled"), result.message)
        XCTAssertEqual(result.activeProfileID, original.id)
        XCTAssertTrue(result.message.contains("Previous active profile restored"))
        let restoredProfileID = await driver.appliedProfileID()
        let counts = await driver.callCounts()
        XCTAssertEqual(restoredProfileID, original.id)
        XCTAssertEqual(counts.restore, 1)
        // A completed cancellation must also release the coordinator's busy flag.
        let retry = await coordinator.switchProfile(to: replacement, proxies: [], context: .office)
        XCTAssertTrue(retry.success, retry.message)
    }

    func testExplicitInvalidationClearsCommittedProfile() async {
        let coordinator = SwitchCoordinator(driver: SimulationDriver())
        let result = await coordinator.switchProfile(to: makeProfile("Original"), proxies: [], context: .office)
        XCTAssertTrue(result.success)
        await coordinator.invalidateActiveProfile(reason: "Host connection lost.")
        let active = await coordinator.currentProfileID()
        let last = await coordinator.lastResult
        XCTAssertNil(active)
        XCTAssertNil(last?.activeProfileID)
        XCTAssertEqual(last?.success, false)
    }

    func testInvalidationDuringHealthCannotCommitStaleProfile() async {
        let driver = ControlledDriver()
        await driver.gateNextHealthCheck()
        let coordinator = SwitchCoordinator(driver: driver)
        let profile = makeProfile("Invalidated")
        let operation = Task { await coordinator.switchProfile(to: profile, proxies: [], context: .office) }
        await driver.waitForHealthCheck()
        await coordinator.invalidateActiveProfile(reason: "Host connection lost.")
        await driver.releaseHealthCheck()
        let result = await operation.value
        XCTAssertFalse(result.success)
        XCTAssertNil(result.activeProfileID)
        let counts = await driver.callCounts()
        XCTAssertEqual(counts.restore, 0)
    }

    func testCooperativeDeadlineRollsBackAndReleasesBusyFlag() async {
        let driver = DeadlineDriver()
        let coordinator = SwitchCoordinator(driver: driver, operationTimeout: .milliseconds(30))
        let first = await coordinator.switchProfile(to: makeProfile("Slow"), proxies: [], context: .office)
        XCTAssertFalse(first.success)
        XCTAssertTrue(first.message.contains("deadline"), first.message)
        let restored = await driver.restored
        XCTAssertTrue(restored)
        await driver.disableDelay()
        let retry = await coordinator.switchProfile(to: makeProfile("Retry"), proxies: [], context: .office)
        XCTAssertTrue(retry.success, retry.message)
    }

    private func makeProfile(_ name: String, context: NetworkContext = .office) -> NetworkProfile {
        NetworkProfile(name: name, context: context, defaultAction: .direct)
    }
}

private actor DeadlineDriver: EngineDriver {
    var restored = false
    private var delay = true
    func disableDelay() { delay = false }
    func snapshot() async throws -> EngineSnapshot { .inactive }
    func apply(profile: NetworkProfile, configuration: CompiledConfiguration) async throws {}
    func healthCheck() async throws { if delay { try await Task.sleep(for: .seconds(1)) } }
    func restore(snapshot: EngineSnapshot) async throws { try Task.checkCancellation(); restored = true }
}

private actor ControlledDriver: EngineDriver {
    private var state: EngineSnapshot = .inactive
    private var failApply = false
    private var failHealth = false
    private var failRestore = false
    private var failSnapshot = false
    private var snapshotCalls = 0
    private var applyCalls = 0
    private var healthCalls = 0
    private var restoreCalls = 0
    private var shouldGateHealth = false
    private var healthGate: CheckedContinuation<Void, Never>?
    private var healthWaiters: [CheckedContinuation<Void, Never>] = []

    func setApplyFailure(_ fail: Bool) { failApply = fail }
    func setHealthFailure(_ fail: Bool) { failHealth = fail }
    func setRestoreFailure(_ fail: Bool) { failRestore = fail }
    func setSnapshotFailure(_ fail: Bool) { failSnapshot = fail }

    func snapshot() async throws -> EngineSnapshot {
        snapshotCalls += 1
        if failSnapshot { throw Failure.snapshot }
        return state
    }

    func apply(profile: NetworkProfile, configuration: CompiledConfiguration) async throws {
        applyCalls += 1
        state = .applied(profile: profile, configuration: configuration)
        if failApply { throw Failure.apply }
    }

    func healthCheck() async throws {
        healthCalls += 1
        if shouldGateHealth {
            shouldGateHealth = false
            await withCheckedContinuation { continuation in
                healthGate = continuation
                let waiters = healthWaiters
                healthWaiters.removeAll()
                for waiter in waiters { waiter.resume() }
            }
        }
        try Task.checkCancellation()
        if failHealth { throw Failure.health }
    }

    func restore(snapshot: EngineSnapshot) async throws {
        restoreCalls += 1
        // This catches cancellation inherited by an incorrectly implemented rollback.
        try Task.checkCancellation()
        if failRestore { throw Failure.restore }
        state = snapshot
    }

    func gateNextHealthCheck() { shouldGateHealth = true }

    func waitForHealthCheck() async {
        if healthGate != nil { return }
        await withCheckedContinuation { healthWaiters.append($0) }
    }

    func releaseHealthCheck() {
        let continuation = healthGate
        healthGate = nil
        continuation?.resume()
    }

    func appliedProfileID() -> UUID? {
        guard case .applied(let profile, _) = state else { return nil }
        return profile.id
    }

    func callCounts() -> (snapshot: Int, apply: Int, health: Int, restore: Int) {
        (snapshotCalls, applyCalls, healthCalls, restoreCalls)
    }

    private enum Failure: Error, LocalizedError {
        case snapshot, apply, health, restore
        var errorDescription: String? {
            switch self {
            case .snapshot: "Injected snapshot failure."
            case .apply: "Injected apply failure."
            case .health: "Injected health failure."
            case .restore: "Injected restore failure."
            }
        }
    }
}
