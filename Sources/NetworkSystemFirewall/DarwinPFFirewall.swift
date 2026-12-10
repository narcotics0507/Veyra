import Foundation
import Darwin
import CPhysicalHostAuthority
import os
public enum PFExecutionEvidence: String, Codable, Sendable {
    case injectedModel
    /// Kernel/configuration readback, NOT a packet-leak/enforcement proof.
    case guardedGuestKernelReadback
}

public protocol PFRootHookManaging: Sendable {
    func install() async throws
    func validate() async throws
    func validateComposition() async throws
    func remove() async throws
}

public extension PFRootHookManaging {
    /// Only injected models may rely on this default. The internal live
    /// implementation independently validates every foreign filter anchor.
    func validateComposition() async throws {}
}

public protocol PFOwnedStateManaging: Sendable {
    func claimLoadedRules() async throws
    func validateOwnedStates() async throws
    /// Must never remove foreign states or globally flush. Returning zero is a
    /// conservative fallback; the controller independently requires an empty
    /// state table before declaring a new strict policy armed/retained.
    func purgeOwnedStates() async throws -> UInt32
    /// Explicit unlock removes only the Veyra owner. Foreign states can remain.
    func purgeOwnedStatesForUnlock() async throws
}

public extension PFOwnedStateManaging {
    /// Synthetic-only default. The production controller uses the separate
    /// fixed owner-claim executable and never authorizes networking without it.
    func claimLoadedRules() async throws {}
    func validateOwnedStates() async throws {
        throw PFError.transitionUnverified("no typed read-only state classifier was injected")
    }
    func purgeOwnedStatesForUnlock() async throws { _ = try await purgeOwnedStates() }
}

public struct ConservativePFStateManager: PFOwnedStateManaging {
    public init() {}
    public func purgeOwnedStates() async throws -> UInt32 { 0 }
}

internal struct SystemPFOwnedStates: PFOwnedStateManaging {
    func validateOwnedStates() async throws { try await PFKernelBackend.perform(.validateOwnedStates) }
    func claimLoadedRules() async throws { try await PFKernelBackend.perform(.claimChildRules) }
    func purgeOwnedStates() async throws -> UInt32 {
        try await PFKernelBackend.perform(.pruneOwnedStates)
        return 0 // The limited external protocol does not invent a kill count.
    }
    func purgeOwnedStatesForUnlock() async throws { try await PFKernelBackend.perform(.pruneOwnedStatesForUnlock) }
}

public protocol PFEngineQuiescenceChecking: Sendable {
    func assertStopped(uid: PFEngineUID) async throws
}

public struct SyntheticPFEngineQuiescence: PFEngineQuiescenceChecking {
    public init() {}
    public func assertStopped(uid: PFEngineUID) async throws {}
}

internal struct SystemPFEngineQuiescence: PFEngineQuiescenceChecking {
    func assertStopped(uid: PFEngineUID) async throws {
        try PFSystemAuthority.authorize()
        try PFSystemAccount.validateDedicated(uid: uid)
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_UID, Int32(bitPattern: uid.rawValue)]
        var size = 0
        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0,
              size >= 0, size <= 8 * 1024 * 1024 else {
            throw PFError.transitionUnverified("cannot obtain bounded dedicated-engine process snapshot")
        }
        if size == 0 { return }
        var buffer = [UInt8](repeating: 0, count: size)
        let status = buffer.withUnsafeMutableBytes { raw in
            sysctl(&mib, u_int(mib.count), raw.baseAddress, &size, nil, 0)
        }
        guard status == 0, size == 0 else {
            throw PFError.unsafeSystemPolicy("dedicated engine UID is not quiescent; stop and reap ALL of its processes before changing retained policy")
        }
    }
}

internal struct SystemPFRootHooks: PFRootHookManaging {
    func install() async throws { try await PFKernelBackend.perform(.installRootHook) }
    func validate() async throws { try await PFKernelBackend.perform(.validateRootHook) }
    func validateComposition() async throws { try await PFKernelBackend.perform(.validateComposition) }
    func remove() async throws { try await PFKernelBackend.perform(.removeRootHook) }
}

public struct PFArmReceipt: Codable, Equatable, Sendable {
    public let ownershipID: UUID
    public let bootSessionID: UUID
    public var receiptID: UUID { ownershipID }
    public let anchor: String
    public let phase: PFJournalPhase
    public let policy: PFPolicy
    public let installedRuleDigest: String
    public let evidence: PFExecutionEvidence
    public let rulesClaimedByKernelOwner: Bool
    public var networkStartAuthorized: Bool { phase == .armed && policy.engineUID != nil && rulesClaimedByKernelOwner && evidence == .guardedGuestKernelReadback }
    public var lockConfigurationVerified: Bool {
        (phase == .armed || phase == .retainedLocked) && policy.engineUID == nil && policy.tunnelInterface == nil &&
            rulesClaimedByKernelOwner && evidence == .guardedGuestKernelReadback
    }
    public var trafficEnforcementProven: Bool { false }
}

public struct PFUnlockReceipt: Codable, Equatable, Sendable {
    public let ownershipID: UUID
    public let bootSessionID: UUID
    public let ownedRulesRemoved: Bool
    public let ownedRootHookRemoved: Bool
    public let ownEnableReferenceRetainedToPreserveForeignPF: Bool
}

public struct PFOwnedRemovalInspection: Sendable, Equatable {
    public let ownershipID: UUID
    public let bootSessionID: UUID
    public let ownedFilterRulesAbsent: Bool
    public let ownedRootHookAbsent: Bool
    public let enableReferenceReconciled: Bool
    public let foreignPFStatePreserved: Bool
    public let evidence: PFExecutionEvidence
    public let explanation: String
    public var kernelRemovalVerified: Bool {
        ownedFilterRulesAbsent && ownedRootHookAbsent && enableReferenceReconciled && foreignPFStatePreserved
    }
    public var trafficEnforcementProven: Bool { false }
}

public struct PFOwnedAbsenceInspection: Sendable, Equatable {
    public let bootSessionID: UUID
    public let ownershipJournalAbsent: Bool
    public let ownedRootHookAbsent: Bool
    public let ownedFilterRulesAbsent: Bool
    public let ownedDescendantsAbsent: Bool
    public let evidence: PFExecutionEvidence
    public var kernelAbsenceVerified: Bool {
        ownershipJournalAbsent && ownedRootHookAbsent && ownedFilterRulesAbsent && ownedDescendantsAbsent &&
            evidence == .guardedGuestKernelReadback
    }
}

public struct PFInspection: Sendable, Equatable {
    public let journal: PFJournalRecord?
    public let evidence: PFExecutionEvidence
    public let kernelPolicyVerified: Bool
    public let explanation: String
    public var trafficEnforcementProven: Bool { false }
}

/// Lifetime: prepare hook -> arm BEFORE starting network engine -> optionally
/// re-arm with a known owned tunnel -> retain on disconnect/quit -> explicit
/// owned unlock. Deinit and application exit never remove policy or release PF.
/// All production mutation is root + fixed marked VirtualMac guest only.
public actor DarwinPFFirewall {
    private let executor: any PFExecuting
    private let journal: any PFJournalStore
    private let hooks: any PFRootHookManaging
    private let states: any PFOwnedStateManaging
    private let quiescence: any PFEngineQuiescenceChecking
    private let bootSession: any PFBootSessionProviding
    private let evidence: PFExecutionEvidence
    private var operationInProgress = false

    public init() {
        executor = SystemPFExecutor(); journal = SystemPFJournalStore()
        hooks = SystemPFRootHooks(); states = SystemPFOwnedStates()
        quiescence = SystemPFEngineQuiescence(); bootSession = SystemPFBootSession()
        evidence = .guardedGuestKernelReadback
    }

    /// Explicitly injected model. Its receipts never authorize real networking.
    public init(executor: any PFExecuting, journal: any PFJournalStore,
                rootHooks: any PFRootHookManaging,
                states: any PFOwnedStateManaging = ConservativePFStateManager(),
                quiescence: any PFEngineQuiescenceChecking = SyntheticPFEngineQuiescence(),
                bootSession: any PFBootSessionProviding = SyntheticPFBootSession()) {
        self.executor = executor; self.journal = journal; self.hooks = rootHooks; self.states = states
        self.quiescence = quiescence; self.bootSession = bootSession; evidence = .injectedModel
    }

    /// Lets the service write the same ownership ID ahead of PF's first side effect.
    /// This does not claim a hook or reuse an explicitly completed unlock receipt.
    public func plannedHookOwnershipID() throws -> UUID {
        guard !operationInProgress else { throw PFError.ownershipConflict("another firewall operation is in progress") }
        if let record = try journal.load() {
            try record.validate()
            if ![.unlocked, .unlockedPreservingPF].contains(record.phase) { return record.ownershipID }
        }
        return UUID()
    }

    /// Read-only evidence for a fresh physical trial. Collect independent blockers
    /// even when one check fails. Do not create a journal, claim anything, or prune.
    public func preflightFreshPhysicalCapture() async -> PFFreshPhysicalCaptureReport {
        guard !operationInProgress else {
            return PFFreshPhysicalCaptureReport(status: .unverified, findings: [.unverified], pfEnabled: nil,
                stateTableEmpty: nil, evidence: evidence, readbackComplete: false, readbackUnchanged: false,
                policyReadbackUnchanged: false, incompleteChecks: ["firewall-busy"])
        }
        operationInProgress = true; defer { operationInProgress = false }
        let first = await readFreshPhysicalSnapshot()
        let second = await readFreshPhysicalSnapshot()
        let complete = first.complete && second.complete
        let unchanged = complete && first == second
        let policyUnchanged = complete && first.hasSamePolicy(as: second)
        let consistentlyActive = (first.stateCount ?? 0) > 0 && (second.stateCount ?? 0) > 0
        let priority: [PFFreshPhysicalCaptureStatus] = [
            .foregroundExistingStates, .foreignPolicy, .nonLoopbackSkip, .unexpectedOwnedState,
        ]
        let observed = first.findings + second.findings
        var findings = priority.filter { observed.contains($0) }
        // Active traffic can change the state count while the policy is stable.
        // A transition between an empty and populated table is still ambiguous.
        if !unchanged && !(policyUnchanged && consistentlyActive) { findings.append(.unverified) }
        let stateTableEmpty: Bool? = findings.contains(.foregroundExistingStates) ? false :
            (first.stateCount == 0 && second.stateCount == 0 ? true : nil)
        return PFFreshPhysicalCaptureReport(status: findings.first ?? .compatible, findings: findings,
            pfEnabled: first.enabled == second.enabled ? first.enabled : nil, stateTableEmpty: stateTableEmpty,
            evidence: evidence, readbackComplete: complete, readbackUnchanged: unchanged,
            policyReadbackUnchanged: policyUnchanged,
            incompleteChecks: Set(first.incompleteChecks + second.incompleteChecks).sorted())
    }

    /// A diagnostic report is not an authorization token. Activation must run
    /// this fresh guard and still pass the existing native/arming checks.
    public func requireFreshPhysicalCaptureCompatibility() async throws {
        let report = await preflightFreshPhysicalCapture()
        if report.allowsActivation { return }
        switch report.status {
        case .foregroundExistingStates:
            throw PFError.unsafeSystemPolicy("preexisting PF states may bypass fresh policy; no states were removed")
        case .foreignPolicy:
            throw PFError.unsafeSystemPolicy("foreign PF policy cannot be safely composed; no policy was changed")
        case .nonLoopbackSkip:
            throw PFError.unsafeSystemPolicy("PF bypasses filtering on a non-loopback interface")
        case .unexpectedOwnedState:
            throw PFError.ownershipConflict("the fixed PF namespace or hook is already occupied")
        case .compatible, .unverified:
            throw PFError.transitionUnverified("fresh physical PF compatibility was not established by unchanged live readback")
        }
    }

    private func readFreshPhysicalSnapshot() async -> PFFreshPhysicalSnapshot {
        var snapshot = PFFreshPhysicalSnapshot()
        if evidence == .guardedGuestKernelReadback {
            do {
                let native = try await PFKernelBackend.readFreshCapture()
                snapshot.enabled = native.pfEnabled
                snapshot.stateCount = native.stateCount
                snapshot.nativePolicy = .init(nonLoopbackSkip: native.nonLoopbackSkip,
                                              ownedScopeOccupied: native.ownedScopeOccupied,
                                              foreignPolicyCompatible: native.foreignPolicyCompatible,
                                              policyDigest: native.policyDigest)
            } catch {
                snapshot.nativeReadFailed = true
            }
            return snapshot
        }
        if let status = await physicalReadback(.status) {
            snapshot.enabled = try? PFReadback.enabled(status)
            // Darwin's status count comes from the same kernel counter as
            // sizing DIOCGETSTATES. It stays bounded even with many connections.
            // Native ownership and the post-arm empty-table checks are separate.
            snapshot.stateCount = PFFreshPhysicalSnapshot.countStates(status)
        }
        snapshot.interfaces = await physicalReadback(.interfaces).flatMap(PFFreshPhysicalSnapshot.parseInterfaces)
        snapshot.ownedRules = await physicalReadback(.ownedRules).map(PFFreshPhysicalSnapshot.lines)
        snapshot.ownedChildren = await physicalReadback(.ownedChildren).map(PFFreshPhysicalSnapshot.lines)
        snapshot.ownedTranslation = await physicalReadback(.physicalOwnedTranslation).map(PFFreshPhysicalSnapshot.lines)
        snapshot.rootRules = await physicalReadback(.physicalRootRules).map(PFFreshPhysicalSnapshot.lines)
        snapshot.recursiveRules = await physicalReadback(.physicalRecursiveRules).map(PFFreshPhysicalSnapshot.lines)
        snapshot.recursiveAnchors = await physicalReadback(.physicalRecursiveAnchors).map(PFFreshPhysicalSnapshot.lines)

        // Preserve text fixtures for injected PF models. Live admission has a
        // separate native readback and never promotes an injected model.
        snapshot.hookErrno = await physicalHookReadback(composition: false)
        snapshot.compositionErrno = await physicalHookReadback(composition: true)
        return snapshot
    }

    private func physicalReadback(_ command: PFCommand) async -> String? {
        guard let result = try? await run(command),
              result.standardOutput.unicodeScalars.allSatisfy({
                  $0.value == 9 || $0.value == 10 || (32...126).contains($0.value)
              }) else { return nil }
        // pfctl on this platform can print these informational warnings on a
        // successful read. Any other diagnostic might indicate partial results.
        let diagnostic = PFFreshPhysicalSnapshot.lines(result.standardError)
        guard diagnostic.isEmpty || diagnostic == ["No ALTQ support in kernel", "ALTQ related functions disabled"] else { return nil }
        return result.standardOutput
    }

    private func physicalHookReadback(composition: Bool) async -> Int32? {
        do {
            if composition { try await hooks.validateComposition() }
            else { try await hooks.validate() }
            return 0
        } catch PFError.rootHookUnavailable(let code) where code == ENOENT {
            return code
        } catch PFError.kernelOperationFailed(let code, _) where code == ENOTSUP || code == EEXIST {
            return code
        } catch { return nil }
    }

    /// Separate additive provisioning; arm will not mistake an unreachable child
    /// anchor for enforcement. A preexisting hook without a receipt is not adopted.
    @discardableResult
    public func prepareOwnedRootHook(expectedOwnershipID: UUID? = nil) async throws -> UUID {
        try begin(); defer { operationInProgress = false }
        var previouslyUnlocked: PFJournalRecord?
        if let existing = try journal.load() {
            try existing.validate()
            try await assertCurrentBoot(existing)
            if [.unlocked, .unlockedPreservingPF].contains(existing.phase), !existing.rootHookOwned {
                previouslyUnlocked = existing
            } else {
                guard existing.rootHookOwned, existing.phase != .preparingHook,
                      existing.phase != .removingHook,
                      expectedOwnershipID == nil || expectedOwnershipID == existing.ownershipID else {
                    throw PFError.ownershipConflict("incomplete/existing root-hook intent requires reconciliation")
                }
                try await hooks.validate()
                return existing.ownershipID
            }
        }
        guard try await text(.ownedRules).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              try await text(.ownedChildren).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PFError.ownershipConflict("fixed owned anchor already contains unreceipted rules or children")
        }
        // Inspect MUST report absence. A foreign same-name/label hook, or a
        // conflicting root policy, is not ours even if it happens to look useful.
        do {
            try await hooks.validate()
            throw PFError.ownershipConflict("preexisting root hook has no ownership journal")
        } catch PFError.rootHookUnavailable(let code) where code == 2 { // ENOENT only
            // Expected: a fresh additive install.
        }
        if let expectedOwnershipID, expectedOwnershipID == previouslyUnlocked?.ownershipID {
            throw PFError.ownershipConflict("a completed ownership receipt cannot be reused")
        }
        var record = PFJournalRecord(ownershipID: expectedOwnershipID ?? UUID())
        record.bootSessionID = try await bootSession.currentBootSessionID()
        // A deliberately retained reference (foreign/manual PF preservation)
        // remains owned across explicit unlock/re-enable cycles, never leaked
        // into an untracked second -E acquisition.
        record.enableToken = previouslyUnlocked?.enableToken
        record.initiallyEnabled = record.enableToken == nil ? nil : previouslyUnlocked?.initiallyEnabled
        record.dedicatedEngineUID = previouslyUnlocked?.dedicatedEngineUID
        try journal.save(record)
        try await hooks.install()
        try await hooks.validate()
        record.rootHookOwned = true; record.phase = .hookPrepared
        try journal.save(record)
        return record.ownershipID
    }

    /// The caller MUST not start or resume engine traffic until this succeeds.
    /// New activation rejects foreign/preexisting PF states rather than flushing
    /// them or claiming that a later quick rule can override state lookup.
    public func arm(policy: PFPolicy, resetPreviouslyApprovedConnections: Bool = false) async throws -> PFArmReceipt {
        try begin(); defer { operationInProgress = false }
        do {
            return try await armTransition(policy: policy, resetPreviouslyApprovedConnections: resetPreviouslyApprovedConnections)
        } catch let error as PFError {
            let logger = Logger(subsystem: "org.networkclient.system", category: "pf-arming")
            switch error {
            case .commandFailed(let operation, let status, _):
                logger.error("PF command \(operation, privacy: .public) failed with status \(status)")
            case .kernelOperationFailed(let code, let detail):
                logger.error("Native PF refused with errno \(code): \(detail, privacy: .public)")
            default:
                logger.error("PF rejected arming: \(error.description, privacy: .private)")
            }
            throw error
        }
    }

    private func armTransition(policy: PFPolicy, resetPreviouslyApprovedConnections: Bool = false) async throws -> PFArmReceipt {
        var step: String? = "ownership"
        defer {
            if let step {
                Logger(subsystem: "org.networkclient.system", category: "pf-arming")
                    .error("PF arming stopped at \(step, privacy: .public)")
            }
        }
        var record = try ownedRecord()
        try await assertCurrentBoot(record)
        guard [.hookPrepared, .armed, .retainedLocked, .retentionBlockedByStates].contains(record.phase) else {
            throw PFError.ownershipConflict("incomplete journal phase cannot be automatically re-armed")
        }
        // All hook/composition/skip checks precede arming intent and mutations.
        step = "hook-and-current-rules"
        try await validateReachability()
        try await assertNoChildren()
        try await verifyCurrentOwnedRules(record)
        step = "dedicated-engine-quiescence"
        if let uid = record.dedicatedEngineUID { try await quiescence.assertStopped(uid: uid) }
        if let uid = policy.engineUID { try await quiescence.assertStopped(uid: uid) }
        let replacingOwnedPolicy = record.installedRuleDigest != nil
        if resetPreviouslyApprovedConnections {
            guard !replacingOwnedPolicy, policy.engineUID == nil, policy.tunnelInterface == nil else {
                throw PFError.invalidPolicy("connection reset is allowed only when first installing a stateless locked policy")
            }
            guard evidence == .guardedGuestKernelReadback, veyra_host_can_activate() == 0,
                  veyra_host_reconnect_authorized() == 0 else {
                throw PFError.authorityDenied("connection reset requires an active physical trial and unused administrator approval")
            }
            try await assertEnabled()
        } else if !replacingOwnedPolicy { try await assertNoStates() }
        let initiallyEnabled = try await PFReadback.enabled(text(.status))
        let rendered = PFPolicyRenderer.render(policy: policy, ownershipID: record.ownershipID)
        step = "validate-new-rules"
        _ = try await run(.validate(rendered))
        record.phase = .arming; record.lastFailure = nil; record.protectionRequested = true; record.requestedPolicy = policy
        if record.initiallyEnabled == nil { record.initiallyEnabled = initiallyEnabled }
        try journal.save(record)
        // Old rule numbers are needed to establish state ownership. Prune while
        // those rules still exist, NEVER after replacing the anchor.
        step = "previous-state-verification"
        if replacingOwnedPolicy {
            do {
                guard record.rulesClaimedByKernelOwner else { throw PFError.ownershipConflict("existing rules were not kernel-owner claimed") }
                // A verified stateless lock could not create states. Require
                // zero kernel state without issuing an unnecessary prune.
                if record.policy?.engineUID != nil { _ = try await states.purgeOwnedStates() }
                try await assertNoStates()
            } catch {
                record.phase = .retentionBlockedByStates; record.lastFailure = String(String(describing: error).prefix(2048))
                try? journal.save(record)
                throw PFError.transitionUnverified("original policy preserved; owned-state cleanup failed before replacement: \(error)")
            }
        }
        do {
            step = "load-new-rules"
            record.rulesClaimedByKernelOwner = false; try journal.save(record)
            _ = try await run(.replace(rendered))
            record.policy = policy
            if let uid = policy.engineUID { record.dedicatedEngineUID = uid }
            step = "new-rule-readback"
            let digest = try await PFReadback.verify(text(.ownedRules), rendered: rendered)
            record.installedRuleDigest = digest; record.phase = .policyLoaded
            try journal.save(record)
            if resetPreviouslyApprovedConnections {
                step = "approved-connection-reconnect"
                // The stateless deny policy must already be read back in active
                // PF before consuming the separately approved one-shot reset.
                // No engine or capture route starts until the remaining proof passes.
                try await validateReachability()
                try await assertNoChildren()
                try await verifyCurrentOwnedRules(record)
                try await assertEnabled()
                _ = try await run(.resetConnectionsForAuthorizedPhysicalTrial)
            }
            step = "claim-kernel-rule-owner"
            try await assertNoStates()
            try await states.claimLoadedRules()
            record.rulesClaimedByKernelOwner = true; try journal.save(record)
            step = "enable-reference-and-final-readback"
            if record.enableToken == nil {
                record.phase = .acquiringReference; try journal.save(record)
                let result = try await run(.acquireEnableReference)
                record.enableToken = try PFReadback.enableToken(result.standardOutput + "\n" + result.standardError)
                try journal.save(record)
            }
            try await validateReachability()
            try await assertNoChildren()
            try await assertEnabled()
            try await assertOwnedEnableReference(record)
            try await assertNoStates()
            record.installedRuleDigest = try await PFReadback.verify(text(.ownedRules), rendered: rendered)
            record.phase = .armed; try journal.save(record)
            step = nil
            return try receipt(record)
        } catch {
            // Never roll back to unlocked networking on an arm failure. This is
            // best-effort containment, NOT an enforcement claim. A lost -E token
            // is retained as an incomplete acquiringReference intent.
            try? await containFailure(&record, error: error)
            throw error
        }
    }

    /// PF rules/references do not survive reboot. Restore only a requested
    /// protection intent, never stale tokens or a journal-only green state.
    public func restoreArmedProtectionOnStartup() async throws -> PFArmReceipt {
        try begin(); defer { operationInProgress = false }
        guard let previous = try journal.load() else { throw PFError.ownershipConflict("no prior protection intent exists") }
        try previous.validate()
        guard previous.protectionRequested,
              ![.unlocking, .anchorCleared, .releasingReference, .referenceReleased, .removingHook, .unlocked, .unlockedPreservingPF].contains(previous.phase) else {
            throw PFError.ownershipConflict("protection was not requested; startup will not activate it")
        }
        let currentBoot = try await bootSession.currentBootSessionID()
        if previous.bootSessionID == currentBoot {
            // Same-boot recovery preserves old rule-number/state ownership and
            // refuses any ambiguous interrupted token or hook transaction.
            return try await retainLockedTransition()
        }
        if let uid = previous.dedicatedEngineUID { try await quiescence.assertStopped(uid: uid) }
        if let uid = previous.requestedPolicy?.engineUID { try await quiescence.assertStopped(uid: uid) }
        try await assertNoStates()
        try await assertNoChildren()
        guard try await text(.ownedRules).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PFError.ownershipConflict("new boot has unreceipted rules in the owned anchor")
        }
        do {
            try await hooks.validate()
            throw PFError.ownershipConflict("new boot has an unreceipted root hook; it will not be adopted")
        } catch PFError.rootHookUnavailable(let code) where code == ENOENT { }
        let maintenance = previous.requestedPolicy?.maintenance ?? previous.policy?.maintenance
        let locked = PFPolicy.retainedLock(maintenance: maintenance)
        var fresh = PFJournalRecord()
        fresh.bootSessionID = currentBoot; fresh.protectionRequested = true
        fresh.policy = locked; fresh.requestedPolicy = locked
        fresh.dedicatedEngineUID = previous.dedicatedEngineUID ?? previous.requestedPolicy?.engineUID
        // Old tokens and initially-enabled flags are deliberately NOT copied.
        try journal.save(fresh)
        try await hooks.install(); try await hooks.validate()
        fresh.rootHookOwned = true; fresh.phase = .hookPrepared; try journal.save(fresh)
        _ = try await armTransition(policy: locked)
        var completed = try ownedRecord()
        completed.phase = .retainedLocked; try journal.save(completed)
        return try receipt(completed)
    }

    public func retainOnDisconnect() async throws -> PFArmReceipt { try await retainLocked() }
    public func retainOnQuit() async throws -> PFArmReceipt { try await retainLocked() }

    /// Only this explicit operation can remove this installation's policy.
    /// No root config reload, global flush or PF disable command is ever used.
    @discardableResult
    public func explicitOwnedUnlock(receiptID: UUID) async throws -> PFUnlockReceipt {
        try begin(); defer { operationInProgress = false }
        var record = try ownedRecord(allowRemovedHook: true)
        try await assertCurrentBoot(record)
        guard record.ownershipID == receiptID else { throw PFError.ownershipConflict("unlock receipt does not own this anchor") }
        if record.phase == .releasingReference || record.phase == .referenceReleased {
            // Replay an ACK gap only if the released reference is already gone
            // in this same boot and the expected foreign PF state remains intact.
            guard !record.protectionRequested, !record.rulesClaimedByKernelOwner, record.installedRuleDigest == nil,
                  let released = record.releasedEnableToken, let expected = record.unlockExpectedPFEnabled,
                  let foreign = record.foreignEnableReferencesAtUnlock,
                  (record.phase == .releasingReference && record.enableToken == released) ||
                      (record.phase == .referenceReleased && record.enableToken == nil) else {
                throw PFError.ownershipConflict("interrupted token release lacks an exact write-ahead receipt")
            }
            try await hooks.validate(); try await assertNoChildren(); try await verifyCurrentOwnedRules(record); try await assertNoStates()
            if let uid = record.dedicatedEngineUID { try await quiescence.assertStopped(uid: uid) }
            let references = try await PFReadback.enableReferences(text(.references))
            guard !references.contains(released.rawValue), Set(foreign).isSubset(of: references),
                  try await PFReadback.enabled(text(.status)) == expected else {
                throw PFError.ownershipConflict("interrupted token release is not proven complete; no token was retried")
            }
            record.enableToken = nil; record.phase = .referenceReleased; try journal.save(record)
            return try await removeClearedHook(&record)
        }
        if record.phase == .removingHook {
            // The persisted removal intent precedes the ioctl. A crash at its
            // ACK boundary is recoverable only when all effects read back as
            // completed. Never guess or repeat token release or hook removal.
            let inspection = await readOwnedRemoval(record)
            guard inspection.kernelRemovalVerified else {
                throw PFError.ownershipConflict("interrupted hook removal is not proven complete")
            }
            record.rootHookOwned = false
            record.phase = record.enableToken == nil ? .unlocked : .unlockedPreservingPF
            try journal.save(record)
        }
        if record.phase == .unlocked || record.phase == .unlockedPreservingPF {
            let inspection = await readOwnedRemoval(record)
            guard inspection.kernelRemovalVerified else { throw PFError.transitionUnverified("completed unlock readback changed") }
            return PFUnlockReceipt(ownershipID: receiptID, bootSessionID: record.bootSessionID!, ownedRulesRemoved: true, ownedRootHookRemoved: true,
                                   ownEnableReferenceRetainedToPreserveForeignPF: record.enableToken != nil)
        }
        guard ![.preparingHook, .acquiringReference, .releasingReference, .removingHook].contains(record.phase) else {
            throw PFError.ownershipConflict("ambiguous interrupted side effect requires administrator reconciliation")
        }
        // Removing our policy is safe even if new foreign filter rules would
        // make a fresh activation incompatible. Do not demand composition here.
        try await hooks.validate()
        try await assertNoChildren()
        try await verifyCurrentOwnedRules(record)
        if let uid = record.dedicatedEngineUID { try await quiescence.assertStopped(uid: uid) }
        let beforeEnabled = try await PFReadback.enabled(text(.status))
        let beforeReferences = try await PFReadback.enableReferences(text(.references))
        if let token = record.enableToken, !beforeReferences.contains(token.rawValue) {
            throw PFError.ownershipConflict("owned enable reference is no longer active; will not guess restoration state")
        }
        let foreignReferences = beforeReferences.filter { $0 != record.enableToken?.rawValue }
        record.foreignEnableReferencesAtUnlock = foreignReferences.sorted()
        record.unlockExpectedPFEnabled = record.enableToken == nil ? beforeEnabled : (record.initiallyEnabled == true || !foreignReferences.isEmpty)
        record.protectionRequested = false
        record.phase = .unlocking; try journal.save(record)
        if record.rulesClaimedByKernelOwner {
            do {
                // XNU walks the state table over its default ten-second purge interval.
                let deadline = ContinuousClock.now + .seconds(15)
                while true {
                    do {
                        try await states.purgeOwnedStatesForUnlock()
                        break
                    } catch PFError.kernelOperationFailed(let code, _) where code == EAGAIN && ContinuousClock.now < deadline {
                        try await Task.sleep(for: .milliseconds(250))
                    }
                }
            } catch {
                record.lastFailure = String(String(describing: error).prefix(2048))
                try? journal.save(record)
                throw error
            }
        } else if record.policy?.engineUID != nil {
            // An unstamped stateful policy cannot be attributed to Veyra by
            // the owner selector. Require a globally empty table in that case.
            try await assertNoStates()
        }
        _ = try await run(.clearOwnedRules)
        guard try await text(.ownedRules).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PFError.transitionUnverified("owned rules were not cleared")
        }
        record.installedRuleDigest = nil; record.policy = nil; record.rulesClaimedByKernelOwner = false; record.phase = .anchorCleared
        record.lastFailure = nil
        try journal.save(record)
        // Releasing the last -E reference can stop PF even when somebody had
        // previously enabled it manually. Never disable foreign PF as a side
        // effect of unlock: retain our documented reference in that case.
        let preserveReference = record.initiallyEnabled == true && record.enableToken != nil
        if let token = record.enableToken, !preserveReference {
            record.releasedEnableToken = token
            record.phase = .releasingReference; try journal.save(record)
            _ = try await run(.releaseEnableReference(token))
            record.enableToken = nil; record.phase = .referenceReleased; try journal.save(record)
        }
        return try await removeClearedHook(&record)
    }

    private func removeClearedHook(_ record: inout PFJournalRecord) async throws -> PFUnlockReceipt {
        record.phase = .removingHook; try journal.save(record)
        try await hooks.remove()
        record.rootHookOwned = false
        record.phase = record.enableToken == nil ? .unlocked : .unlockedPreservingPF
        try journal.save(record)
        return PFUnlockReceipt(ownershipID: record.ownershipID, bootSessionID: record.bootSessionID!,
                               ownedRulesRemoved: true, ownedRootHookRemoved: true,
                               ownEnableReferenceRetainedToPreserveForeignPF: record.enableToken != nil)
    }

    public func inspect() async throws -> PFInspection {
        try begin(); defer { operationInProgress = false }
        guard let record = try journal.load() else {
            return PFInspection(journal: nil, evidence: evidence, kernelPolicyVerified: false, explanation: "No owned PF receipt; no enforcement claim")
        }
        try record.validate()
        guard [.armed, .retainedLocked].contains(record.phase), record.rulesClaimedByKernelOwner else {
            return PFInspection(journal: record, evidence: evidence, kernelPolicyVerified: false,
                                explanation: "Journal is \(record.phase.rawValue); incomplete intent is not enforcement")
        }
        do {
            try await assertCurrentBoot(record)
            try await validateReachability(); try await assertEnabled(); try await assertNoChildren()
            try await assertOwnedEnableReference(record)
            try await verifyCurrentOwnedRules(record)
            // Active traffic is permitted to have states, but only after a
            // read-only typed ioctl proof of current owner/rule identity. Never
            // clear states as a side effect of status/evidence capture.
            if !(try await text(.states)).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                try await states.validateOwnedStates()
            }
            return PFInspection(journal: record, evidence: evidence, kernelPolicyVerified: true,
                                explanation: "Owned root hook, exact rules, active enable reference and empty/typed-owned states verified at readback; no packet-enforcement proof")
        } catch {
            return PFInspection(journal: record, evidence: evidence, kernelPolicyVerified: false, explanation: String(describing: error))
        }
    }

    /// For an abandoned management-only lease: require both a missing ownership
    /// journal and fresh kernel absence. This neither unlocks nor adopts anything.
    public func inspectOwnedAbsence() async throws -> PFOwnedAbsenceInspection {
        try begin(); defer { operationInProgress = false }
        guard try journal.load() == nil else { throw PFError.ownershipConflict("owned absence requires no PF ownership journal") }
        let bootID = try await bootSession.currentBootSessionID()
        let rulesAbsent = try await text(.ownedRules).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let descendantsAbsent = try await text(.ownedChildren).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        var hookAbsent = false
        do { try await hooks.validate() }
        catch PFError.rootHookUnavailable(let code) where code == ENOENT { hookAbsent = true }
        return PFOwnedAbsenceInspection(bootSessionID: bootID, ownershipJournalAbsent: true,
                                       ownedRootHookAbsent: hookAbsent, ownedFilterRulesAbsent: rulesAbsent,
                                       ownedDescendantsAbsent: descendantsAbsent, evidence: evidence)
    }

    /// Fresh readback of this backend's removal artifacts, not a journal-only
    /// restoration certificate. Foreign reference snapshots must still survive.
    public func inspectOwnedRemoval(receiptID: UUID) async throws -> PFOwnedRemovalInspection {
        try begin(); defer { operationInProgress = false }
        let record = try ownedRecord(allowRemovedHook: true)
        try await assertCurrentBoot(record)
        guard record.ownershipID == receiptID else { throw PFError.ownershipConflict("removal inspection receipt mismatch") }
        return await readOwnedRemoval(record)
    }

    private func readOwnedRemoval(_ record: PFJournalRecord) async -> PFOwnedRemovalInspection {
        var empty = false, absent = false, referenceOK = false, foreignOK = false
        var explanation = "No completed owned unlock receipt"
        if [.removingHook, .unlocked, .unlockedPreservingPF].contains(record.phase),
           !record.protectionRequested, record.installedRuleDigest == nil, !record.rulesClaimedByKernelOwner {
            do {
                empty = try await text(.ownedRules).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                let children = try await text(.ownedChildren).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                empty = empty && children
                do { try await hooks.validate() }
                catch PFError.rootHookUnavailable(let code) where code == ENOENT { absent = true }
                let references = try await PFReadback.enableReferences(text(.references))
                let enabled = try await PFReadback.enabled(text(.status))
                referenceOK = record.enableToken.map { references.contains($0.rawValue) } ?? true
                if let released = record.releasedEnableToken { referenceOK = referenceOK && !references.contains(released.rawValue) }
                if let expected = record.unlockExpectedPFEnabled, let foreign = record.foreignEnableReferencesAtUnlock {
                    foreignOK = enabled == expected && Set(foreign).isSubset(of: references)
                }
                explanation = "Fresh hook/owned-filter/descendant/reference/status readback; not a packet-enforcement proof"
            } catch { explanation = String(describing: error) }
        }
        return PFOwnedRemovalInspection(ownershipID: record.ownershipID, bootSessionID: record.bootSessionID!, ownedFilterRulesAbsent: empty,
                                       ownedRootHookAbsent: absent, enableReferenceReconciled: referenceOK,
                                       foreignPFStatePreserved: foreignOK, evidence: evidence, explanation: explanation)
    }

    private func assertOwnedEnableReference(_ record: PFJournalRecord) async throws {
        guard let token = record.enableToken else { throw PFError.ownershipConflict("no owned enable token receipt") }
        try await PFReadback.assertEnableReference(token, output: text(.references))
    }

    private func retainLocked() async throws -> PFArmReceipt {
        try begin(); defer { operationInProgress = false }
        return try await retainLockedTransition()
    }

    private func retainLockedTransition() async throws -> PFArmReceipt {
        var record = try ownedRecord()
        try await assertCurrentBoot(record)
        guard [.armed, .retainedLocked, .failedRetained, .retentionBlockedByStates].contains(record.phase) else {
            throw PFError.ownershipConflict("no completed owned policy can be retained")
        }
        try await validateReachability(); try await assertNoChildren(); try await verifyCurrentOwnedRules(record)
        if let uid = record.dedicatedEngineUID { try await quiescence.assertStopped(uid: uid) }
        let rendered = PFPolicyRenderer.render(policy: .retainedLock(maintenance: record.policy?.maintenance), ownershipID: record.ownershipID)
        _ = try await run(.validate(rendered))
        record.phase = .retaining; try journal.save(record)
        do {
            guard record.rulesClaimedByKernelOwner else { throw PFError.ownershipConflict("old rules lack a kernel owner claim") }
            _ = try await states.purgeOwnedStates()
            try await assertNoStates()
        } catch {
            // DO NOT replace old rules: the current rule numbers are the only
            // safe mapping from those states to our kernel rule-owner identity.
            record.phase = .retentionBlockedByStates; record.lastFailure = String(String(describing: error).prefix(2048))
            try? journal.save(record)
            throw PFError.transitionUnverified("original policy retained, NOT strict locked: stop/reap the engine and reconcile owned/unclassified states before replacement: \(error)")
        }
        do {
            record.rulesClaimedByKernelOwner = false; try journal.save(record)
            _ = try await run(.replace(rendered))
            record.policy = rendered.policy
            record.installedRuleDigest = try await PFReadback.verify(text(.ownedRules), rendered: rendered)
            try journal.save(record)
            try await assertNoStates()
            try await states.claimLoadedRules()
            record.rulesClaimedByKernelOwner = true; try journal.save(record)
            try await validateReachability(); try await assertEnabled(); try await assertNoStates()
            try await assertOwnedEnableReference(record)
            record.phase = .retainedLocked; record.lastFailure = nil; try journal.save(record)
            return try receipt(record)
        } catch {
            record.phase = .failedRetained; record.lastFailure = String(String(describing: error).prefix(2048))
            try? journal.save(record)
            throw PFError.transitionUnverified("strict block installed/attempted and retained, but retention cannot be certified: \(error)")
        }
    }

    private func containFailure(_ record: inout PFJournalRecord, error: any Error) async throws {
        // The acquired reference, if any, is intentionally retained. If -E's
        // result was ambiguous, preserve that phase so unlock cannot guess it.
        let ambiguousReference = record.phase == .acquiringReference && record.enableToken == nil
        record.lastFailure = String(String(describing: error).prefix(2048))
        if !ambiguousReference { record.phase = .failedRetained }
        try journal.save(record)
        try await hooks.validate()
        if record.rulesClaimedByKernelOwner { _ = try await states.purgeOwnedStates() }
        // Never erase the rule-number ownership mapping of surviving states.
        try await assertNoStates()
        record.rulesClaimedByKernelOwner = false; try journal.save(record)
        let locked = PFPolicyRenderer.render(policy: .retainedLock(maintenance: record.policy?.maintenance), ownershipID: record.ownershipID)
        _ = try await run(.replace(locked))
        record.policy = locked.policy
        record.installedRuleDigest = try await PFReadback.verify(text(.ownedRules), rendered: locked)
        try journal.save(record)
        try await assertNoStates(); try await states.claimLoadedRules()
        record.rulesClaimedByKernelOwner = true
        try journal.save(record)
    }

    private func assertCurrentBoot(_ record: PFJournalRecord) async throws {
        guard record.bootSessionID == (try await bootSession.currentBootSessionID()) else {
            throw PFError.transitionUnverified("receipt belongs to another/unknown boot; stale tokens are not reused or released; startup restoration is required")
        }
    }

    private func begin() throws {
        guard !operationInProgress else { throw PFError.ownershipConflict("another firewall transition is already in progress") }
        operationInProgress = true
    }
    private func ownedRecord(allowRemovedHook: Bool = false) throws -> PFJournalRecord {
        guard let record = try journal.load() else { throw PFError.ownershipConflict("prepareOwnedRootHook must complete before arm") }
        try record.validate()
        guard record.rootHookOwned || allowRemovedHook else { throw PFError.ownershipConflict("journal does not own a reachable root hook") }
        return record
    }
    private func validateReachability() async throws {
        try await hooks.validate()
        try await hooks.validateComposition()
        if evidence == .guardedGuestKernelReadback {
            try await PFKernelBackend.perform(.validateInterfaceFiltering)
        } else {
            try await PFReadback.assertNoUnsafeSkip(text(.interfaces))
        }
    }
    private func assertNoChildren() async throws {
        guard try await text(.ownedChildren).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PFError.ownershipConflict("unexpected child anchors under owned anchor")
        }
    }
    private func assertNoStates() async throws {
        guard try await text(.states).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PFError.unsafeSystemPolicy("preexisting/unclassified PF states bypass new quick rules; foreign states will NOT be globally flushed")
        }
    }
    private func assertEnabled() async throws {
        guard try await PFReadback.enabled(text(.status)) else { throw PFError.transitionUnverified("PF is not enabled") }
    }
    private func verifyCurrentOwnedRules(_ record: PFJournalRecord) async throws {
        let current = try await text(.ownedRules)
        if let digest = record.installedRuleDigest {
            guard PFDigest.text(PFDigest.normalizedRules(current)) == digest,
                  let policy = record.policy else { throw PFError.ownershipConflict("owned anchor changed since its last receipt") }
            let rendered = PFPolicyRenderer.render(policy: policy, ownershipID: record.ownershipID)
            _ = try PFReadback.verify(current, rendered: rendered)
        } else {
            guard current.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw PFError.ownershipConflict("owned anchor has rules without a committed digest")
            }
        }
    }
    private func receipt(_ record: PFJournalRecord) throws -> PFArmReceipt {
        guard let policy = record.policy, let digest = record.installedRuleDigest, let bootID = record.bootSessionID else {
            throw PFError.transitionUnverified("journal lacks a complete policy receipt")
        }
        return PFArmReceipt(ownershipID: record.ownershipID, bootSessionID: bootID, anchor: record.anchor, phase: record.phase,
                            policy: policy, installedRuleDigest: digest, evidence: evidence,
                            rulesClaimedByKernelOwner: record.rulesClaimedByKernelOwner)
    }
    private func text(_ command: PFCommand) async throws -> String { try await run(command).standardOutput }
    private func run(_ command: PFCommand) async throws -> PFCommandResult {
        let result = try await executor.execute(command)
        guard !result.outputWasTruncated, result.standardOutput.utf8.count <= 65_536,
              result.standardError.utf8.count <= 65_536 else { throw PFError.outputLimitExceeded }
        guard result.exitStatus == 0 else {
            throw PFError.commandFailed(command.operation, result.exitStatus, result.standardError)
        }
        return result
    }
}
