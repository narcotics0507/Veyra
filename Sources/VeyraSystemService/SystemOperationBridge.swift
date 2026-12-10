import Foundation
import Darwin
import CryptoKit
import NetworkPolicy
import NetworkSystemAccess

/// Bridges ONLY Access-minted, peer/nonce/lease/epoch-authorized operations into the guest backend.
/// It cannot be constructed by an IPC client and contains no raw controller/command forwarding path.
struct GuestSystemOperationHandler: SystemOperationHandler {
    let store: RootOwnedSystemStore
    let dataPlane: GuestDataPlane
    var supportedOperations: Set<SystemOperationKind> { [.applyPolicy, .restoreGeneration, .disconnectKeepingProtection, .unlockNetwork] }

    func preflightCapture(replacingActiveGeneration: Bool, reconnectConsent: SystemAdministratorAuthorization?) async throws {
        try GuestAuthority.require()
        if !replacingActiveGeneration {
            do { try LoopbackListenerAvailability.check(TrustedGuestPlan.listeners, requireFreshProxySockets: true) }
            catch { throw SystemAccessError.proxyListenerUnavailable }
        }
        guard try !GuestAuthority.isVirtualMac() else {
            guard reconnectConsent == nil else { throw SystemAccessError.administratorAuthorizationRequired }
            return
        }
        if !replacingActiveGeneration {
            do { try await dataPlane.preflightPhysicalCapture(reconnectConsent: reconnectConsent) }
            catch let problem as SystemAccessError { throw problem }
            catch { throw SystemAccessError.physicalPFUnverified }
        }
        do {
            // Reuse only a live grant issued to this service. Lease requests
            // and configuration edits never renew the watchdog grant.
            if !replacingActiveGeneration, (try? GuestAuthority.requireCapture()) == nil {
                try await Task.detached(priority: .userInitiated) {
                    try PhysicalHostTrial.armFromEnrolledDaemon(seconds: 120)
                }.value
            }
            try GuestAuthority.requireCapture()
            _ = try PhysicalHostTrial.currentMonitoringSession()
        } catch { throw SystemAccessError.physicalTrialNotGranted }
    }

    func currentCaptureEvidence() async -> SystemCaptureEvidence? { await dataPlane.currentCaptureEvidence() }
    func trafficSnapshot(for read: AuthorizedSystemTrafficRead) async throws -> SystemTrafficSnapshot {
        try GuestAuthority.require()
        guard try store.storedGeneration(id: read.generationID).digest == read.generationDigest else { throw SystemAccessError.generationUnavailable }
        let snapshot = try await dataPlane.trafficSnapshot(for: read)
        guard try store.storedGeneration(id: read.generationID).digest == read.generationDigest else { throw SystemAccessError.generationUnavailable }
        return snapshot
    }
    func verifyDefaultProxy(for probe: AuthorizedSystemProxyProbe) async throws -> SystemProxyProbeReceipt {
        try GuestAuthority.require()
        guard try store.storedGeneration(id: probe.generationID).digest == probe.generationDigest else { throw SystemAccessError.generationUnavailable }
        let result = try await dataPlane.verifyDefaultProxy(for: probe)
        guard try store.storedGeneration(id: probe.generationID).digest == probe.generationDigest else { throw SystemAccessError.generationUnavailable }
        return result
    }

    func perform(_ operation: AuthorizedSystemLeaseOperation) async throws -> SystemOperationResult {
        try GuestAuthority.require()
        guard operation.mode == .tun, operation.protectionID != nil else { throw SystemAccessError.protectionConflict }
        do {
        switch operation.operation {
        case .applyPolicy(let submission):
            // Constructor and wire codec validate too; root independently validates the exact submitted values.
            try submission.validate()
            try GuestAuthority.require()
            let listeners = TrustedGuestPlan.listeners
            let metadata = try SystemGenerationPlan(id: operation.targetGenerationID, profileID: operation.profileID,
                mode: .tun, loopbackHTTPPort: UInt16(listeners.httpPort ?? listeners.mixedPort),
                loopbackSOCKSPort: UInt16(listeners.socksPort ?? listeners.mixedPort))
            let stored = try store.createGeneration(metadata)
            _ = try await dataPlane.activate(generationID: operation.targetGenerationID, profile: submission.profile,
                proxies: submission.proxies, credentialProvider: submission.credentialProvider, settings: submission.systemAccess)
            let evidence = try await dataPlane.captureEvidence(for: operation, storedGeneration: stored)
            return .applied(try SystemAppliedGenerationReceipt.verified(for: operation, storedGeneration: stored, captureEvidence: evidence))
        case .restoreGeneration(let id):
            let stored = try store.storedGeneration(id: id)
            _ = try await dataPlane.restoreGeneration(id)
            let evidence = try await dataPlane.captureEvidence(for: operation, storedGeneration: stored)
            return .restored(try SystemAppliedGenerationReceipt.verified(for: operation, storedGeneration: stored, captureEvidence: evidence))
        case .disconnectKeepingProtection:
            try await dataPlane.disconnectKeepingProtection(requestedByOwner: true)
            return .disconnectedKeepingProtection
        case .unlockNetwork:
            _ = try await dataPlane.explicitUnlock()
            let evidence = try await GuestRecovery.verifiedRestorationEvidence(requireUnlocked: true)
            try GuestAuthority.require()
            let proof = try store.recordVerifiedRestoration(for: operation, baselineDigest: evidence.baselineDigest,
                                                            observedDigest: evidence.observedDigest)
            return .networkUnlocked(proof)
        }
        } catch {
            switch operation.operation {
            case .applyPolicy, .restoreGeneration:
                // A missing final proof is not an active success. Best-effort containment still obeys
                // stop/reap BEFORE PF retain; any failed cleanup leaves full armed recovery intent intact.
                try? await dataPlane.disconnectKeepingProtection()
            default: break
            }
            throw error
        }
    }
}
