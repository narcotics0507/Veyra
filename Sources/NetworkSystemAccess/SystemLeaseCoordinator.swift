import Foundation
import Darwin
import NetworkPolicy

struct SystemReplayEntry: Codable, Equatable, Sendable {
    let digest: Data
    let validUntilMilliseconds: Int64
}
/// Never evicts live entries. Mutating requests also require the fresh service epoch.
public struct SystemAccessReplayWindow: Sendable {
    private var entries: [SystemReplayEntry]
    private var lastNowMilliseconds: Int64?
    public init() { entries = []; lastNowMilliseconds = nil }
    var snapshot: [SystemReplayEntry] { entries }
    public mutating func consume(nonce: SystemAccessNonce, issuedAtMilliseconds: Int64, nowMilliseconds: Int64) throws {
        guard nowMilliseconds >= 0, nowMilliseconds <= Int64.max - 120_000,
              issuedAtMilliseconds >= 0, issuedAtMilliseconds <= Int64.max - 120_000,
              lastNowMilliseconds == nil || nowMilliseconds >= lastNowMilliseconds!,
              issuedAtMilliseconds <= nowMilliseconds + SystemAccessLimits.maximumFutureSkewMilliseconds,
              issuedAtMilliseconds >= nowMilliseconds - SystemAccessLimits.maximumRequestAgeMilliseconds else { throw SystemAccessError.staleRequest }
        lastNowMilliseconds = nowMilliseconds
        entries.removeAll { $0.validUntilMilliseconds < nowMilliseconds }
        let digest = systemAccessDigest(nonce.bytes)
        guard !entries.contains(where: { systemAccessConstantTimeEqual($0.digest, digest) }) else { throw SystemAccessError.replayedRequest }
        guard entries.count < SystemAccessLimits.maximumReplayEntries else { throw SystemAccessError.replayCapacityExceeded }
        entries.append(SystemReplayEntry(digest: digest, validUntilMilliseconds: issuedAtMilliseconds + SystemAccessLimits.maximumRequestAgeMilliseconds))
    }
}
struct PersistedSystemLease: Codable, Equatable, Sendable {
    let id: UUID
    var profileID: UUID?
    var generationID: UUID?
    var generationDigest: Data?
    let mode: SystemAccessMode
    let durationSeconds: UInt16
    let secretDigest: Data
    let uid: UInt32
    let pid: Int32
    let pidVersion: UInt32
    let auditSessionID: UInt32
    let codeHash: Data
    let auditTokenDigest: Data
    var expiresAtMilliseconds: Int64
    func belongs(to peer: AuthenticatedSystemPeer) -> Bool {
        uid == peer.uid && pid == peer.pid && pidVersion == peer.pidVersion && auditSessionID == peer.auditSessionID &&
        systemAccessConstantTimeEqual(codeHash, peer.codeHash) && systemAccessConstantTimeEqual(auditTokenDigest, peer.auditTokenDigest)
    }
}
struct PersistedSystemOperation: Codable, Equatable, Sendable {
    let id: UUID
    let kind: SystemOperationKind
    let targetGenerationID: UUID
    let leaseID: UUID
}
struct SystemAccessJournal: Codable, Equatable, Sendable {
    let schemaVersion: Int
    var sequence: UInt64
    var serviceInstanceID: UUID
    var phase: SystemLeasePhase
    var lease: PersistedSystemLease?
    var protection: SystemProtectionIntent
    var replayEntries: [SystemReplayEntry]
    var activeGenerationID: UUID?
    var pendingOperation: PersistedSystemOperation?
    var captureEvidence: SystemCaptureEvidence?
    var protectionOwnerUID: UInt32?
    static func initial(instance: UUID) -> SystemAccessJournal {
        SystemAccessJournal(schemaVersion: 1, sequence: 0, serviceInstanceID: instance, phase: .idle, lease: nil,
            protection: .unarmed, replayEntries: [], activeGenerationID: nil, pendingOperation: nil, captureEvidence: nil, protectionOwnerUID: nil)
    }
    func validate() throws {
        guard schemaVersion == 1, sequence < UInt64.max, replayEntries.count <= SystemAccessLimits.maximumReplayEntries,
              replayEntries.allSatisfy({ $0.digest.count == 32 && $0.validUntilMilliseconds >= 0 }),
              Set(replayEntries.map(\.digest)).count == replayEntries.count else { throw SystemAccessError.journalCorrupt }
        if let lease {
            guard lease.generationDigest == nil || lease.generationDigest?.count == 32,
                  (lease.generationID == nil) == (lease.generationDigest == nil),
                  lease.secretDigest.count == 32, lease.auditTokenDigest.count == 32,
                  lease.codeHash.count == 20 || lease.codeHash.count == 32,
                  lease.uid > 0, lease.uid != UInt32.max, lease.pid > 0, lease.pidVersion != 0,
                  lease.auditSessionID != 0, lease.auditSessionID != UInt32.max,
                  lease.expiresAtMilliseconds >= 0, (1...SystemAccessLimits.maximumLeaseSeconds).contains(lease.durationSeconds) else { throw SystemAccessError.journalCorrupt }
        }
        switch phase {
        case .idle:
            guard lease == nil, protection == .unarmed, activeGenerationID == nil, pendingOperation == nil else { throw SystemAccessError.journalCorrupt }
        case .reserved:
            guard lease != nil else { throw SystemAccessError.journalCorrupt }
        case .protectedWithoutManager:
            guard lease == nil, case .armed = protection else { throw SystemAccessError.journalCorrupt }
        case .recoveryRequired: break
        }
        if phase != .recoveryRequired, activeGenerationID != nil || pendingOperation != nil {
            guard case .armed = protection else { throw SystemAccessError.journalCorrupt }
        }
    }
}
extension SystemAccessJournal {
    /// Pure read admission, also re-run after the awaited handler. Expired reads do not reap leases,
    /// rewrite protection intent, update a journal sequence, or enter the mutation recovery path.
    func authorizeTrafficRead(_ request: SystemAccessRequest, peer: AuthenticatedSystemPeer,
                              leaseDeadlineNanoseconds: UInt64?, operationInFlight: UUID?,
                              nowMilliseconds: Int64, nowNanoseconds: UInt64) throws -> AuthorizedSystemTrafficRead {
        guard case .trafficSnapshot = request.command else { throw SystemAccessError.invalidMessage }
        return try AuthorizedSystemTrafficRead(binding: authorizeGenerationRead(request, peer: peer,
            leaseDeadlineNanoseconds: leaseDeadlineNanoseconds, operationInFlight: operationInFlight,
            nowMilliseconds: nowMilliseconds, nowNanoseconds: nowNanoseconds))
    }
    func authorizeProxyProbe(_ request: SystemAccessRequest, peer: AuthenticatedSystemPeer,
                             leaseDeadlineNanoseconds: UInt64?, operationInFlight: UUID?,
                             nowMilliseconds: Int64, nowNanoseconds: UInt64) throws -> AuthorizedSystemProxyProbe {
        guard case .verifyDefaultProxy = request.command else { throw SystemAccessError.invalidMessage }
        return try AuthorizedSystemProxyProbe(binding: authorizeGenerationRead(request, peer: peer,
            leaseDeadlineNanoseconds: leaseDeadlineNanoseconds, operationInFlight: operationInFlight,
            nowMilliseconds: nowMilliseconds, nowNanoseconds: nowNanoseconds))
    }
    func authorizeGenerationRead(_ request: SystemAccessRequest, peer: AuthenticatedSystemPeer,
                                 leaseDeadlineNanoseconds: UInt64?, operationInFlight: UUID?,
                                 nowMilliseconds: Int64, nowNanoseconds: UInt64) throws -> SystemAuthorizedReadBinding {
        try request.validate()
        guard request.serviceInstanceID == serviceInstanceID else { throw SystemAccessError.staleServiceInstance }
        let supplied: SystemLeaseCredential; let purpose: SystemGenerationReadPurpose
        switch request.command {
        case .trafficSnapshot(let lease): supplied = lease; purpose = .trafficSnapshot
        case .verifyDefaultProxy(let lease): supplied = lease; purpose = .verifyDefaultProxy
        default: throw SystemAccessError.invalidMessage
        }
        guard phase != .recoveryRequired else { throw SystemAccessError.recoveryRequired }
        guard operationInFlight == nil, pendingOperation == nil else { throw SystemAccessError.operationBusy }
        guard phase == .reserved, let lease, lease.id == supplied.leaseID,
              nowMilliseconds >= 0, nowMilliseconds < lease.expiresAtMilliseconds,
              let leaseDeadlineNanoseconds, nowNanoseconds < leaseDeadlineNanoseconds else { throw SystemAccessError.leaseUnavailable }
        guard lease.belongs(to: peer), systemAccessConstantTimeEqual(lease.secretDigest, systemAccessDigest(Data(supplied.leaseID.uuidString.utf8) + supplied.secret.bytes)) else {
            throw SystemAccessError.leaseOwnerMismatch
        }
        guard let active = activeGenerationID, active == lease.generationID,
              let digest = lease.generationDigest, digest.count == 32, let profileID = lease.profileID else { throw SystemAccessError.generationUnavailable }
        guard case .armed(let protectionID, let generationID) = protection, generationID == active,
              protectionOwnerUID == peer.uid else { throw SystemAccessError.protectionConflict }
        return SystemAuthorizedReadBinding(purpose: purpose, requestID: request.id, serviceInstanceID: serviceInstanceID, leaseID: lease.id,
            peer: peer, mode: lease.mode, profileID: profileID, generationID: active, generationDigest: digest,
            protectionID: protectionID, journalSequence: sequence)
    }
}

/// No store/journal reference or mutation result is available to this dispatcher. This is the same
/// cancellation-aware read-only execution path used in production and by offline memory checks.
enum SystemGenerationReadResult: Sendable {
    case traffic(SystemTrafficSnapshot)
    case proxyProbe(SystemProxyProbeReceipt)
    var trafficSnapshot: SystemTrafficSnapshot? { if case .traffic(let value) = self { return value }; return nil }
    var proxyProbeReceipt: SystemProxyProbeReceipt? { if case .proxyProbe(let value) = self { return value }; return nil }
}

extension SystemAuthorizedReadBinding {
    func performRead(using handler: any SystemOperationHandler) async throws -> SystemGenerationReadResult {
        try Task.checkCancellation()
        let result: SystemGenerationReadResult
        switch purpose {
        case .trafficSnapshot:
            let authority = try AuthorizedSystemTrafficRead(binding: self)
            let sample = try await handler.trafficSnapshot(for: authority)
            try Task.checkCancellation()
            guard sample.matches(authority) else { throw SystemAccessError.invalidOperationProof }
            try sample.validate()
            result = .traffic(sample)
        case .verifyDefaultProxy:
            let authority = try AuthorizedSystemProxyProbe(binding: self)
            let receipt = try await handler.verifyDefaultProxy(for: authority)
            try Task.checkCancellation()
            guard receipt.matches(authority) else { throw SystemAccessError.invalidOperationProof }
            try receipt.validate()
            result = .proxyProbe(receipt)
        }
        return result
    }
}

public struct SystemProtectionIntentReceipt: Equatable, Sendable {
    public let protectionID: UUID
    public let generationID: UUID
    public let journalSequence: UInt64
}

/// One machine manager, durable write-ahead operation/protection intent, and an injected trusted backend.
/// Every successful backend acknowledgment is checked against root-owned records before updating status.
/// Management expiry/disconnection NEVER clears protection or implies data-plane termination.
public actor SystemLeaseCoordinator {
    public nonisolated let serviceInstanceID: UUID
    private let store: RootOwnedSystemStore
    private let operationHandler: any SystemOperationHandler
    private let unlockAuthorizer: any SystemExplicitUnlockAuthorizer
    private var journal: SystemAccessJournal
    private var replay: SystemAccessReplayWindow
    private var leaseDeadlineNanoseconds: UInt64?
    private var maximumObservedWallMilliseconds: Int64
    private var operationInFlight: UUID?
    private var liveCaptureEvidence: SystemCaptureEvidence?

    public init(store: RootOwnedSystemStore,
                operationHandler: any SystemOperationHandler = RejectingSystemOperationHandler(),
                unlockAuthorizer: any SystemExplicitUnlockAuthorizer = RejectingSystemUnlockAuthorizer()) throws {
        try store.claimCoordinator()
        self.store = store; self.operationHandler = operationHandler; self.unlockAuthorizer = unlockAuthorizer
        let instance = UUID(); serviceInstanceID = instance
        var journal = try store.readJournal() ?? .initial(instance: instance)
        if journal.lease != nil || journal.protection != .unarmed || journal.phase != .idle || journal.activeGenerationID != nil || journal.pendingOperation != nil {
            journal.phase = .recoveryRequired
        }
        journal.serviceInstanceID = instance; journal.replayEntries = []; journal.sequence += 1
        try store.saveJournal(journal)
        self.journal = journal; replay = SystemAccessReplayWindow(); leaseDeadlineNanoseconds = nil
        maximumObservedWallMilliseconds = Self.wallMilliseconds(); operationInFlight = nil
    }

    public func process(_ request: SystemAccessRequest, peer: AuthenticatedSystemPeer) async throws -> SystemAccessResponse {
        // Branch before checkedClock/expireLease: polling must never persist effects or poison recovery.
        switch request.command {
        case .trafficSnapshot, .verifyDefaultProxy: return try await processGenerationRead(request, peer: peer)
        default: break
        }
        try store.assertHealthy(); let now = try checkedClock(); try expireLease(now: now)
        do {
            try request.validate()
            if case .status = request.command {
                if let requested = request.serviceInstanceID, requested != serviceInstanceID { throw SystemAccessError.staleServiceInstance }
            } else {
                guard request.serviceInstanceID == serviceInstanceID else { throw SystemAccessError.staleServiceInstance }
            }
            try replay.consume(nonce: request.nonce, issuedAtMilliseconds: request.issuedAtMilliseconds, nowMilliseconds: now)
            if operationInFlight != nil {
                switch request.command { case .status, .heartbeat: break; default: throw SystemAccessError.operationBusy }
            }
            var credential: SystemLeaseCredential?
            switch request.command {
            case .status: break
            case .trafficSnapshot, .verifyDefaultProxy: throw SystemAccessError.invalidMessage // Read branch above; never mutation dispatch.
            case .acquireManagement(let acquisition):
                try availableForManagement()
                guard journal.protection == .unarmed else { throw SystemAccessError.protectionConflict }
                credential = makeLease(mode: acquisition.mode, duration: acquisition.durationSeconds, peer: peer, now: now)
                try persist()
            case .acquire(let acquisition):
                try availableForManagement()
                if case .armed(_, let id) = journal.protection {
                    guard id == acquisition.generationID, journal.protectionOwnerUID == peer.uid else { throw SystemAccessError.protectionConflict }
                }
                let generation = try store.readGeneration(acquisition.generationID)
                guard generation.plan.profileID == acquisition.profileID, generation.plan.mode == acquisition.mode else { throw SystemAccessError.generationUnavailable }
                credential = makeLease(mode: acquisition.mode, duration: acquisition.durationSeconds, peer: peer, now: now, plan: generation.plan, digest: generation.digest)
                try persist()
            case .adoptProtection(let protectionID, let duration):
                try availableForManagement()
                guard case .armed(let heldID, let generationID) = journal.protection, heldID == protectionID,
                      journal.protectionOwnerUID == peer.uid else { throw SystemAccessError.protectionConflict }
                let generation = try store.readGeneration(generationID)
                credential = makeLease(mode: generation.plan.mode, duration: duration, peer: peer, now: now, plan: generation.plan, digest: generation.digest)
                try persist()
            case .heartbeat(let supplied):
                var lease = try matchingLease(supplied, peer: peer)
                lease.expiresAtMilliseconds = now + Int64(lease.durationSeconds) * 1_000; journal.lease = lease
                leaseDeadlineNanoseconds = DispatchTime.now().uptimeNanoseconds + UInt64(lease.durationSeconds) * 1_000_000_000
                try persist()
            case .disconnectKeepingProtection(let supplied):
                let lease = try matchingLease(supplied, peer: peer)
                if journal.protection == .unarmed, journal.activeGenerationID == nil {
                    relinquishManagementOnly(); try persist()
                } else {
                    try await dispatch(request, peer: peer, lease: lease, kind: .disconnectKeepingProtection)
                }
            case .applyPolicy(let supplied, _):
                let lease = try matchingLease(supplied, peer: peer)
                try await dispatch(request, peer: peer, lease: lease, kind: .applyPolicy)
            case .restoreGeneration(let supplied, _):
                let lease = try matchingLease(supplied, peer: peer)
                try await dispatch(request, peer: peer, lease: lease, kind: .restoreGeneration)
            case .unlockNetwork(let supplied):
                let lease = try matchingLease(supplied, peer: peer)
                try await dispatch(request, peer: peer, lease: lease, kind: .unlockNetwork)
            }
            await refreshCaptureEvidence()
            let applied: SystemCaptureEvidence?
            switch request.command {
            case .applyPolicy, .restoreGeneration: applied = journal.captureEvidence?.requestID == request.id ? journal.captureEvidence : nil
            default: applied = nil
            }
            if let credential, journal.lease?.id != credential.leaseID {
                return SystemAccessResponse(id: request.id, status: status(), error: .leaseUnavailable)
            }
            return SystemAccessResponse(id: request.id, status: status(), credential: credential, appliedReceipt: applied)
        } catch let error as SystemAccessError {
            try store.assertHealthy(); return SystemAccessResponse(id: request.id, status: status(), error: error)
        } catch {
            try store.assertHealthy(); return SystemAccessResponse(id: request.id, status: status(), error: .operationFailed)
        }
    }

    private func processGenerationRead(_ request: SystemAccessRequest, peer: AuthenticatedSystemPeer) async throws -> SystemAccessResponse {
        try store.assertHealthy()
        do {
            guard geteuid() == 0 else { throw SystemAccessError.rootRequired }
            let now = Self.wallMilliseconds()
            // Fail the read on a clock rollback; only the existing management/reaper paths may
            // change durable state. Replay admission is in-memory only, as with readonly status.
            guard now >= maximumObservedWallMilliseconds else { throw SystemAccessError.staleRequest }
            let read = try generationReadAuthority(request, peer: peer, now: now)
            try replay.consume(nonce: request.nonce, issuedAtMilliseconds: request.issuedAtMilliseconds, nowMilliseconds: now)
            let result = try await read.performRead(using: operationHandler)
            try store.assertHealthy()
            let completedAt = Self.wallMilliseconds()
            guard completedAt >= maximumObservedWallMilliseconds else { throw SystemAccessError.staleRequest }
            let current = try generationReadAuthority(request, peer: peer, now: completedAt)
            guard current == read else { throw SystemAccessError.invalidOperationProof }
            try Task.checkCancellation()
            try result.trafficSnapshot?.validate(nowMilliseconds: completedAt)
            try result.proxyProbeReceipt?.validate(nowMilliseconds: completedAt)
            let response = SystemAccessResponse(id: request.id, status: status(), trafficSnapshot: result.trafficSnapshot,
                                                proxyProbeReceipt: result.proxyProbeReceipt)
            try response.validate()
            return response
        } catch let error as SystemAccessError {
            try store.assertHealthy(); return SystemAccessResponse(id: request.id, status: status(), error: error)
        } catch {
            try store.assertHealthy(); return SystemAccessResponse(id: request.id, status: status(), error: .operationFailed)
        }
    }

    private func generationReadAuthority(_ request: SystemAccessRequest, peer: AuthenticatedSystemPeer, now: Int64) throws -> SystemAuthorizedReadBinding {
        let read = try journal.authorizeGenerationRead(request, peer: peer, leaseDeadlineNanoseconds: leaseDeadlineNanoseconds,
            operationInFlight: operationInFlight, nowMilliseconds: now, nowNanoseconds: DispatchTime.now().uptimeNanoseconds)
        let generation = try store.readGeneration(read.generationID)
        guard generation.plan.profileID == read.profileID, generation.plan.mode == read.mode,
              systemAccessConstantTimeEqual(generation.digest, read.generationDigest) else { throw SystemAccessError.generationUnavailable }
        return read
    }

    /// Call at least once per second. Sleep/forward wall jumps also expire by the persisted wall deadline.
    public func reapExpiredLease() throws { try store.assertHealthy(); try expireLease(now: checkedClock()) }
    /// A retired connection cannot relinquish a later lease acquired by the same process.
    public func peerDisconnected(_ peer: AuthenticatedSystemPeer, expectedLeaseID: UUID) throws {
        try store.assertHealthy()
        guard journal.phase != .recoveryRequired, journal.lease?.id == expectedLeaseID,
              journal.lease?.belongs(to: peer) == true else { return }
        relinquishManagementOnly(); try persist()
    }
    /// Local administrator precondition only; an error is never interpreted as proof of idle state.
    public func requireIdleForUninstall() throws {
        try store.assertHealthy()
        guard getuid() == 0, geteuid() == 0, operationInFlight == nil,
              journal.phase == .idle, journal.lease == nil,
              case .unarmed = journal.protection else { throw SystemAccessError.recoveryRequired }
    }

    /// Legacy server-side write-ahead seam for a ROOT-prepared generation. It does not execute networking.
    public func armProtectionIntent(leaseID: UUID) throws -> SystemProtectionIntentReceipt {
        try store.assertHealthy(); try expireLease(now: checkedClock())
        guard operationInFlight == nil, journal.phase == .reserved, let lease = journal.lease, lease.id == leaseID,
              let generationID = lease.generationID, let digest = lease.generationDigest else { throw SystemAccessError.leaseUnavailable }
        let current = try store.readGeneration(generationID)
        guard systemAccessConstantTimeEqual(current.digest, digest) else { throw SystemAccessError.generationUnavailable }
        let protectionID: UUID
        switch journal.protection {
        case .unarmed: protectionID = UUID()
        case .armed(let id, _): protectionID = id
        }
        journal.protection = .armed(protectionID: protectionID, generationID: generationID); journal.protectionOwnerUID = lease.uid; try persist()
        return SystemProtectionIntentReceipt(protectionID: protectionID, generationID: generationID, journalSequence: journal.sequence)
    }

    /// No IPC route. Only a root operator performing full offline recovery can obtain this bound challenge.
    public func administrativeRecoveryContext() throws -> SystemAdministrativeRecoveryContext {
        try store.assertHealthy()
        guard geteuid() == 0, journal.phase == .recoveryRequired, operationInFlight == nil else { throw SystemAccessError.recoveryRequired }
        return SystemAdministrativeRecoveryContext(id: UUID(), serviceInstanceID: serviceInstanceID,
            protectionID: protectionID(), generationID: protectionGenerationID() ?? journal.activeGenerationID,
            journalSequence: journal.sequence, storeAuthorityID: store.authorityID, rootPID: getpid())
    }
    public func reconcileAfterAdministrativeRecovery(proof: SystemAdministrativeRecoveryProof) throws {
        try store.assertHealthy()
        let context = proof.context
        guard geteuid() == 0, journal.phase == .recoveryRequired, operationInFlight == nil,
              context.serviceInstanceID == serviceInstanceID, context.journalSequence == journal.sequence,
              context.protectionID == protectionID(), context.generationID == (protectionGenerationID() ?? journal.activeGenerationID) else { throw SystemAccessError.invalidOperationProof }
        try store.validateAdministrativeRecoveryProof(proof)
        journal.protection = .unarmed; journal.activeGenerationID = nil; journal.pendingOperation = nil
        journal.captureEvidence = nil; liveCaptureEvidence = nil; journal.protectionOwnerUID = nil
        journal.lease = nil; leaseDeadlineNanoseconds = nil; journal.phase = .idle; try persist()
    }

    private func dispatch(_ request: SystemAccessRequest, peer: AuthenticatedSystemPeer, lease: PersistedSystemLease, kind: SystemOperationKind) async throws {
        guard geteuid() == 0 else { throw SystemAccessError.rootRequired }
        guard operationInFlight == nil, journal.pendingOperation == nil else { throw SystemAccessError.operationBusy }
        guard operationHandler.supportedOperations.contains(kind) else { throw SystemAccessError.unsupportedOperation }
        let operationID = UUID()
        let target: UUID; let profileID: UUID; let operationKind: SystemAuthorizedOperation
        switch request.command {
        case .applyPolicy(_, let submission):
            try submission.validate()
            guard lease.mode == .tun else { throw SystemAccessError.invalidMessage }
            target = UUID(); profileID = submission.profile.id; operationKind = .applyPolicy(submission)
        case .restoreGeneration(_, let generationID):
            let generation = try store.readGeneration(generationID)
            guard generation.plan.mode == lease.mode else { throw SystemAccessError.protectionConflict }
            target = generationID; profileID = generation.plan.profileID; operationKind = .restoreGeneration(generationID)
        case .disconnectKeepingProtection, .unlockNetwork:
            guard let generationID = protectionGenerationID() ?? lease.generationID else { throw SystemAccessError.generationUnavailable }
            let generation = try store.readGeneration(generationID)
            target = generationID; profileID = generation.plan.profileID
            operationKind = kind == .unlockNetwork ? .unlockNetwork : .disconnectKeepingProtection
        default: throw SystemAccessError.invalidMessage
        }
        operationInFlight = operationID
        defer { operationInFlight = nil }
        if kind == .applyPolicy || kind == .restoreGeneration {
            let previousGeneration = journal.activeGenerationID
            if request.administratorAuthorization != nil { try persist() }
            try await operationHandler.preflightCapture(replacingActiveGeneration: previousGeneration != nil,
                                                         reconnectConsent: request.administratorAuthorization)
            try store.assertHealthy(); try expireLease(now: checkedClock())
            guard journal.phase == .reserved, journal.activeGenerationID == previousGeneration,
                  let current = journal.lease, current.id == lease.id, current.belongs(to: peer) else {
                throw SystemAccessError.leaseUnavailable
            }
        }
        var grant: SystemAdministratorUnlockGrant?
        if kind == .unlockNetwork {
            // Persist nonce BEFORE awaiting a separate admin authorization boundary. Nothing has been unarmed.
            try persist()
            let context = SystemUnlockAuthorizationContext(operationID: operationID, requestID: request.id,
                serviceInstanceID: serviceInstanceID, leaseID: lease.id, peer: peer, protectionID: protectionID())
            grant = try await unlockAuthorizer.authorize(context, authorization: request.administratorAuthorization)
            try store.assertHealthy(); try expireLease(now: checkedClock())
            guard journal.phase == .reserved, let current = journal.lease, current.id == lease.id, current.belongs(to: peer) else { throw SystemAccessError.leaseUnavailable }
        }
        let operation = AuthorizedSystemLeaseOperation(id: operationID, requestID: request.id, serviceInstanceID: serviceInstanceID,
            leaseID: lease.id, peer: peer, mode: lease.mode, profileID: profileID, targetGenerationID: target,
            protectionID: protectionID() ?? (kind == .applyPolicy || kind == .restoreGeneration ? UUID() : nil),
            operation: operationKind, administratorGrant: grant)
        if kind == .unlockNetwork {
            guard let grant, grant.matches(operation) else { throw SystemAccessError.administratorAuthorizationRequired }
        }
        if kind == .applyPolicy || kind == .restoreGeneration {
            guard let protectionID = operation.protectionID else { throw SystemAccessError.protectionConflict }
            journal.protection = .armed(protectionID: protectionID, generationID: target)
            journal.protectionOwnerUID = lease.uid
        }
        liveCaptureEvidence = nil
        journal.pendingOperation = PersistedSystemOperation(id: operationID, kind: kind, targetGenerationID: target, leaseID: lease.id)
        try persist() // Write-ahead intent is durable BEFORE the trusted backend receives authority.
        do {
            let result = try await operationHandler.perform(operation)
            try store.assertHealthy()
            guard journal.phase != .recoveryRequired, journal.pendingOperation?.id == operationID else { throw SystemAccessError.recoveryRequired }
            switch (kind, result) {
            case (.applyPolicy, .applied(let receipt)), (.restoreGeneration, .restored(let receipt)):
                let generation = try store.readGeneration(target)
                guard receipt.operationID == operationID, receipt.generationID == target,
                      systemAccessConstantTimeEqual(receipt.generationDigest, generation.digest),
                      generation.plan.profileID == profileID, generation.plan.mode == lease.mode else { throw SystemAccessError.invalidOperationProof }
                if lease.mode == .tun {
                    guard let evidence = receipt.captureEvidence, evidence.matches(operation, digest: generation.digest) else { throw SystemAccessError.invalidOperationProof }
                }
                journal.activeGenerationID = target; journal.captureEvidence = receipt.captureEvidence
                if var current = journal.lease, current.id == lease.id {
                    current.profileID = profileID; current.generationID = target; current.generationDigest = generation.digest; journal.lease = current
                }
            case (.disconnectKeepingProtection, .disconnectedKeepingProtection):
                journal.activeGenerationID = nil; journal.captureEvidence = nil; relinquishManagementOnly()
            case (.unlockNetwork, .networkUnlocked(let proof)):
                try store.validateRestorationProof(proof, operation: operation)
                journal.protection = .unarmed; journal.activeGenerationID = nil; journal.captureEvidence = nil; journal.protectionOwnerUID = nil
                journal.lease = nil; leaseDeadlineNanoseconds = nil; journal.phase = .idle
            default: throw SystemAccessError.invalidOperationProof
            }
            journal.pendingOperation = nil
            if journal.phase != .idle { journal.phase = journal.lease == nil ? .protectedWithoutManager : .reserved }
            try persist()
        } catch {
            // A thrown/invalid/timed-out backend acknowledgment is NOT rollback evidence. Keep full intent.
            journal.phase = .recoveryRequired
            try persist()
            if let typed = error as? SystemAccessError { throw typed }
            throw SystemAccessError.operationFailed
        }
    }
    private func availableForManagement() throws {
        guard journal.phase != .recoveryRequired else { throw SystemAccessError.recoveryRequired }
        guard operationInFlight == nil, journal.pendingOperation == nil else { throw SystemAccessError.operationBusy }
        guard journal.lease == nil else { throw SystemAccessError.leaseBusy }
    }
    private func makeLease(mode: SystemAccessMode, duration: UInt16, peer: AuthenticatedSystemPeer, now: Int64,
                           plan: SystemGenerationPlan? = nil, digest: Data? = nil) -> SystemLeaseCredential {
        let credential = SystemLeaseCredential(leaseID: UUID(), secret: SystemAccessNonce())
        journal.lease = PersistedSystemLease(id: credential.leaseID, profileID: plan?.profileID, generationID: plan?.id,
            generationDigest: digest, mode: mode, durationSeconds: duration, secretDigest: Self.secretDigest(credential),
            uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID,
            codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest, expiresAtMilliseconds: now + Int64(duration) * 1_000)
        journal.phase = .reserved
        leaseDeadlineNanoseconds = DispatchTime.now().uptimeNanoseconds + UInt64(duration) * 1_000_000_000
        return credential
    }
    private func matchingLease(_ credential: SystemLeaseCredential, peer: AuthenticatedSystemPeer) throws -> PersistedSystemLease {
        guard journal.phase == .reserved, let lease = journal.lease, lease.id == credential.leaseID else { throw SystemAccessError.leaseUnavailable }
        guard lease.belongs(to: peer), systemAccessConstantTimeEqual(lease.secretDigest, Self.secretDigest(credential)) else { throw SystemAccessError.leaseOwnerMismatch }
        return lease
    }
    private func relinquishManagementOnly() {
        journal.lease = nil; leaseDeadlineNanoseconds = nil
        journal.phase = journal.protection == .unarmed ? .idle : .protectedWithoutManager
    }
    private func expireLease(now: Int64) throws {
        guard journal.phase == .reserved, let lease = journal.lease else { return }
        if now >= lease.expiresAtMilliseconds || leaseDeadlineNanoseconds.map({ DispatchTime.now().uptimeNanoseconds >= $0 }) != false {
            relinquishManagementOnly(); try persist()
        }
    }
    private func checkedClock() throws -> Int64 {
        let now = Self.wallMilliseconds()
        guard now >= maximumObservedWallMilliseconds else {
            if journal.phase != .recoveryRequired { journal.phase = .recoveryRequired; try persist() }
            throw SystemAccessError.recoveryRequired
        }
        maximumObservedWallMilliseconds = now; return now
    }
    private func persist() throws {
        guard journal.sequence < UInt64.max - 1 else { throw SystemAccessError.recoveryRequired }
        journal.sequence += 1; journal.replayEntries = replay.snapshot; try store.saveJournal(journal)
    }
    private func protectionID() -> UUID? { if case .armed(let id, _) = journal.protection { return id }; return nil }
    private func protectionGenerationID() -> UUID? { if case .armed(_, let id) = journal.protection { return id }; return nil }
    private func refreshCaptureEvidence() async {
        liveCaptureEvidence = nil
        guard journal.phase != .recoveryRequired, journal.pendingOperation == nil, operationInFlight == nil,
              let expected = journal.captureEvidence, let active = journal.activeGenerationID else { return }
        let sequence = journal.sequence
        let observed = await operationHandler.currentCaptureEvidence()
        guard journal.sequence == sequence, journal.phase != .recoveryRequired, journal.pendingOperation == nil,
              let observed, observed.sameBinding(as: expected), observed.fresh(), observed.serviceInstanceID == serviceInstanceID,
              observed.generationID == active, observed.protectionID == protectionID(),
              let generation = try? store.readGeneration(active), systemAccessConstantTimeEqual(generation.digest, observed.generationDigest) else { return }
        liveCaptureEvidence = observed
    }
    private func status() -> SystemAccessStatus {
        SystemAccessStatus(instance: serviceInstanceID, phase: journal.phase, lease: journal.lease, protection: journal.protection,
            activeGenerationID: journal.activeGenerationID, pendingOperation: journal.pendingOperation,
            captureEvidence: liveCaptureEvidence, supportedOperations: operationHandler.supportedOperations)
    }
    private static func secretDigest(_ credential: SystemLeaseCredential) -> Data { systemAccessDigest(Data(credential.leaseID.uuidString.utf8) + credential.secret.bytes) }
    private static func wallMilliseconds() -> Int64 { Int64(Date().timeIntervalSince1970 * 1_000) }
}
