import Foundation
import NetworkPolicy
import NetworkSystemAccess

/// A distinct privileged-service lifecycle. It never starts ManagedEngineDriver, opens the private
/// core controller, installs software, mutates system settings itself, or silently unlocks protection.
public actor SystemCaptureDriver {
    public typealias Connector = @Sendable () async throws -> any SystemCaptureConnection
    public typealias OrdinaryVerifier = @Sendable () async throws -> SystemOrdinaryTrafficVerification
    private let connector: Connector
    private let ordinaryVerifier: OrdinaryVerifier
    private let directVerifier: OrdinaryVerifier
    private let heartbeatInterval: Duration
    private let trafficSampleClock: @Sendable () -> ContinuousClock.Instant
    private var connection: (any SystemCaptureConnection)?
    private var trafficRequestTask: Task<SystemAccessResponse, any Error>?
    private var trafficReadID: UUID?
    private var trafficRevision = UUID()
    private var trafficSampler = RuntimeTrafficSampler()
    private var credential: SystemLeaseCredential?
    private var serviceID: UUID?
    private var lastWireStatus: SystemAccessStatus?
    private var evidence: SystemCaptureEvidence?
    private var cached = SystemCaptureStatus()
    private var heartbeatTask: Task<Void, Never>?
    private var heartbeatInFlight = false
    private var heartbeatStopRequested = false
    private var statusRefreshNeeded = false
    private var busy = false
    private struct AppliedDefault: Equatable, Sendable {
        let profileID: UUID
        let action: RouteAction
        let proxyID: UUID?
    }
    private var knownSnapshots: [UUID: AppliedDefault] = [:]
    private var lastTrafficSample: (generation: UUID, milliseconds: Int64)?
    private var verificationVersion = UUID()

    public init(connect: @escaping Connector, verifyOrdinaryTraffic: @escaping OrdinaryVerifier = { try await SystemOrdinaryTrafficVerifier.verify() },
                verifyDirectTraffic: OrdinaryVerifier? = nil,
                heartbeatInterval: Duration = .seconds(2), trafficSampleClock: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.connector = connect; self.ordinaryVerifier = verifyOrdinaryTraffic; self.heartbeatInterval = heartbeatInterval
        self.directVerifier = verifyDirectTraffic ?? verifyOrdinaryTraffic
        self.trafficSampleClock = trafficSampleClock
    }

    public static func production(expectedServiceCodeHashes: [Data]) throws -> SystemCaptureDriver {
        // Reject malformed/missing pins before even attempting a socket connection.
        _ = try DarwinSocketServiceAuthenticator(expectedCodeHashes: expectedServiceCodeHashes)
        return SystemCaptureDriver(connect: { try SystemCaptureRootConnection(expectedCodeHashes: expectedServiceCodeHashes) },
                                   verifyDirectTraffic: { try await SystemOrdinaryTrafficVerifier.verifyDirect() })
    }

    deinit { heartbeatTask?.cancel() }

    public func status() -> SystemCaptureStatus {
        if cached.phase == .verified {
            let now = Int64(Date().timeIntervalSince1970 * 1_000)
            if evidence == nil || evidence!.observedAtMilliseconds < now - 5_000 || evidence!.observedAtMilliseconds > now + 1_000 {
                cached.phase = .readyUnverified; cached.dataPlaneAvailable = false; cached.verifiedAt = nil
            }
        }
        return cached
    }

    /// Explicit setup inspection is read-only: no lease, administrator prompt, apply or network probe.
    public func inspectService() async throws -> SystemCaptureStatus {
        await pauseHeartbeat()
        guard !busy else { throw SystemCaptureError.busy }
        busy = true; defer { busy = false; if self.credential != nil { startHeartbeat() } }
        let reply = try await request(.status, initial: serviceID == nil)
        let required: Set<SystemOperationKind> = [.applyPolicy, .restoreGeneration, .disconnectKeepingProtection, .unlockNetwork]
        guard required.isSubset(of: Set(reply.status.supportedOperations)) else { throw SystemCaptureError.unsupportedService }
        if credential == nil {
            if reply.status.phase == .recoveryRequired { cached.phase = .failed }
            else { cached.phase = cached.protectionArmed ? .protectedDisconnected : .idle }
            statusRefreshNeeded = false
            // Read-only clients have a short server idle timeout. Do not retain
            // that socket as a future management channel after Settings closes.
            await connection?.close(); connection = nil; serviceID = nil
        }
        return cached
    }

    public func refreshAfterTransportFailure() async -> SystemCaptureStatus {
        guard statusRefreshNeeded, !busy else { return status() }
        do { return try await inspectService() }
        catch {
            if !busy, credential == nil {
                let failed = connection
                connection = nil; serviceID = nil
                await failed?.close()
            }
            return status()
        }
    }

    public func applyPolicy(_ submission: SystemPolicySubmission,
                            reconnectConsent: SystemAdministratorAuthorization? = nil) async throws -> SystemCaptureStatus {
        trafficRevision = UUID()
        await pauseHeartbeat()
        guard !busy else { throw SystemCaptureError.busy }
        try submission.validate()
        guard submission.systemAccess.mode == .systemTunnel, submission.systemAccess.protection == .globalWhileArmed else {
            throw SystemCaptureError.unsupportedService
        }
        busy = true; defer { busy = false; if self.credential != nil { startHeartbeat() } }
        await settleTrafficRead()
        try Task.checkCancellation()
        try await ensureLease()
        guard let credential else { throw SystemCaptureError.leaseLost }
        cached.phase = .applyingPolicy; cached.verifiedAt = nil; cached.admissionRefusal = nil
        let reply: SystemAccessResponse
        do {
            reply = try await request(.applyPolicy(lease: credential, submission: submission), authorization: reconnectConsent)
        } catch let refusal as SystemAccessError where refusal.isCaptureAdmissionRefusal {
            cached.admissionRefusal = refusal
            cached.phase = .failed; cached.verifiedAt = nil
            if !cached.protectionArmed && cached.generationID == nil {
                // Rejected preflight has no armed effect; release only the unused
                // management lease. A failed release is not disguised as idle.
                let released = try await request(.disconnectKeepingProtection(credential))
                guard released.status.leaseID == nil, released.status.protection == .unarmed else { throw SystemCaptureError.cleanupUnconfirmed }
                self.credential = nil; cached.leaseID = nil
                await connection?.close(); connection = nil; serviceID = nil
            }
            throw refusal
        }
        cached.profileID = submission.profile.id
        cached.phase = .readyUnverified
        guard let generation = reply.status.generationID, let receipt = reply.appliedReceipt,
              receipt.requestID == reply.id,
              validEvidence(receipt, status: reply.status, expectedGeneration: generation),
              let observed = reply.status.captureEvidence, sameBinding(receipt, observed) else {
            cached.dataPlaneAvailable = false
            throw SystemCaptureError.invalidReceipt
        }
        evidence = receipt
        cached.dataPlaneAvailable = true
        knownSnapshots[generation] = AppliedDefault(profileID: submission.profile.id, action: submission.profile.defaultAction,
                                                    proxyID: submission.profile.defaultAction == .proxy ? submission.profile.defaultProxyID : nil)
        return cached
    }

    public func verifyCurrentRoute() async throws -> SystemCaptureStatus {
        trafficRevision = UUID()
        await pauseHeartbeat()
        guard !busy else { throw SystemCaptureError.busy }
        guard let credential, let generation = cached.generationID, let original = evidence,
              let applied = knownSnapshots[generation], applied.profileID == cached.profileID,
              original.leaseID == credential.leaseID else { throw SystemCaptureError.invalidReceipt }
        busy = true; defer { busy = false; if self.credential != nil { startHeartbeat() } }
        await settleTrafficRead(resetSampler: false)
        cached.phase = .verifying; cached.verifiedAt = nil
        let version = verificationVersion
        do {
            try Task.checkCancellation()
            if applied.action == .proxy {
                guard let proxyID = applied.proxyID else { throw SystemCaptureError.invalidReceipt }
                let reply = try await request(.verifyDefaultProxy(lease: credential))
                try Task.checkCancellation()
                guard verificationVersion == version, knownSnapshots[generation] == applied,
                      self.credential == credential, cached.generationID == generation,
                      let receipt = reply.proxyProbeReceipt,
                      validProxyProbe(receipt, reply: reply, credential: credential, generation: generation,
                                      protection: original.protectionID, proxyID: proxyID) else {
                    throw SystemCaptureError.invalidReceipt
                }
            }
            // A normal request may intentionally route DIRECT under a rule. It is independent
            // evidence, never a replacement for testing the exact frozen default proxy above.
            guard verificationVersion == version else { throw SystemCaptureError.invalidReceipt }
            let ordinary = try await (applied.action == .direct ? directVerifier : ordinaryVerifier)()
            try Task.checkCancellation()
            guard ordinary.latencyMilliseconds > 0 else { throw SystemCaptureError.verificationFailed }
            let reply = try await request(.status)
            guard let current = reply.status.captureEvidence,
                  validEvidence(current, status: reply.status, expectedGeneration: generation), sameBinding(original, current),
                  verificationVersion == version, knownSnapshots[generation] == applied,
                  self.credential == credential, cached.generationID == generation else {
                throw SystemCaptureError.invalidReceipt
            }
            evidence = current
            cached.phase = .verified; cached.dataPlaneAvailable = true; cached.verifiedAt = ordinary.verifiedAt
            return cached
        } catch {
            cached.phase = .readyUnverified; cached.verifiedAt = nil
            if error is CancellationError { throw error }
            throw SystemCaptureError.verificationFailed
        }
    }

    /// No connection, lease, adoption or core startup is performed for telemetry. An admitted read
    /// is bounded and joined even on cancellation: interrupting the owner socket could revoke its lease.
    public func trafficSnapshot() async throws -> RuntimeTrafficSnapshot {
        try Task.checkCancellation()
        guard !busy, trafficReadID == nil else { throw SystemCaptureError.busy }
        guard let connection, let credential, let serviceID, let generation = cached.generationID,
              let wire = lastWireStatus, wire.phase == .reserved, wire.leaseID == credential.leaseID,
              wire.generationID == generation, wire.operationInProgress == nil,
              case .armed(let protectionID, let protectionGeneration) = wire.protection,
              protectionGeneration == generation,
              wire.leaseExpiresAtMilliseconds.map({ $0 > Int64(Date().timeIntervalSince1970 * 1_000) }) == true else {
            throw SystemCaptureError.invalidReceipt
        }
        let id = UUID(), revision = trafficRevision, verification = verificationVersion, phase = cached.phase
        trafficReadID = id
        defer { if trafficReadID == id { trafficReadID = nil; trafficRequestTask = nil } }
        let request = SystemAccessRequest(serviceInstanceID: serviceID, command: .trafficSnapshot(lease: credential))
        let task = Task.detached { try await connection.exchange(request) }
        trafficRequestTask = task
        let reply = try await task.value
        try Task.checkCancellation()
        guard !busy, trafficReadID == id, trafficRevision == revision, verificationVersion == verification, cached.phase == phase,
              self.credential == credential, self.serviceID == serviceID, cached.generationID == generation,
              reply.id == request.id, reply.protocolVersion == SystemAccessLimits.protocolVersion,
              reply.status.serviceInstanceID == serviceID, reply.status.leaseID == credential.leaseID,
              reply.status.generationID == generation, reply.status.phase == .reserved,
              reply.status.operationInProgress == nil,
              reply.status.leaseExpiresAtMilliseconds.map({ $0 > Int64(Date().timeIntervalSince1970 * 1_000) }) == true,
              case .armed(let observedProtection, let observedGeneration) = reply.status.protection,
              observedProtection == protectionID, observedGeneration == generation else {
            throw SystemCaptureError.invalidReceipt
        }
        if let error = reply.error { throw error }
        // Telemetry is NOT capture evidence. Its reply may deliberately omit captureEvidence and
        // dataPlaneAvailable; it never upgrades or downgrades cached connectivity/protection proof.
        guard let sample = reply.trafficSnapshot,
              sample.requestID == request.id, sample.serviceInstanceID == serviceID,
              sample.leaseID == credential.leaseID, sample.generationID == generation,
              sample.protectionID == protectionID,
              sample.connections.count <= SystemTrafficLimits.maximumConnections,
              sample.totalConnectionCount >= UInt64(sample.connections.count),
              sample.isTruncated == (sample.totalConnectionCount > UInt64(sample.connections.count)) else {
            throw SystemCaptureError.invalidReceipt
        }
        let now = Int64(Date().timeIntervalSince1970 * 1_000)
        guard sample.sampledAtMilliseconds >= now - SystemTrafficLimits.maximumSampleAgeMilliseconds,
              sample.sampledAtMilliseconds <= now + SystemTrafficLimits.maximumFutureSkewMilliseconds else {
            throw SystemCaptureError.invalidReceipt
        }
        if let previous = lastTrafficSample, previous.generation == generation,
           sample.sampledAtMilliseconds <= previous.milliseconds { throw SystemCaptureError.invalidReceipt }
        lastTrafficSample = (generation, sample.sampledAtMilliseconds)
        return trafficSampler.sample(uploadTotal: sample.uploadTotal, downloadTotal: sample.downloadTotal,
            connections: sample.connections.map {
                RuntimeConnection(id: $0.id, host: $0.host, destination: $0.destination, port: $0.port,
                                  process: $0.process, rule: $0.rule, chain: $0.chain, upload: $0.upload, download: $0.download)
            }, generationID: generation, at: trafficSampleClock(),
            date: Date(timeIntervalSince1970: Double(sample.sampledAtMilliseconds) / 1_000),
            reportedUploadRate: sample.upBytesPerSecond, reportedDownloadRate: sample.downBytesPerSecond,
            totalConnectionCount: sample.totalConnectionCount, connectionListTruncated: sample.isTruncated)
    }

    private func settleTrafficRead(resetSampler: Bool = true) async {
        let read = trafficRequestTask
        _ = try? await read?.value
        trafficReadID = nil; trafficRequestTask = nil
        if resetSampler { trafficSampler.reset(); lastTrafficSample = nil }
    }

    public func invalidateVerification(expectedGeneration: UUID) {
        guard cached.generationID == expectedGeneration else { return }
        verificationVersion = UUID()
        cached.verifiedAt = nil
        if cached.phase == .verified { cached.phase = .readyUnverified }
    }

    public func snapshot() async throws -> SystemCaptureSnapshot {
        await pauseHeartbeat()
        defer { if self.credential != nil { startHeartbeat() } }
        guard !busy, let serviceID, let credential, let generation = cached.generationID,
              let profileID = cached.profileID, knownSnapshots[generation]?.profileID == profileID else { throw SystemCaptureError.invalidReceipt }
        return SystemCaptureSnapshot(serviceInstanceID: serviceID, leaseID: credential.leaseID, generationID: generation, profileID: profileID)
    }

    /// A frozen root generation is restored without sending current credentials again. Old Internet
    /// proof is NEVER restored with it, even when the backend confirms every owned local receipt.
    public func restore(_ snapshot: SystemCaptureSnapshot) async throws -> SystemCaptureStatus {
        trafficRevision = UUID()
        await pauseHeartbeat()
        guard !busy else { throw SystemCaptureError.busy }
        guard let credential, snapshot.serviceInstanceID == serviceID, snapshot.leaseID == credential.leaseID,
              let applied = knownSnapshots[snapshot.generationID], applied.profileID == snapshot.profileID else { throw SystemCaptureError.invalidReceipt }
        busy = true; defer { busy = false; if self.credential != nil { startHeartbeat() } }
        await settleTrafficRead()
        cached.phase = .applyingPolicy; cached.verifiedAt = nil
        let reply = try await request(.restoreGeneration(lease: credential, generationID: snapshot.generationID))
        cached.phase = .readyUnverified
        guard let receipt = reply.appliedReceipt, receipt.requestID == reply.id,
              validEvidence(receipt, status: reply.status, expectedGeneration: snapshot.generationID),
              let current = reply.status.captureEvidence, sameBinding(receipt, current) else {
            cached.dataPlaneAvailable = false; throw SystemCaptureError.invalidReceipt
        }
        evidence = receipt; cached.profileID = snapshot.profileID; cached.dataPlaneAvailable = true
        return cached
    }

    /// Explicit stop/quit relinquishes only this management lease. It never exports administrator
    /// rights, issues unlockNetwork, or infers restoration from an absent socket/process.
    public func disconnectKeepingProtection() async throws -> SystemCaptureStatus {
        trafficRevision = UUID()
        await pauseHeartbeat()
        guard !busy else { throw SystemCaptureError.busy }
        busy = true; defer { busy = false; if self.credential != nil { startHeartbeat() } }
        await settleTrafficRead()
        await pauseHeartbeat()
        do {
            if let credential {
                let reply = try await request(.disconnectKeepingProtection(credential))
                guard reply.status.leaseID == nil, reply.status.operationInProgress == nil else {
                    throw SystemCaptureError.cleanupUnconfirmed
                }
                self.credential = nil
            } else if connection != nil {
                let reply = try await request(.status)
                guard reply.status.leaseID == nil else { throw SystemCaptureError.cleanupUnconfirmed }
            }
            cached.leaseID = nil; cached.verifiedAt = nil; cached.dataPlaneAvailable = false
            cached.phase = cached.protectionArmed ? .protectedDisconnected : .idle
            evidence = nil
            await connection?.close(); connection = nil
            return cached
        } catch {
            cached.phase = .failed; cached.verifiedAt = nil; cached.dataPlaneAvailable = false
            throw SystemCaptureError.cleanupUnconfirmed
        }
    }

    /// The caller must obtain the dedicated right through an explicit user action and retain its
    /// AuthorizationRef until this response. Registration, root UID, or a lease alone cannot unlock.
    public func unlockNetwork(authorization: SystemAdministratorAuthorization) async throws -> SystemCaptureStatus {
        trafficRevision = UUID()
        await pauseHeartbeat()
        guard !busy else { throw SystemCaptureError.busy }
        busy = true; defer { busy = false; if self.credential != nil { startHeartbeat() } }
        await settleTrafficRead()
        try await ensureLease()
        guard let credential else { throw SystemCaptureError.leaseLost }
        cached.phase = .unlocking; cached.verifiedAt = nil
        let reply = try await request(.unlockNetwork(lease: credential), authorization: authorization)
        guard reply.status.protection == .unarmed, reply.status.generationID == nil,
              !reply.status.dataPlaneAvailable, reply.status.operationInProgress == nil else {
            cached.phase = .failed; throw SystemCaptureError.cleanupUnconfirmed
        }
        await pauseHeartbeat()
        self.credential = nil; evidence = nil; knownSnapshots.removeAll()
        cached = SystemCaptureStatus(phase: .idle, serviceInstanceID: reply.status.serviceInstanceID)
        await connection?.close(); connection = nil
        return cached
    }

    private func ensureLease() async throws {
        if credential != nil { return }
        cached.phase = .acquiringLease
        let status = try await request(.status, initial: serviceID == nil).status
        guard status.phase != .recoveryRequired, status.leaseID == nil else { throw SystemCaptureError.leaseLost }
        let required: Set<SystemOperationKind> = [.applyPolicy, .restoreGeneration, .disconnectKeepingProtection, .unlockNetwork]
        guard required.isSubset(of: Set(status.supportedOperations)) else { throw SystemCaptureError.unsupportedService }
        let reply: SystemAccessResponse
        if case .armed(let protectionID, _) = status.protection {
            reply = try await request(.adoptProtection(protectionID: protectionID, durationSeconds: 60))
        } else {
            reply = try await request(.acquireManagement(SystemManagementLeaseAcquisition(mode: .tun, durationSeconds: 60)))
        }
        guard let supplied = reply.credential, reply.status.leaseID == supplied.leaseID, reply.status.phase == .reserved else {
            throw SystemCaptureError.leaseLost
        }
        credential = supplied; cached.leaseID = supplied.leaseID
        startHeartbeat()
    }

    private func pauseHeartbeat() async {
        heartbeatStopRequested = true
        let heartbeat = heartbeatTask
        heartbeatTask = nil
        // Let an admitted heartbeat finish; cancel only its idle sleep. Never interrupt a request
        // merely because the user requested stop, and join it before a lifecycle mutation.
        if !heartbeatInFlight { heartbeat?.cancel() }
        await heartbeat?.value
    }

    private func startHeartbeat() {
        guard heartbeatTask == nil else { return }
        heartbeatStopRequested = false
        let interval = heartbeatInterval
        heartbeatTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: interval) } catch { return }
                guard let self else { return }
                if !(await self.heartbeatOnce()) { return }
            }
        }
    }

    private func heartbeatOnce() async -> Bool {
        guard !heartbeatStopRequested else { return false }
        guard !busy else { return true }
        guard let credential else { return false }
        busy = true; heartbeatInFlight = true
        defer { busy = false; heartbeatInFlight = false }
        do {
            let reply = try await request(.heartbeat(credential))
            guard reply.status.leaseID == credential.leaseID, reply.status.phase == .reserved else { throw SystemCaptureError.leaseLost }
            if let generation = cached.generationID, let current = reply.status.captureEvidence,
               let previous = evidence, validEvidence(current, status: reply.status, expectedGeneration: generation), sameBinding(previous, current) {
                evidence = current
            } else if cached.phase == .verified {
                cached.phase = .readyUnverified; cached.dataPlaneAvailable = false; cached.verifiedAt = nil
            }
            return !heartbeatStopRequested
        } catch {
            await connection?.close(); connection = nil
            self.credential = nil; serviceID = nil; cached.leaseID = nil; evidence = nil
            statusRefreshNeeded = true
            cached.phase = .failed; cached.dataPlaneAvailable = false; cached.verifiedAt = nil
            return false
        }
    }

    private func request(_ command: SystemAccessCommand, initial: Bool = false,
                         authorization: SystemAdministratorAuthorization? = nil) async throws -> SystemAccessResponse {
        if connection == nil { connection = try await connector() }
        guard let connection else { throw SystemCaptureError.setupRequired }
        let request = SystemAccessRequest(serviceInstanceID: initial ? nil : serviceID, command: command, administratorAuthorization: authorization)
        // Every admitted request is joined to its bounded reply. A read is nonmutating, but
        // interrupting this persistent owner socket would still revoke its management lease.
        let response = try await Task.detached { try await connection.exchange(request) }.value
        guard response.id == request.id, response.protocolVersion == SystemAccessLimits.protocolVersion,
              initial || response.status.serviceInstanceID == serviceID else { throw SystemCaptureError.serverRejected }
        if initial { serviceID = response.status.serviceInstanceID }
        switch command {
        case .verifyDefaultProxy, .trafficSnapshot:
            if let error = response.error { throw error }
            return response // Read metadata is not a capture-health or protection-state update.
        default: break
        }
        lastWireStatus = response.status
        cached.serviceInstanceID = response.status.serviceInstanceID
        cached.leaseID = response.status.leaseID
        cached.generationID = response.status.generationID
        cached.protectionArmed = response.status.protection != .unarmed
        if response.status.phase == .recoveryRequired { cached.dataPlaneAvailable = false; cached.verifiedAt = nil }
        if let error = response.error { throw error }
        return response
    }

    private func validProxyProbe(_ value: SystemProxyProbeReceipt, reply: SystemAccessResponse,
                                 credential: SystemLeaseCredential, generation: UUID, protection: UUID, proxyID: UUID) -> Bool {
        let status = reply.status
        guard status.serviceInstanceID == serviceID, status.phase == .reserved, status.leaseID == credential.leaseID,
              status.generationID == generation, status.operationInProgress == nil,
              status.leaseExpiresAtMilliseconds.map({ $0 > Int64(Date().timeIntervalSince1970 * 1_000) }) == true,
              case .armed(let protectionID, let protectedGeneration) = status.protection,
              protectionID == protection, protectedGeneration == generation,
              value.requestID == reply.id, value.serviceInstanceID == serviceID, value.leaseID == credential.leaseID,
              value.generationID == generation, value.protectionID == protection, value.proxyID == proxyID,
              (0...SystemProxyProbeLimits.maximumLatencyMilliseconds).contains(value.latencyMilliseconds) else { return false }
        let now = Int64(Date().timeIntervalSince1970 * 1_000)
        return value.checkedAtMilliseconds >= now - SystemProxyProbeLimits.maximumReceiptAgeMilliseconds &&
            value.checkedAtMilliseconds <= now + SystemProxyProbeLimits.maximumFutureSkewMilliseconds
    }

    private func validEvidence(_ value: SystemCaptureEvidence, status: SystemAccessStatus, expectedGeneration: UUID) -> Bool {
        guard let credential, status.captureHealth == .verified, status.dataPlaneAvailable,
              status.phase == .reserved, status.operationInProgress == nil,
              status.serviceInstanceID == serviceID, status.leaseID == credential.leaseID,
              status.generationID == expectedGeneration, value.serviceInstanceID == serviceID,
              value.leaseID == credential.leaseID, value.generationID == expectedGeneration,
              value.generationDigest.count == 32,
              case .armed(let protectionID, let protectionGeneration) = status.protection,
              protectionID == value.protectionID, protectionGeneration == expectedGeneration,
              value.ownedTunInterface.hasPrefix("utun"), (5...16).contains(value.ownedTunInterface.utf8.count),
              value.ownedTunInterface.dropFirst(4).utf8.allSatisfy({ (48...57).contains($0) }) else { return false }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        return value.observedAtMilliseconds >= now - 5_000 && value.observedAtMilliseconds <= now + 1_000
    }

    private func sameBinding(_ lhs: SystemCaptureEvidence, _ rhs: SystemCaptureEvidence) -> Bool {
        lhs.operationID == rhs.operationID && lhs.requestID == rhs.requestID && lhs.serviceInstanceID == rhs.serviceInstanceID &&
        lhs.leaseID == rhs.leaseID && lhs.generationID == rhs.generationID && lhs.generationDigest == rhs.generationDigest &&
        lhs.protectionID == rhs.protectionID && lhs.ownedTunInterface == rhs.ownedTunInterface &&
        lhs.firewallReceiptID == rhs.firewallReceiptID && lhs.dnsReceiptID == rhs.dnsReceiptID && lhs.routeReceiptID == rhs.routeReceiptID
    }
}
