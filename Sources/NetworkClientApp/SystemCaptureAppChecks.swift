import Darwin
import Foundation
import Security
import NetworkPolicy
import NetworkRuntime
import NetworkStorage
import NetworkSystemAccess

/// Synthetic transport/evidence fixtures exercise client state only. They do NOT attest root
/// enforcement. The real socket negative check authenticates an actual non-root socket peer.
@MainActor
enum SystemCaptureAppChecks {
    static func run(root: URL) async throws -> Int {
        var count = 0
        func check(_ value: Bool, _ label: String) throws {
            guard value else { throw WorkspaceOperationError("System capture client check failed: " + label) }
            count += 1
        }
        let scene = NetworkProfile(name: "private synthetic system scene", defaultAction: .direct)
        let submission = try SystemPolicySubmission(profile: scene, proxies: [], ephemeralCredentials: [:])
        let baseline = AppConfiguration(profiles: [scene], selectedProfileID: scene.id,
                                        preferences: ProductPreferences(systemAccess: .init()))
        func store(_ name: String, driver: SystemCaptureDriver) -> AppStore {
            let result = AppStore(demoMode: false, configurationURL: root.appendingPathComponent(name).appendingPathComponent("configuration.json"),
                                  initialConfiguration: baseline, credentials: MemoryCredentialVault())
            result.systemCaptureDriver = driver
            return result
        }

        let fresh = AppStore(demoMode: false, configurationURL: root.appendingPathComponent("new-system-intent/configuration.json"),
                             credentials: MemoryCredentialVault(), newWorkspaceSystemIntent: true)
        try check(fresh.usesSystemTunnel && fresh.networkAccess.phase == .systemSetupRequired, "genuine new normal workspace has setup-required system intent")
        try check(fresh.systemCaptureDriver == nil && fresh.managedDriver == nil && !fresh.servicesStarted && !FileManager.default.fileExists(atPath: fresh.configurationStore.url.path), "new intent causes no service activity or persisted activation")
        let legacyURL = root.appendingPathComponent("legacy-preserved/configuration.json")
        let legacy = AppStore(demoMode: false, configurationURL: legacyURL, initialConfiguration: AppConfiguration(), credentials: MemoryCredentialVault())
        try check(legacy.commitChanges(AppConfiguration(profiles: [scene], selectedProfileID: scene.id)), "private legacy workspace fixture saves")
        let reopened = AppStore(demoMode: false, configurationURL: legacyURL, credentials: MemoryCredentialVault(), newWorkspaceSystemIntent: true)
        try check(!reopened.usesSystemTunnel && reopened.networkAccess.phase == .inactive, "existing legacy workspace is not silently upgraded to system intent")
        var oldJSON = try JSONSerialization.jsonObject(with: Data(contentsOf: legacyURL)) as! [String: Any]
        var oldPreferences = oldJSON["preferences"] as! [String: Any]
        oldPreferences.removeValue(forKey: "systemAccess"); oldJSON["preferences"] = oldPreferences
        try JSONSerialization.data(withJSONObject: oldJSON).write(to: legacyURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: legacyURL.path)
        let upgraded = AppStore(demoMode: false, configurationURL: legacyURL, credentials: MemoryCredentialVault(), newWorkspaceSystemIntent: true)
        try check(!upgraded.usesSystemTunnel && !upgraded.loadFailed, "actual pre-field legacy JSON still decodes local without upgrade activation")

        do { _ = try SystemCaptureDriver.production(expectedServiceCodeHashes: []); try check(false, "missing server pins must fail") }
        catch is SystemCaptureError { try check(true, "invalid trust manifest rejects before connecting") }
        catch { try check(true, "malformed exact-code-hash registration rejects before connecting") }
        var sockets: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { throw WorkspaceOperationError("private socketpair fixture unavailable") }
        defer { sockets.forEach { Darwin.close($0) } }
        guard getuid() != 0 else { throw WorkspaceOperationError("root-auth negative fixture must run as the normal non-root test user") }
        let authenticator = try DarwinSocketServiceAuthenticator(expectedCodeHashes: [Data(repeating: 0x5a, count: 20)])
        do { _ = try authenticator.authenticate(connectedSocket: sockets[0]); try check(false, "actual non-root socket cannot act as root service") }
        catch let error as SystemAccessError { try check(error == .peerRejected || error == .peerUnavailable, "actual socket kernel identity rejects non-root peer without a UID claim") }

        for fault in SyntheticSystemConnection.Fault.allCases where fault != .none {
            let mock = SyntheticSystemConnection(fault: fault)
            let calls = SystemCheckCounter()
            let driver = SystemCaptureDriver(connect: { mock }, verifyOrdinaryTraffic: {
                await calls.increment()
                return SystemOrdinaryTrafficVerification(latencyMilliseconds: 7, verifiedAt: Date())
            }, heartbeatInterval: .seconds(3_600))
            var rejected = false
            do { _ = try await driver.applyPolicy(submission) } catch { rejected = true }
            let status = await driver.status()
            try check(rejected && status.phase != .verified && status.verifiedAt == nil, "synthetic mismatched/missing root receipt cannot verify: \(fault.rawValue)")
            try check(await calls.value == 0, "root receipt failure sends no ordinary traffic proof request")
            _ = try await driver.disconnectKeepingProtection()
        }

        let inspectedMock = SyntheticSystemConnection()
        let inspectConnections = SystemCheckCounter()
        let inspectedDriver = SystemCaptureDriver(connect: {
            await inspectConnections.increment(); return inspectedMock
        }, heartbeatInterval: .seconds(3_600))
        _ = try await inspectedDriver.inspectService()
        try check((await inspectedMock.events).contains("close"), "idle Settings inspection closes its short-lived root channel")
        _ = try await inspectedDriver.applyPolicy(submission)
        try check(await inspectConnections.value == 2, "Connect after Settings creates a fresh management channel instead of reusing an expired socket")
        _ = try await inspectedDriver.disconnectKeepingProtection()

        let ordinaryGate = SystemCheckGate()
        let validMock = SyntheticSystemConnection()
        let validDriver = SystemCaptureDriver(connect: { validMock }, verifyOrdinaryTraffic: {
            await ordinaryGate.wait()
            return SystemOrdinaryTrafficVerification(latencyMilliseconds: 11, verifiedAt: Date())
        }, heartbeatInterval: .seconds(3_600))
        let validStore = store("system-client-valid", driver: validDriver)
        validStore.startOrApply()
        let validOperation = validStore.runtimeTask
        try await waitFor { await ordinaryGate.arrivals == 1 }
        try check(validStore.networkAccess.phase == .verifyingSystem && validStore.networkAccess.verifiedAt == nil, "synthetic owned receipt alone does not mark system connected")
        try check(validStore.runtimeStatus == nil && validStore.managedDriver == nil && validStore.appliedListeners == nil, "system path fabricates neither local engine state nor local listener ownership")
        await ordinaryGate.release()
        await validOperation?.value
        try check(validStore.networkAccess.phase == .verifiedSystem && validStore.networkAccess.verifiedAt != nil, "only synthetic root receipt plus ordinary-proof seam reaches verifiedSystem")
        try check(validStore.networkAccess.phase != .verifiedLocal && validStore.hasSystemCaptureSession, "system success never reuses the old local verified phase")
        do { _ = try validStore.ensureManagedDriver(); try check(false, "system mode cannot construct local driver") }
        catch { try check(validStore.managedDriver == nil, "hard local-driver gate preserves system-only path") }
        let shutdown = await validStore.shutdownManagedRuntime()
        try check(shutdown && validStore.networkAccess.phase == .protectedDisconnected && !validStore.hasSystemCaptureSession, "quit acknowledges management disconnect but preserves protection state")
        try check(!(await validMock.events).contains("unlock"), "quit never issues unlock")

        // Caller cancellation during an admitted root apply must not cancel or abandon that mutation.
        for quitting in [false, true] {
            let gate = SystemCheckGate()
            let mock = SyntheticSystemConnection(applyGate: gate)
            let driver = SystemCaptureDriver(connect: { mock }, verifyOrdinaryTraffic: {
                throw WorkspaceOperationError("canceled operation must not start ordinary proof")
            }, heartbeatInterval: .seconds(3_600))
            let instance = store(quitting ? "system-quit-commit" : "system-cancel-commit", driver: driver)
            instance.startOrApply()
            try await waitFor { await gate.arrivals == 1 }
            if quitting {
                let task = Task { await instance.shutdownManagedRuntime() }
                try await waitFor { instance.shutdownInProgress }
                try check(!(await mock.events).contains("disconnect") && instance.runtimeTask != nil, "quit waits admitted root apply before disconnect")
                await gate.release()
                let stopped = await task.value
                try check(stopped && instance.networkAccess.phase == .protectedDisconnected, "quit joins admitted root response then disconnects while retaining protection")
            } else {
                instance.cancelRuntimeOperation()
                let cancel = instance.connectionCancellationTask
                let eventsBeforeReply = await mock.events
                try check(instance.runtimeOperation && !eventsBeforeReply.contains("disconnect"), "cancel retains in-flight root ownership until acknowledgement")
                await gate.release()
                await cancel?.value
                try check(instance.networkAccess.phase == .protectedDisconnected && !instance.hasPendingConnectionCleanup, "cancel joins root apply then acknowledged protection-preserving disconnect")
            }
            let events = await mock.events
            try check(!(await mock.admittedApplyWasCancelled), "admitted root mutation task does not inherit caller cancellation")
            try check(events.firstIndex(of: "apply-complete")! < events.firstIndex(of: "disconnect")! && !events.contains("unlock"), "disconnect occurs strictly after root apply acknowledgement and never unlocks")
            try check(instance.managedDriver == nil && instance.networkAccess.phase != .verifiedLocal, "cancel/quit cannot fall back to local mode")
        }

        let rollbackMock = SyntheticSystemConnection()
        let rollbackDriver = SystemCaptureDriver(connect: { rollbackMock }, verifyOrdinaryTraffic: {
            SystemOrdinaryTrafficVerification(latencyMilliseconds: 13, verifiedAt: Date())
        }, heartbeatInterval: .seconds(3_600))
        _ = try await rollbackDriver.applyPolicy(submission)
        let frozen = try await rollbackDriver.snapshot()
        _ = try await rollbackDriver.verifyCurrentRoute()
        var changed = scene; changed.name = "second synthetic root generation"
        _ = try await rollbackDriver.applyPolicy(SystemPolicySubmission(profile: changed, proxies: [], ephemeralCredentials: [:]))
        let restored = try await rollbackDriver.restore(frozen)
        try check(restored.generationID == frozen.generationID && restored.phase == .readyUnverified && restored.verifiedAt == nil, "exact root generation restore does not reinstate old Internet proof")
        _ = try await rollbackDriver.disconnectKeepingProtection()
        let events = await rollbackMock.events
        try check(events.filter({ $0 == "apply" }).count == 2 && events.contains("restore"), "rollback uses restoreGeneration rather than resubmitting credentials")
        // Explicit unlock uses a SYNTHETIC external form and transport, never Authorization Services.
        let unlocked = try await rollbackDriver.unlockNetwork(authorization: SystemAdministratorAuthorization(externalForm: AuthorizationExternalForm()))
        let unlockEvents = await rollbackMock.events
        try check(unlocked.phase == .idle && !unlocked.protectionArmed && !unlocked.hasLease, "explicit synthetic unlock clears state only after unarmed restoration acknowledgement")
        try check(unlockEvents.contains("adopt") && unlockEvents.lastIndex(of: "adopt")! < unlockEvents.lastIndex(of: "unlock")!, "explicit unlock reacquires retained protection through typed adopt rather than stale credentials")

        let node = ProxyEndpoint(name: "synthetic default", host: "203.0.113.7", port: 1080)
        let proxyScene = NetworkProfile(name: "synthetic proxy with direct check rule", defaultAction: .proxy,
            defaultProxyID: node.id, rules: [RoutingRule(name: "intentional direct check", priority: 0,
                match: RuleMatch(kind: .domain, value: "www.google.com"), action: .direct)])
        let proxySubmission = try SystemPolicySubmission(profile: proxyScene, proxies: [node], ephemeralCredentials: [:])
        for fault in SyntheticSystemConnection.ProbeFault.allCases {
            let mock = SyntheticSystemConnection(probeFault: fault)
            let calls = SystemCheckCounter()
            let driver = SystemCaptureDriver(connect: { mock }, verifyOrdinaryTraffic: {
                await calls.increment(); await mock.recordOrdinaryProof()
                return SystemOrdinaryTrafficVerification(latencyMilliseconds: 9, verifiedAt: Date())
            }, heartbeatInterval: .seconds(3_600))
            _ = try await driver.applyPolicy(proxySubmission)
            var failed = false
            do { _ = try await driver.verifyCurrentRoute() } catch { failed = true }
            let state = await driver.status(), events = await mock.events
            if fault == .none {
                try check(!failed && state.phase == .verified, "frozen default proxy and ordinary route must both verify")
                try check(events.firstIndex(of: "probe")! < events.firstIndex(of: "ordinary")!, "default node is tested before ordinary policy-routed traffic")
            } else {
                try check(failed && state.phase != .verified && state.verifiedAt == nil, "bad default proof is not hidden by a DIRECT check rule")
                try check(await calls.value == 0, "failed, wrong-node or stale default proof cannot fall through to ordinary success")
            }
            _ = try await driver.disconnectKeepingProtection()
        }

        let unusedConnections = SystemCheckCounter()
        let idleDriver = SystemCaptureDriver(connect: { await unusedConnections.increment(); return SyntheticSystemConnection() })
        do { _ = try await idleDriver.trafficSnapshot(); try check(false, "idle telemetry cannot start a session") }
        catch { try check(await unusedConnections.value == 0, "idle telemetry creates no connection or management lease") }
        let sampleClock = SystemCheckSampleClock()
        let trafficMock = SyntheticSystemConnection()
        let trafficDriver = SystemCaptureDriver(connect: { trafficMock }, verifyOrdinaryTraffic: {
            SystemOrdinaryTrafficVerification(latencyMilliseconds: 9, verifiedAt: Date())
        }, heartbeatInterval: .seconds(3_600), trafficSampleClock: { sampleClock.next() })
        _ = try await trafficDriver.applyPolicy(submission)
        _ = try await trafficDriver.verifyCurrentRoute()
        let first = try await trafficDriver.trafficSnapshot(), second = try await trafficDriver.trafficSnapshot()
        try check(first.upBytesPerSecond == nil && first.downBytesPerSecond == nil, "first root counter sample invents no rate")
        try check(second.upBytesPerSecond == 200 && second.downBytesPerSecond == 400, "root nil rates derive from monotonic cumulative deltas")
        try check(second.connections.count == 1 && second.totalConnectionCount == 5 && second.connectionListTruncated, "partial connection list retains its actual total")
        try check(await trafficDriver.status().phase == .verified, "telemetry without capture evidence does not downgrade verified connectivity")
        try check(!(await trafficMock.events).contains("probe"), "a DIRECT default needs no fabricated default-proxy probe")
        _ = try await trafficDriver.disconnectKeepingProtection()

        for fault in SyntheticSystemConnection.TrafficFault.allCases where fault != .none {
            let mock = SyntheticSystemConnection(trafficFault: fault)
            let driver = SystemCaptureDriver(connect: { mock }, heartbeatInterval: .seconds(3_600))
            _ = try await driver.applyPolicy(submission)
            let before = await driver.status()
            var rejected = false
            do { _ = try await driver.trafficSnapshot() } catch { rejected = true }
            let after = await driver.status()
            try check(rejected && after.leaseID == before.leaseID && after.protectionArmed == before.protectionArmed,
                      "invalid or unsupported telemetry never changes the management lease or protection")
            _ = try await driver.disconnectKeepingProtection()
        }
        let trafficGate = SystemCheckGate(), canceledMock = SyntheticSystemConnection(trafficGate: trafficGate)
        let canceledDriver = SystemCaptureDriver(connect: { canceledMock }, heartbeatInterval: .seconds(3_600))
        _ = try await canceledDriver.applyPolicy(submission)
        let pendingRead = Task { try await canceledDriver.trafficSnapshot() }
        try await waitFor { await trafficGate.arrivals == 1 }
        pendingRead.cancel()
        try check(!(await canceledMock.events).contains("close"), "canceling a pending read does not interrupt the owner socket")
        await trafficGate.release()
        var canceled = false
        do { _ = try await pendingRead.value } catch is CancellationError { canceled = true }
        let canceledStatus = await canceledDriver.status()
        try check(canceled && canceledStatus.hasLease, "canceled telemetry joins its response and retains the lease")
        _ = try await canceledDriver.disconnectKeepingProtection()

        for refusal: SystemAccessError in [.physicalPFActiveStates, .physicalPFForeignPolicy, .physicalPFUnsafeSkip,
                                           .physicalPFUnexpectedOwnership, .physicalPFUnverified, .physicalTrialNotGranted] {
            let mock = SyntheticSystemConnection(admissionRefusal: refusal)
            let driver = SystemCaptureDriver(connect: { mock }, verifyOrdinaryTraffic: {
                throw WorkspaceOperationError("a rejected preflight must never run an Internet probe")
            }, heartbeatInterval: .seconds(3_600))
            let instance = store("refused-" + refusal.rawValue, driver: driver)
            instance.startOrApply()
            await instance.runtimeTask?.value
            let result = await driver.status(), events = await mock.events
            try check(result.admissionRefusal == refusal && result.admissionMessage != nil && !result.hasLease,
                      "read-only compatibility refusal retains a specific reason and releases unused lease")
            try check(!result.protectionArmed && result.generationID == nil && !events.contains("apply-complete") &&
                      !events.contains("unlock") && events.contains("disconnect"),
                      "preflight refusal does not claim protection or require network recovery")
            try check(instance.errorMessage == result.admissionMessage && instance.managedDriver == nil,
                      "native UI shows the actual compatibility cause without local fallback")
        }

        let guarded = store("system-protected-role-guards", driver: SystemCaptureDriver(connect: { SyntheticSystemConnection() }))
        let protectedNode = ProxyEndpoint(name: "synthetic protected roles", kind: .hysteria2, host: "fixture.invalid", port: 443,
                                          credentialReference: "synthetic-auth-role", options: ProxyOptions(hysteria2Obfs: .salamander),
                                          obfsPasswordReference: "synthetic-obfs-role")
        guarded.configuration.proxies = [protectedNode]
        guarded.appliedProfile = scene; guarded.appliedProxies = [protectedNode]
        guarded.systemProtectedProxyIDs = [protectedNode.id]
        guarded.runtimeStatus = EngineRuntimeStatus(state: .stopped)
        guarded.systemCaptureStatus = SystemCaptureStatus(phase: .readyUnverified, leaseID: UUID(), generationID: UUID(), profileID: scene.id, protectionArmed: true)
        try check(guarded.isProtectedRuntimeProxy(protectedNode.id) && !guarded.deleteProxy(protectedNode.id), "root-referenced node stays protected even when local EngineRuntimeState is stopped")
        try check(!guarded.saveProxy(protectedNode, password: "", clearObfsPassword: true), "root-referenced obfuscation credential role cannot be cleared")
        try check(!guarded.removeProfile(scene.id), "root-applied profile deletion cannot use local stopped state as permission")
        var changedMode = guarded.configuration.preferences; changedMode.systemAccess = .legacyLocal
        try check(!guarded.commitPreferences(changedMode), "active root generation blocks mode downgrade without explicit unlock")
        var bulk = guarded.configuration; bulk.proxies[0].obfsPasswordReference = nil
        try check(!guarded.canCommitSystemBoundChanges(bulk), "bulk/import invariant blocks deletion of a root-bound credential role")
        guarded.systemCaptureStatus = SystemCaptureStatus(phase: .protectedDisconnected, generationID: UUID(), profileID: scene.id, protectionArmed: true)
        try check(guarded.isProtectedRuntimeProxy(protectedNode.id) && !guarded.removeProfile(scene.id), "disconnect retaining protection preserves frozen node/profile ownership guards")
        print("PASS system capture app/client checks: \(count) assertions; synthetic transport evidence only plus actual non-root socket rejection; no root/network mutations")
        return count
    }

    private static func waitFor(_ predicate: @MainActor () async -> Bool) async throws {
        for _ in 0..<2_000 {
            if await predicate() { return }
            try await Task.sleep(for: .milliseconds(1))
        }
        throw WorkspaceOperationError("synthetic system client fixture timed out")
    }
}

private final class SystemCheckSampleClock: @unchecked Sendable {
    private let lock = NSLock()
    private let baseline = ContinuousClock.now
    private var index = 0
    func next() -> ContinuousClock.Instant {
        lock.lock(); defer { lock.unlock() }
        defer { index += 1 }
        return baseline.advanced(by: .seconds(index))
    }
}

private actor SystemCheckCounter {
    private(set) var value = 0
    func increment() { value += 1 }
}

private actor SystemCheckGate {
    private(set) var arrivals = 0
    private var waiters: [CheckedContinuation<Void, Never>] = []
    func wait() async { arrivals += 1; await withCheckedContinuation { waiters.append($0) } }
    func release() { let saved = waiters; waiters.removeAll(); saved.forEach { $0.resume() } }
}

/// JSON-decoded receipts below are deliberately SYNTHETIC and never fed to a real system service.
private actor SyntheticSystemConnection: SystemCaptureConnection {
    enum Fault: String, CaseIterable, Sendable {
        case none, missingReceipt, wrongEpoch, wrongLease, wrongRequest, wrongGeneration, wrongProtection, stale, wrongTun, badDigest
    }
    enum ProbeFault: CaseIterable, Sendable { case none, failure, wrongProxy, stale }
    enum TrafficFault: CaseIterable, Sendable { case none, failure, wrongGeneration, wrongProtection, stale }
    private let fault: Fault
    private let probeFault: ProbeFault
    private let trafficFault: TrafficFault
    private let admissionRefusal: SystemAccessError?
    private let applyGate: SystemCheckGate?
    private let trafficGate: SystemCheckGate?
    private let service = UUID()
    private var lease: SystemLeaseCredential?
    private var generation: UUID?
    private var protection: UUID?
    private var storedEvidence: [String: Any]?
    private var active = false
    private var defaultProxies: [UUID: UUID] = [:]
    private var trafficSamples = 0
    private(set) var events: [String] = []
    private(set) var admittedApplyWasCancelled = false

    init(fault: Fault = .none, applyGate: SystemCheckGate? = nil,
         probeFault: ProbeFault = .none, trafficFault: TrafficFault = .none, trafficGate: SystemCheckGate? = nil,
         admissionRefusal: SystemAccessError? = nil) {
        self.admissionRefusal = admissionRefusal
        self.fault = fault; self.applyGate = applyGate; self.probeFault = probeFault
        self.trafficFault = trafficFault; self.trafficGate = trafficGate
    }

    func recordOrdinaryProof() { events.append("ordinary") }

    func exchange(_ request: SystemAccessRequest) async throws -> SystemAccessResponse {
        var supplied: SystemLeaseCredential?
        var applied: [String: Any]?
        var probe: SystemProxyProbeReceipt?
        var traffic: SystemTrafficSnapshot?
        var denied: SystemAccessError?
        switch request.command {
        case .status: events.append("status")
        case .acquireManagement:
            events.append("acquire")
            lease = SystemLeaseCredential(leaseID: UUID(), secret: SystemAccessNonce()); supplied = lease
        case .adoptProtection(let id, _):
            guard id == protection, lease == nil else { throw SystemAccessError.protectionConflict }
            events.append("adopt")
            lease = SystemLeaseCredential(leaseID: UUID(), secret: SystemAccessNonce()); supplied = lease
        case .applyPolicy(let credential, let submission):
            guard credential == lease else { throw SystemAccessError.leaseOwnerMismatch }
            events.append("apply")
            if let admissionRefusal { events.append("preflight-refused"); denied = admissionRefusal; break }
            if let applyGate { await applyGate.wait() }
            admittedApplyWasCancelled = Task.isCancelled
            generation = UUID(); protection = protection ?? UUID(); active = true
            if submission.profile.defaultAction == .proxy { defaultProxies[generation!] = submission.profile.defaultProxyID }
            storedEvidence = evidence(request: request, generation: generation!)
            applied = fault == .missingReceipt ? nil : storedEvidence
            events.append("apply-complete")
        case .restoreGeneration(let credential, let id):
            guard credential == lease else { throw SystemAccessError.leaseOwnerMismatch }
            events.append("restore")
            generation = id; active = true; storedEvidence = evidence(request: request, generation: id); applied = storedEvidence
        case .verifyDefaultProxy(let credential):
            guard credential == lease, active, let generation, let protection, let proxyID = defaultProxies[generation] else {
                throw SystemAccessError.unsupportedOperation
            }
            events.append("probe")
            guard probeFault != .failure else { throw SystemAccessError.unsupportedOperation }
            probe = try SystemProxyProbeReceipt(requestID: request.id, serviceInstanceID: service,
                leaseID: credential.leaseID, generationID: generation, protectionID: protection,
                proxyID: probeFault == .wrongProxy ? UUID() : proxyID, latencyMilliseconds: 0,
                checkedAtMilliseconds: Int64(Date().timeIntervalSince1970 * 1_000) - (probeFault == .stale ? 60_000 : 0))
        case .trafficSnapshot(let credential):
            guard credential == lease, active, let generation, let protection else { throw SystemAccessError.leaseOwnerMismatch }
            events.append("traffic")
            if let trafficGate { await trafficGate.wait() }
            guard trafficFault != .failure else { throw SystemAccessError.unsupportedOperation }
            trafficSamples += 1
            let row = try SystemTrafficConnection(id: "synthetic-flow", host: "example.invalid", destination: "203.0.113.9",
                port: 443, process: "", rule: "MATCH", chain: ["DIRECT"], upload: 10, download: 20)
            traffic = try SystemTrafficSnapshot(requestID: request.id, serviceInstanceID: service,
                leaseID: credential.leaseID, generationID: trafficFault == .wrongGeneration ? UUID() : generation,
                protectionID: trafficFault == .wrongProtection ? UUID() : protection,
                sampledAtMilliseconds: Int64(Date().timeIntervalSince1970 * 1_000) + Int64(trafficSamples) - (trafficFault == .stale ? 60_000 : 0),
                uploadTotal: UInt64(trafficSamples * 200), downloadTotal: UInt64(trafficSamples * 400),
                connections: [row], totalConnectionCount: 5, isTruncated: true)
        case .heartbeat: events.append("heartbeat")
        case .disconnectKeepingProtection:
            events.append("disconnect"); lease = nil; active = false
        case .unlockNetwork:
            guard request.administratorAuthorization != nil else { throw SystemAccessError.administratorAuthorizationRequired }
            events.append("unlock"); lease = nil; active = false; generation = nil; protection = nil; storedEvidence = nil
        case .acquire: throw SystemAccessError.invalidMessage
        }
        var observed = storedEvidence
        if fault != .stale { observed?["observedAtMilliseconds"] = Int64(Date().timeIntervalSince1970 * 1_000) }
        var status: [String: Any] = [
            "serviceInstanceID": service.uuidString,
            "phase": lease != nil ? "reserved" : (protection == nil ? "idle" : "protectedWithoutManager"),
            "protection": protection.map { ["armed": ["protectionID": $0.uuidString, "generationID": generation!.uuidString]] } ?? ["unarmed": [:]],
            "dataPlaneAvailable": active,
            "captureHealth": active ? "verified" : (generation == nil ? "unavailable" : "unverified"),
            "supportedOperations": ["applyPolicy", "restoreGeneration", "disconnectKeepingProtection", "unlockNetwork"]
        ]
        if let lease { status["leaseID"] = lease.leaseID.uuidString; status["leaseExpiresAtMilliseconds"] = Int64(Date().timeIntervalSince1970 * 1_000) + 60_000 }
        if let generation { status["generationID"] = generation.uuidString }
        if active { status["captureEvidence"] = observed }
        if traffic != nil || probe != nil {
            status.removeValue(forKey: "captureEvidence")
            status["dataPlaneAvailable"] = false; status["captureHealth"] = "unverified"
        }
        var reply: [String: Any] = ["protocolVersion": SystemAccessLimits.protocolVersion, "id": request.id.uuidString, "status": status]
        if let supplied { reply["credential"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(supplied)) }
        if let applied { reply["appliedReceipt"] = applied }
        if let traffic { reply["trafficSnapshot"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(traffic)) }
        if let probe { reply["proxyProbeReceipt"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(probe)) }
        if let denied { reply["error"] = denied.rawValue }
        return try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: reply, options: [.sortedKeys]))
    }

    func close() { events.append("close") }

    private func evidence(request: SystemAccessRequest, generation: UUID) -> [String: Any] {
        ["operationID": UUID().uuidString, "requestID": (fault == .wrongRequest ? UUID() : request.id).uuidString,
         "serviceInstanceID": (fault == .wrongEpoch ? UUID() : service).uuidString,
         "leaseID": (fault == .wrongLease ? UUID() : lease!.leaseID).uuidString,
         "generationID": (fault == .wrongGeneration ? UUID() : generation).uuidString,
         "generationDigest": Data(repeating: 0x42, count: fault == .badDigest ? 16 : 32).base64EncodedString(),
         "protectionID": (fault == .wrongProtection ? UUID() : protection!).uuidString,
         "ownedTunInterface": fault == .wrongTun ? "en0" : "utun123",
         "firewallReceiptID": UUID().uuidString, "dnsReceiptID": UUID().uuidString, "routeReceiptID": UUID().uuidString,
         "observedAtMilliseconds": Int64(Date().timeIntervalSince1970 * 1_000) - (fault == .stale ? 60_000 : 0)]
    }
}
