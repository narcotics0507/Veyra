import Foundation
import Darwin
#if !SYSTEM_TRAFFIC_INTERNAL_CHECKS
import NetworkSystemAccess
#endif

private enum ProxyProbeCheckFailure: Error { case failed(String) }
private struct ProxyProbeAssertions {
    var count = 0
    mutating func expect(_ condition: Bool, _ name: String) throws {
        guard condition else { throw ProxyProbeCheckFailure.failed(name) }; count += 1
    }
    mutating func rejects(_ expected: SystemAccessError = .invalidMessage, _ name: String, _ operation: () throws -> Void) throws {
        do { try operation() }
        catch let error as SystemAccessError where error == expected { count += 1; return }
        catch { throw ProxyProbeCheckFailure.failed(name + ": unexpected error \(error)") }
        throw ProxyProbeCheckFailure.failed(name + ": accepted")
    }
}

/// Offline/memory fixtures only. No controller endpoint, URLSession, root, Keychain or host-network calls.
enum ProxyProbeChecks {
    static func run() throws -> Int {
        guard geteuid() != 0 else { throw ProxyProbeCheckFailure.failed("unprivileged probe fixtures only") }
        var checks = ProxyProbeAssertions()
        let now = Int64(Date().timeIntervalSince1970 * 1_000)
        let requestID = UUID(), instance = UUID(), leaseID = UUID(), generationID = UUID(), protectionID = UUID(), proxyID = UUID()
        let credential = SystemLeaseCredential(leaseID: leaseID, secret: .init())
        let request = SystemAccessRequest(id: requestID, serviceInstanceID: instance, command: .verifyDefaultProxy(lease: credential))
        let requestBytes = try SystemAccessWireCodec.encodeRequest(request)
        try checks.expect(try SystemAccessWireCodec.decodeRequest(requestBytes) == request, "typed default-proxy request round trip")
        for key in ["url", "proxyID", "nodeID", "path", "method", "controller", "target", "skipped"] {
            var object = try JSONSerialization.jsonObject(with: requestBytes) as! [String: Any]
            var command = object["command"] as! [String: Any]
            var probe = command["verifyDefaultProxy"] as! [String: Any]
            probe[key] = "not accepted"; command["verifyDefaultProxy"] = probe; object["command"] = command
            try checks.rejects(.invalidMessage, "no caller-selected probe field: " + key) {
                _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: object))
            }
        }
        let status: [String: Any] = ["serviceInstanceID": instance.uuidString, "phase": "reserved", "leaseID": leaseID.uuidString,
            "generationID": generationID.uuidString, "leaseExpiresAtMilliseconds": now + 60_000,
            "protection": ["armed": ["protectionID": protectionID.uuidString, "generationID": generationID.uuidString]],
            "dataPlaneAvailable": false, "captureHealth": "unverified", "supportedOperations": []]
        let receipt = try SystemProxyProbeReceipt(requestID: requestID, serviceInstanceID: instance, leaseID: leaseID,
            generationID: generationID, protectionID: protectionID, proxyID: proxyID, latencyMilliseconds: 0, checkedAtMilliseconds: now)
        let payload = try JSONSerialization.jsonObject(with: JSONEncoder().encode(receipt)) as! [String: Any]
        let response: [String: Any] = ["protocolVersion": SystemAccessLimits.protocolVersion, "id": requestID.uuidString,
                                       "status": status, "proxyProbeReceipt": payload]
        let bytes = try JSONSerialization.data(withJSONObject: response, options: [.sortedKeys])
        let decoded = try SystemAccessWireCodec.decodeResponse(bytes)
        try checks.expect(decoded.proxyProbeReceipt == receipt && decoded.trafficSnapshot == nil, "typed receipt round trip and distinct response purpose")
        try checks.expect(!decoded.status.dataPlaneAvailable && decoded.status.captureEvidence == nil, "proxy probe never promotes capture proof")
        try checks.expect(try SystemAccessWireCodec.decodeResponse(SystemAccessWireCodec.encodeResponse(decoded)) == decoded, "proxy receipt strict codec round trip")
        func rejectResponse(_ object: [String: Any], _ name: String) throws {
            let data = try JSONSerialization.data(withJSONObject: object)
            try checks.rejects(.invalidMessage, name + " before decode") { _ = try SystemAccessWireCodec.decodeResponse(data) }
            if let unchecked = try? JSONDecoder().decode(SystemAccessResponse.self, from: data) {
                try checks.rejects(.invalidMessage, name + " before encode") { _ = try SystemAccessWireCodec.encodeResponse(unchecked) }
            }
        }
        for field in ["requestID", "serviceInstanceID", "leaseID", "generationID", "protectionID"] {
            var altered = payload; altered[field] = UUID().uuidString
            var changed = response; changed["proxyProbeReceipt"] = altered
            try rejectResponse(changed, "probe receipt binding " + field)
        }
        for invalid: Int64 in [-1, now - 60_000, now + 60_000, .max] {
            var altered = payload; altered["checkedAtMilliseconds"] = invalid
            var changed = response; changed["proxyProbeReceipt"] = altered
            try rejectResponse(changed, "probe receipt freshness and overflow")
        }
        for invalid: Any in [-1, 60_001, 1.5, "60000", "18446744073709551616", "NaN", "Infinity"] {
            var altered = payload; altered["latencyMilliseconds"] = invalid
            var changed = response; changed["proxyProbeReceipt"] = altered
            try rejectResponse(changed, "bounded integer latency")
        }
        for invalid: Any in ["", "not-a-UUID", false, 123] {
            var altered = payload; altered["proxyID"] = invalid
            var changed = response; changed["proxyProbeReceipt"] = altered
            try rejectResponse(changed, "typed actual default proxy ID")
        }
        for limit in [0, 60_000] {
            let boundary = try SystemProxyProbeReceipt(requestID: requestID, serviceInstanceID: instance, leaseID: leaseID,
                generationID: generationID, protectionID: protectionID, proxyID: proxyID, latencyMilliseconds: limit, checkedAtMilliseconds: now)
            var changed = response; changed["proxyProbeReceipt"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(boundary))
            try checks.expect(try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: changed)).proxyProbeReceipt?.latencyMilliseconds == limit,
                              "inclusive probe latency boundary")
        }
        for invalid in [-1, 60_001] {
            try checks.rejects(.invalidMessage, "probe constructor rejects latency bound") {
                _ = try SystemProxyProbeReceipt(requestID: requestID, serviceInstanceID: instance, leaseID: leaseID,
                    generationID: generationID, protectionID: protectionID, proxyID: proxyID, latencyMilliseconds: invalid, checkedAtMilliseconds: now)
            }
        }
        for key in ["skipped", "url", "controller", "root", "verified", "future"] {
            var altered = payload; altered[key] = false
            var changed = response; changed["proxyProbeReceipt"] = altered
            try checks.rejects(.invalidMessage, "unknown receipt key " + key) { _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: changed)) }
        }
        for field in payload.keys {
            var altered = payload; altered.removeValue(forKey: field)
            var changed = response; changed["proxyProbeReceipt"] = altered
            try checks.rejects(.invalidMessage, "required receipt field " + field) { _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: changed)) }
        }
        let text = String(decoding: bytes, as: UTF8.self)
        for (original, replacement) in [
            ("\"latencyMilliseconds\":0", "\"latencyMilliseconds\":0,\"latencyMilliseconds\":0"),
            ("\"proxyID\":\"\(proxyID.uuidString)\"", "\"proxyID\":\"\(proxyID.uuidString)\",\"proxy\\u0049D\":\"\(proxyID.uuidString)\"")] {
            let duplicate = text.replacingOccurrences(of: original, with: replacement)
            try checks.expect(duplicate != text, "probe duplicate fixture changed")
            try checks.rejects(.invalidMessage, "probe duplicate/escaped keys") { _ = try SystemAccessWireCodec.decodeResponse(Data(duplicate.utf8)) }
        }
        for (key, value): (String, Any) in [("phase", "recoveryRequired"), ("phase", "idle"), ("phase", "protectedWithoutManager"),
            ("operationInProgress", "applyPolicy"), ("leaseExpiresAtMilliseconds", now - 1), ("protection", ["unarmed": [:]]),
            ("dataPlaneAvailable", true), ("captureHealth", "verified")] {
            var altered = status; altered[key] = value
            var changed = response; changed["status"] = altered
            try rejectResponse(changed, "probe status precondition " + key)
        }
        var conflicting = response
        conflicting["error"] = "unsupportedOperation"
        try rejectResponse(conflicting, "successful probe cannot accompany an error")
        conflicting = response; conflicting["credential"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(credential))
        try rejectResponse(conflicting, "probe cannot mint credentials")
        let traffic = try SystemTrafficSnapshot(requestID: requestID, serviceInstanceID: instance, leaseID: leaseID,
            generationID: generationID, protectionID: protectionID, sampledAtMilliseconds: now,
            uploadTotal: 0, downloadTotal: 0, connections: [], totalConnectionCount: 0, isTruncated: false)
        conflicting = response; conflicting["trafficSnapshot"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(traffic))
        try rejectResponse(conflicting, "traffic and probe are mutually exclusive typed read responses")
        conflicting = response
        conflicting["appliedReceipt"] = ["operationID": UUID().uuidString, "requestID": requestID.uuidString,
            "serviceInstanceID": instance.uuidString, "leaseID": leaseID.uuidString, "generationID": generationID.uuidString,
            "generationDigest": Data(repeating: 1, count: 32).base64EncodedString(), "protectionID": protectionID.uuidString,
            "ownedTunInterface": "utun42", "firewallReceiptID": UUID().uuidString, "dnsReceiptID": UUID().uuidString,
            "routeReceiptID": UUID().uuidString, "observedAtMilliseconds": now] as [String: Any]
        try rejectResponse(conflicting, "probe cannot substitute for applied capture proof")
        var statusOnly = response; statusOnly.removeValue(forKey: "proxyProbeReceipt")
        let withoutProbe = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: statusOnly))
        try checks.expect(withoutProbe.proxyProbeReceipt == nil, "ordinary status keeps probe receipt optional")
        let encodedStatus = try JSONSerialization.jsonObject(with: SystemAccessWireCodec.encodeResponse(withoutProbe)) as! [String: Any]
        try checks.expect(encodedStatus["proxyProbeReceipt"] == nil, "nil probe receipt omitted during encoding")
        statusOnly["error"] = "unsupportedOperation"
        let unsupported = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: statusOnly))
        try checks.expect(unsupported.error == .unsupportedOperation && unsupported.proxyProbeReceipt == nil && !unsupported.status.dataPlaneAvailable,
                          "unsupported probe has no successful receipt or capture claim")
        print("Default-proxy probe codec checks: \(checks.count) assertions passed (offline/memory only).")
        return checks.count
    }
}

#if SYSTEM_TRAFFIC_INTERNAL_CHECKS
extension ProxyProbeChecks {
    static func permissionChecks(journal: SystemAccessJournal, credential: SystemLeaseCredential,
                                 peer: AuthenticatedSystemPeer, now: Int64) async throws -> Int {
        var checks = ProxyProbeAssertions()
        let request = SystemAccessRequest(serviceInstanceID: journal.serviceInstanceID, command: .verifyDefaultProxy(lease: credential))
        func authorize(_ state: SystemAccessJournal, request suppliedRequest: SystemAccessRequest? = nil,
                       peer suppliedPeer: AuthenticatedSystemPeer? = nil, at wall: Int64? = nil,
                       deadline: UInt64? = 200, uptime: UInt64 = 100, inFlight: UUID? = nil) throws -> AuthorizedSystemProxyProbe {
            try state.authorizeProxyProbe(suppliedRequest ?? request, peer: suppliedPeer ?? peer,
                leaseDeadlineNanoseconds: deadline, operationInFlight: inFlight, nowMilliseconds: wall ?? now, nowNanoseconds: uptime)
        }
        let before = journal
        let authority = try authorize(journal)
        try checks.expect(authority.binding.purpose == .verifyDefaultProxy && authority.requestID == request.id &&
            authority.serviceInstanceID == journal.serviceInstanceID && authority.leaseID == credential.leaseID &&
            authority.peer == peer && authority.generationID == journal.activeGenerationID && authority.generationDigest == journal.lease?.generationDigest &&
            authority.protectionID == { if case .armed(let id, _) = journal.protection { return id }; return nil }(), "probe authority has distinct purpose and complete binding")
        try checks.expect(Mirror(reflecting: authority).children.isEmpty, "probe authority diagnostics opaque")
        do {
            _ = try await RejectingSystemOperationHandler().verifyDefaultProxy(for: authority)
            throw ProxyProbeCheckFailure.failed("default probe handler accepted")
        } catch SystemAccessError.unsupportedOperation { checks.count += 1 }
        let receipt = try SystemProxyProbeReceipt(for: authority, proxyID: UUID(), latencyMilliseconds: 12)
        try checks.expect(receipt.matches(authority), "probe convenience builder binds receipt")
        let next = try authorize(journal, request: .init(serviceInstanceID: journal.serviceInstanceID, command: .verifyDefaultProxy(lease: credential)))
        try checks.expect(!receipt.matches(next), "probe receipt cannot satisfy a later request")
        let trafficRequest = SystemAccessRequest(serviceInstanceID: journal.serviceInstanceID, command: .trafficSnapshot(lease: credential))
        try checks.rejects(.invalidMessage, "traffic request cannot obtain probe authorization") { _ = try authorize(journal, request: trafficRequest) }
        try checks.rejects(.invalidMessage, "probe request cannot obtain traffic authorization") {
            _ = try journal.authorizeTrafficRead(request, peer: peer, leaseDeadlineNanoseconds: 200, operationInFlight: nil, nowMilliseconds: now, nowNanoseconds: 100)
        }
        for other in [
            AuthenticatedSystemPeer(uid: peer.uid + 1, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid + 1, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion + 1, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID + 1, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: Data(repeating: 9, count: 20), auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: Data(repeating: 9, count: 32))] {
            try checks.rejects(.leaseOwnerMismatch, "probe binds every kernel-peer identity component") { _ = try authorize(journal, peer: other) }
        }
        for instance: UUID? in [nil, UUID()] {
            try checks.rejects(.staleServiceInstance, "probe requires current epoch") { _ = try authorize(journal, request: .init(serviceInstanceID: instance, command: .verifyDefaultProxy(lease: credential))) }
        }
        try checks.rejects(.leaseOwnerMismatch, "probe requires lease secret") {
            _ = try authorize(journal, request: .init(serviceInstanceID: journal.serviceInstanceID, command: .verifyDefaultProxy(lease: .init(leaseID: credential.leaseID, secret: .init()))))
        }
        try checks.rejects(.leaseUnavailable, "probe requires lease ID") {
            _ = try authorize(journal, request: .init(serviceInstanceID: journal.serviceInstanceID, command: .verifyDefaultProxy(lease: .init(leaseID: UUID(), secret: credential.secret))))
        }
        try checks.rejects(.leaseUnavailable, "probe wall deadline expiry") { _ = try authorize(journal, at: now + 30_000) }
        try checks.rejects(.leaseUnavailable, "probe monotonic deadline expiry") { _ = try authorize(journal, uptime: 200) }
        try checks.rejects(.leaseUnavailable, "probe needs monotonic deadline") { _ = try authorize(journal, deadline: nil) }
        try checks.rejects(.operationBusy, "probe not admitted during mutation") { _ = try authorize(journal, inFlight: UUID()) }
        var changed = journal; changed.pendingOperation = .init(id: UUID(), kind: .restoreGeneration, targetGenerationID: authority.generationID, leaseID: credential.leaseID)
        try checks.rejects(.operationBusy, "probe not admitted during pending operation") { _ = try authorize(changed) }
        changed = journal; changed.phase = .recoveryRequired
        try checks.rejects(.recoveryRequired, "probe cannot bypass recovery") { _ = try authorize(changed) }
        changed = journal; changed.activeGenerationID = nil
        try checks.rejects(.generationUnavailable, "probe requires active generation") { _ = try authorize(changed) }
        changed = journal; changed.activeGenerationID = UUID()
        try checks.rejects(.generationUnavailable, "probe active generation matches lease") { _ = try authorize(changed) }
        changed = journal; changed.protection = .unarmed
        try checks.rejects(.protectionConflict, "probe requires armed protection binding") { _ = try authorize(changed) }
        changed = journal; changed.protection = .armed(protectionID: authority.protectionID, generationID: UUID())
        try checks.rejects(.protectionConflict, "probe protection generation matches lease") { _ = try authorize(changed) }
        changed = journal; changed.protectionOwnerUID = peer.uid + 1
        try checks.rejects(.protectionConflict, "probe binds protection owner") { _ = try authorize(changed) }
        changed = journal; changed.sequence += 1
        let refreshed = try authorize(changed)
        try checks.expect(refreshed.binding != authority.binding, "awaited probe must reject any concurrent journal revision")
        try checks.expect(journal == before, "probe success/default-rejection/all-negative fixtures leave journal unchanged")
        try checks.rejects(.invalidMessage, "internal probe binding cannot be relabeled as traffic") {
            _ = try AuthorizedSystemTrafficRead(binding: authority.binding)
        }
        let traffic = try journal.authorizeTrafficRead(trafficRequest, peer: peer, leaseDeadlineNanoseconds: 200,
            operationInFlight: nil, nowMilliseconds: now, nowNanoseconds: 100)
        try checks.rejects(.invalidMessage, "internal traffic binding cannot be relabeled as probe") {
            _ = try AuthorizedSystemProxyProbe(binding: traffic.binding)
        }
        print("Default-proxy probe permission/default-handler checks: \(checks.count) assertions passed (synthetic, unprivileged).")
        let executionChecks = try await executionChecks(bindings: [traffic.binding, authority.binding], journal: journal)
        return checks.count + executionChecks
    }

    private static func executionChecks(bindings: [SystemAuthorizedReadBinding], journal: SystemAccessJournal) async throws -> Int {
        var checks = ProxyProbeAssertions()
        let before = journal
        for binding in bindings {
            do {
                _ = try await binding.performRead(using: RejectingSystemOperationHandler())
                throw ProxyProbeCheckFailure.failed("shared read dispatcher did not reject unsupported backend")
            } catch SystemAccessError.unsupportedOperation { checks.count += 1 }
            for mode in [MemoryReadHandler.Mode.success, .mismatch, .failure, .cancelled] {
                let handler = MemoryReadHandler(mode: mode)
                do {
                    let result = try await binding.performRead(using: handler)
                    guard mode == .success else { throw ProxyProbeCheckFailure.failed("failed read returned successful data") }
                    try checks.expect((binding.purpose == .trafficSnapshot) == (result.trafficSnapshot != nil) &&
                        (binding.purpose == .verifyDefaultProxy) == (result.proxyProbeReceipt != nil), "read dispatcher returns only its bound purpose")
                } catch SystemAccessError.invalidOperationProof where mode == .mismatch { checks.count += 1 }
                catch MemoryReadFailure.expected where mode == .failure { checks.count += 1 }
                catch is CancellationError where mode == .cancelled { checks.count += 1 }
                let calls = await handler.counts()
                try checks.expect(calls.mutations == 0 && calls.traffic + calls.probe == 1, "read success/failure never reaches mutation handler")
                try checks.expect(journal == before && journal.phase == .reserved && journal.pendingOperation == nil,
                                  "read success/failure/cancel leaves journal, sequence and armed protection unchanged")
            }
            let notCalled = MemoryReadHandler(mode: .success)
            let alreadyCancelled = Task {
                withUnsafeCurrentTask { $0?.cancel() }
                return try await binding.performRead(using: notCalled)
            }
            do {
                _ = try await alreadyCancelled.value
                throw ProxyProbeCheckFailure.failed("precancelled read returned successful data")
            } catch is CancellationError { checks.count += 1 }
            let notCalledCounts = await notCalled.counts()
            try checks.expect(notCalledCounts.traffic == 0 && notCalledCounts.probe == 0 && notCalledCounts.mutations == 0,
                              "precancelled read invokes no backend")
            let gate = MemoryReadGate()
            let ignoringCancellation = MemoryReadHandler(mode: .success, gate: gate)
            let inFlight = Task { try await binding.performRead(using: ignoringCancellation) }
            await gate.waitForEntry()
            inFlight.cancel()
            await gate.release()
            do {
                _ = try await inFlight.value
                throw ProxyProbeCheckFailure.failed("cancelled read accepted a handler's late successful data")
            } catch is CancellationError { checks.count += 1 }
            let cancelledCounts = await ignoringCancellation.counts()
            try checks.expect(cancelledCounts.mutations == 0 && cancelledCounts.traffic + cancelledCounts.probe == 1,
                              "cancel after backend entry invokes only one readonly handler")
            try checks.expect(journal == before && journal.protection == before.protection && journal.sequence == before.sequence,
                              "cancellation does not arm, persist a new journal sequence, or poison recovery")
        }
        print("Shared readonly execution/cancellation checks: \(checks.count) assertions passed (memory only; no store authority).")
        return checks.count
    }
}

private enum MemoryReadFailure: Error { case expected }
private actor MemoryReadGate {
    private var entered = false
    private var entryWaiter: CheckedContinuation<Void, Never>?
    private var releaseWaiter: CheckedContinuation<Void, Never>?
    func pause() async {
        entered = true; entryWaiter?.resume(); entryWaiter = nil
        await withCheckedContinuation { releaseWaiter = $0 }
    }
    func waitForEntry() async {
        if entered { return }
        await withCheckedContinuation { entryWaiter = $0 }
    }
    func release() { releaseWaiter?.resume(); releaseWaiter = nil }
}

/// Intentionally ignores cancellation while paused so the production dispatcher's post-await check
/// must reject late success. No networking, stores, processes, Keychain or capture-proof builders.
private actor MemoryReadHandler: SystemOperationHandler {
    enum Mode: Equatable, Sendable { case success, mismatch, failure, cancelled }
    nonisolated let supportedOperations: Set<SystemOperationKind> = []
    private let mode: Mode
    private let gate: MemoryReadGate?
    private var trafficCalls = 0, probeCalls = 0, mutationCalls = 0
    init(mode: Mode, gate: MemoryReadGate? = nil) { self.mode = mode; self.gate = gate }
    func counts() -> (traffic: Int, probe: Int, mutations: Int) { (trafficCalls, probeCalls, mutationCalls) }
    func perform(_ operation: AuthorizedSystemLeaseOperation) async throws -> SystemOperationResult {
        mutationCalls += 1; throw MemoryReadFailure.expected
    }
    private func prepare() async throws {
        await gate?.pause()
        if mode == .failure { throw MemoryReadFailure.expected }
        if mode == .cancelled { throw CancellationError() }
    }
    func trafficSnapshot(for read: AuthorizedSystemTrafficRead) async throws -> SystemTrafficSnapshot {
        trafficCalls += 1; try await prepare()
        return try SystemTrafficSnapshot(requestID: mode == .mismatch ? UUID() : read.requestID,
            serviceInstanceID: read.serviceInstanceID, leaseID: read.leaseID, generationID: read.generationID,
            protectionID: read.protectionID, sampledAtMilliseconds: Int64(Date().timeIntervalSince1970 * 1_000),
            uploadTotal: 1, downloadTotal: 2, connections: [], totalConnectionCount: 0, isTruncated: false)
    }
    func verifyDefaultProxy(for probe: AuthorizedSystemProxyProbe) async throws -> SystemProxyProbeReceipt {
        probeCalls += 1; try await prepare()
        return try SystemProxyProbeReceipt(requestID: mode == .mismatch ? UUID() : probe.requestID,
            serviceInstanceID: probe.serviceInstanceID, leaseID: probe.leaseID, generationID: probe.generationID,
            protectionID: probe.protectionID, proxyID: UUID(), latencyMilliseconds: 12,
            checkedAtMilliseconds: Int64(Date().timeIntervalSince1970 * 1_000))
    }
}
#endif
