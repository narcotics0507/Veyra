import Foundation
import Darwin
#if !SYSTEM_TRAFFIC_INTERNAL_CHECKS
import NetworkSystemAccess
#endif

private enum TrafficCheckFailure: Error { case failed(String) }
private struct TrafficAssertions {
    var count = 0
    mutating func expect(_ condition: Bool, _ name: String) throws {
        guard condition else { throw TrafficCheckFailure.failed(name) }; count += 1
    }
    mutating func rejects(_ expected: SystemAccessError = .invalidMessage, _ name: String, _ operation: () throws -> Void) throws {
        do { try operation() }
        catch let error as SystemAccessError where error == expected { count += 1; return }
        catch { throw TrafficCheckFailure.failed(name + ": unexpected error \(error)") }
        throw TrafficCheckFailure.failed(name + ": accepted")
    }
}

/// Synthetic DTOs only. No installed service, Keychain, root execution, or host networking changes.
/// SYSTEM_TRAFFIC_INTERNAL_CHECKS additionally compiles this checks file alongside the access sources
/// in an isolated swiftc executable to test internal pure admission, without a production test bypass.
enum TrafficSnapshotChecks {
    static func run() throws -> Int {
        guard geteuid() != 0 else { throw TrafficCheckFailure.failed("unprivileged traffic checks only") }
        var checks = TrafficAssertions()
        let now = Int64(Date().timeIntervalSince1970 * 1_000)
        let requestID = UUID(), instance = UUID(), leaseID = UUID(), generationID = UUID(), protectionID = UUID()
        let credential = SystemLeaseCredential(leaseID: leaseID, secret: .init())
        let request = SystemAccessRequest(id: requestID, serviceInstanceID: instance, command: .trafficSnapshot(lease: credential))
        let requestBytes = try SystemAccessWireCodec.encodeRequest(request)
        try checks.expect(try SystemAccessWireCodec.decodeRequest(requestBytes) == request, "typed readonly request round trip")
        var requestObject = try JSONSerialization.jsonObject(with: requestBytes) as! [String: Any]
        var command = requestObject["command"] as! [String: Any]
        var read = command["trafficSnapshot"] as! [String: Any]
        for key in ["method", "url", "path", "controllerURL", "generationID", "root"] {
            var altered = read; altered[key] = "not authority"
            command["trafficSnapshot"] = altered; requestObject["command"] = command
            try checks.rejects(.invalidMessage, "read has no generic input: " + key) {
                _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: requestObject))
            }
        }
        read["lease"] = ["leaseID": leaseID.uuidString, "secret": Data(repeating: 1, count: 31).base64EncodedString()]
        command["trafficSnapshot"] = read; requestObject["command"] = command
        try checks.rejects(.invalidMessage, "read lease secret size") {
            _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: requestObject))
        }
        func connection(_ id: String = "flow-1") throws -> SystemTrafficConnection {
            try .init(id: id, host: "example.test", destination: "192.0.2.1", port: 443,
                      process: "/Applications/Fixture.app/Contents/MacOS/Fixture", rule: "MATCH", chain: ["Fixture"], upload: .max, download: .max)
        }
        let snapshot = try SystemTrafficSnapshot(requestID: requestID, serviceInstanceID: instance, leaseID: leaseID,
            generationID: generationID, protectionID: protectionID, sampledAtMilliseconds: now, uploadTotal: .max, downloadTotal: .max,
            upBytesPerSecond: 1.5, downBytesPerSecond: 0, connections: [connection()], totalConnectionCount: 1, isTruncated: false)
        let status: [String: Any] = ["serviceInstanceID": instance.uuidString, "phase": "reserved", "leaseID": leaseID.uuidString,
            "generationID": generationID.uuidString, "leaseExpiresAtMilliseconds": now + 60_000,
            "protection": ["armed": ["protectionID": protectionID.uuidString, "generationID": generationID.uuidString]],
            "dataPlaneAvailable": false, "captureHealth": "unverified", "supportedOperations": []]
        let statusOnly: [String: Any] = ["protocolVersion": SystemAccessLimits.protocolVersion, "id": requestID.uuidString, "status": status]
        let decodedStatus = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: statusOnly))
        try checks.expect(decodedStatus.trafficSnapshot == nil, "status response keeps traffic DTO optional")
        let encodedStatus = try JSONSerialization.jsonObject(with: SystemAccessWireCodec.encodeResponse(decodedStatus)) as! [String: Any]
        try checks.expect(encodedStatus["trafficSnapshot"] == nil, "ordinary status encoding omits absent traffic DTO")
        var unsupportedRead = statusOnly; unsupportedRead["error"] = "unsupportedOperation"
        let decodedUnsupported = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: unsupportedRead))
        try checks.expect(decodedUnsupported.error == .unsupportedOperation && decodedUnsupported.trafficSnapshot == nil &&
            !decodedUnsupported.status.dataPlaneAvailable && decodedUnsupported.status.captureEvidence == nil,
            "typed unsupported read neither requires traffic DTO nor promotes capture proof")
        try checks.rejects(.rootRequired, "actual unprivileged traffic checks cannot open production root store") {
            _ = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: "/"))
        }
        let traffic = try JSONSerialization.jsonObject(with: JSONEncoder().encode(snapshot)) as! [String: Any]
        let response: [String: Any] = ["protocolVersion": SystemAccessLimits.protocolVersion, "id": requestID.uuidString,
                                       "status": status, "trafficSnapshot": traffic]
        let bytes = try JSONSerialization.data(withJSONObject: response, options: [.sortedKeys])
        let decoded = try SystemAccessWireCodec.decodeResponse(bytes)
        try checks.expect(decoded.trafficSnapshot == snapshot, "typed traffic snapshot retains UInt64 maximum counters")
        try checks.expect(!decoded.status.dataPlaneAvailable && decoded.status.captureEvidence == nil,
                          "traffic DTO confers no capture evidence")
        try checks.expect(try SystemAccessWireCodec.decodeResponse(SystemAccessWireCodec.encodeResponse(decoded)) == decoded, "traffic response round trip")
        func rejectResponse(_ object: [String: Any], _ name: String, expected: SystemAccessError = .invalidMessage,
                            expectedEncoding: SystemAccessError? = nil) throws {
            let data = try JSONSerialization.data(withJSONObject: object)
            try checks.rejects(expected, name + " before decode") { _ = try SystemAccessWireCodec.decodeResponse(data) }
            // JSONDecoder intentionally bypasses the wire facade, providing invalid in-memory fixtures.
            if let unchecked = try? JSONDecoder().decode(SystemAccessResponse.self, from: data) {
                try checks.rejects(expectedEncoding ?? expected, name + " before encode") { _ = try SystemAccessWireCodec.encodeResponse(unchecked) }
            }
        }
        for key in ["requestID", "serviceInstanceID", "leaseID", "generationID", "protectionID"] {
            var changedTraffic = traffic; changedTraffic[key] = UUID().uuidString
            var changed = response; changed["trafficSnapshot"] = changedTraffic
            try rejectResponse(changed, "response binding " + key)
        }
        for timestamp: Int64 in [-1, now - 60_000, now + 60_000, .max] {
            var changedTraffic = traffic; changedTraffic["sampledAtMilliseconds"] = timestamp
            var changed = response; changed["trafficSnapshot"] = changedTraffic
            try rejectResponse(changed, "freshness and overflow")
        }
        for key in ["uploadTotal", "downloadTotal", "totalConnectionCount"] {
            for number: Any in [-1, 0.5, "18446744073709551616"] {
                var changedTraffic = traffic; changedTraffic[key] = number
                var changed = response; changed["trafficSnapshot"] = changedTraffic
                try rejectResponse(changed, "unsigned typed count " + key)
            }
        }
        for key in ["upBytesPerSecond", "downBytesPerSecond"] {
            var changedTraffic = traffic; changedTraffic[key] = -1
            var changed = response; changed["trafficSnapshot"] = changedTraffic
            try rejectResponse(changed, "nonnegative rate " + key)
        }
        for field in ["error", "credential", "appliedReceipt"] {
            var changed = response
            if field == "error" { changed[field] = "operationFailed" }
            else if field == "credential" { changed[field] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(credential)) }
            else {
                changed[field] = ["operationID": UUID().uuidString, "requestID": requestID.uuidString,
                    "serviceInstanceID": instance.uuidString, "leaseID": leaseID.uuidString, "generationID": generationID.uuidString,
                    "generationDigest": Data(repeating: 1, count: 32).base64EncodedString(), "protectionID": protectionID.uuidString,
                    "ownedTunInterface": "utun42", "firewallReceiptID": UUID().uuidString, "dnsReceiptID": UUID().uuidString,
                    "routeReceiptID": UUID().uuidString, "observedAtMilliseconds": now] as [String: Any]
            }
            try rejectResponse(changed, "traffic exclusive of " + field)
        }
        for (key, value): (String, Any) in [("phase", "recoveryRequired"), ("phase", "protectedWithoutManager"),
            ("phase", "idle"), ("operationInProgress", "applyPolicy"), ("leaseExpiresAtMilliseconds", now - 1),
            ("protection", ["unarmed": [:]]), ("dataPlaneAvailable", true), ("captureHealth", "verified")] {
            var changedStatus = status; changedStatus[key] = value
            var changed = response; changed["status"] = changedStatus
            try rejectResponse(changed, "traffic status precondition " + key)
        }
        for count in [0, 2] {
            var changedTraffic = traffic; changedTraffic["totalConnectionCount"] = count
            var changed = response; changed["trafficSnapshot"] = changedTraffic
            try rejectResponse(changed, "honest connection count")
        }
        var changedTraffic = traffic; changedTraffic["isTruncated"] = true
        var changed = response; changed["trafficSnapshot"] = changedTraffic
        try rejectResponse(changed, "false truncation claim")
        changedTraffic = traffic; changedTraffic["totalConnectionCount"] = UInt64.max; changedTraffic["isTruncated"] = true
        changed = response; changed["trafficSnapshot"] = changedTraffic
        let partial = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: changed))
        try checks.expect(partial.trafficSnapshot?.totalConnectionCount == .max && partial.trafficSnapshot?.isTruncated == true, "honest bounded partial sample")
        let row = (traffic["connections"] as! [[String: Any]])[0]
        changedTraffic = traffic; changedTraffic["connections"] = [row, row]
        changedTraffic["totalConnectionCount"] = 2; changed = response; changed["trafficSnapshot"] = changedTraffic
        try rejectResponse(changed, "duplicate connection IDs")

        for (field, limit) in [("id", 64), ("host", 253), ("destination", 64), ("process", 256), ("rule", 128)] {
            for oversized in [String(repeating: "a", count: limit + 1), String(repeating: "é", count: limit / 2 + 1)] {
                var badRow = row; badRow[field] = oversized
                changedTraffic = traffic; changedTraffic["connections"] = [badRow]
                changed = response; changed["trafficSnapshot"] = changedTraffic
                try rejectResponse(changed, "UTF8 bound " + field)
            }
            var badRow = row; badRow[field] = "a\0b"
            changedTraffic = traffic; changedTraffic["connections"] = [badRow]
            changed = response; changed["trafficSnapshot"] = changedTraffic
            try rejectResponse(changed, "control character " + field)
        }
        for (field, value): (String, Any) in [("id", ""), ("port", -1), ("port", 65536), ("port", 1.5),
            ("upload", -1), ("download", -1), ("chain", Array(repeating: "a", count: 9)),
            ("chain", [String(repeating: "a", count: 65)]), ("chain", [String(repeating: "é", count: 33)])] {
            var badRow = row; badRow[field] = value
            changedTraffic = traffic; changedTraffic["connections"] = [badRow]
            changed = response; changed["trafficSnapshot"] = changedTraffic
            try rejectResponse(changed, "connection scalar bound " + field)
        }
        for key in ["url", "controller", "root", "verified", "future"] {
            var badRow = row; badRow[key] = "smuggled"
            changedTraffic = traffic; changedTraffic["connections"] = [badRow]
            changed = response; changed["trafficSnapshot"] = changedTraffic
            try checks.rejects(.invalidMessage, "unknown row key " + key) {
                _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: changed))
            }
            changedTraffic = traffic; changedTraffic[key] = true; changed["trafficSnapshot"] = changedTraffic
            try checks.rejects(.invalidMessage, "unknown snapshot key " + key) {
                _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: changed))
            }
        }
        let text = String(decoding: bytes, as: UTF8.self)
        for (original, replacement) in [("\"host\":\"example.test\"", "\"host\":\"example.test\",\"h\\u006fst\":\"example.test\""),
            ("\"isTruncated\":false", "\"isTruncated\":false,\"isTruncated\":false")] {
            let duplicate = text.replacingOccurrences(of: original, with: replacement)
            try checks.expect(duplicate != text, "duplicate-key fixture changed")
            try checks.rejects(.invalidMessage, "nested/escaped traffic duplicate key") { _ = try SystemAccessWireCodec.decodeResponse(Data(duplicate.utf8)) }
        }
        for bad in ["1e400", "NaN", "Infinity"] {
            let invalid = text.replacingOccurrences(of: "\"upBytesPerSecond\":1.5", with: "\"upBytesPerSecond\":\(bad)")
            try checks.rejects(.invalidMessage, "nonfinite wire rate") { _ = try SystemAccessWireCodec.decodeResponse(Data(invalid.utf8)) }
        }
        for rate in [Double.nan, .infinity, -.infinity, -1] {
            try checks.rejects(.invalidMessage, "nonfinite constructor rate") {
                _ = try SystemTrafficSnapshot(requestID: requestID, serviceInstanceID: instance, leaseID: leaseID,
                    generationID: generationID, protectionID: protectionID, sampledAtMilliseconds: now,
                    uploadTotal: 0, downloadTotal: 0, upBytesPerSecond: rate, connections: [], totalConnectionCount: 0, isTruncated: false)
            }
        }
        // Every per-field and list boundary fits the bounded 256KiB frame for ordinary UTF8 text.
        let maximumRows = try (0..<128).map { index in
            try SystemTrafficConnection(id: String(format: "%064d", index), host: String(repeating: "h", count: 253),
                destination: String(repeating: "d", count: 64), port: 65535, process: String(repeating: "p", count: 256),
                rule: String(repeating: "r", count: 128), chain: Array(repeating: String(repeating: "c", count: 64), count: 8), upload: .max, download: .max)
        }
        changedTraffic = traffic; changedTraffic["connections"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(maximumRows))
        changedTraffic["totalConnectionCount"] = 128; changed = response; changed["trafficSnapshot"] = changedTraffic
        let maximumBytes = try JSONSerialization.data(withJSONObject: changed)
        let maximumDecoded = try SystemAccessWireCodec.decodeResponse(maximumBytes)
        try checks.expect(maximumBytes.count > 32_768 && maximumBytes.count < 262_144, "128 maximal rows require bounded larger frame")
        try checks.expect(try SystemAccessWireCodec.decodeResponse(SystemAccessWireCodec.encodeResponse(maximumDecoded)) == maximumDecoded,
                          "128 maximal rows round trip")
        changedTraffic["connections"] = Array(repeating: row, count: 129); changedTraffic["totalConnectionCount"] = 129
        changed["trafficSnapshot"] = changedTraffic
        try rejectResponse(changed, "129 rows rejected before model decoding", expected: .messageTooLarge, expectedEncoding: .invalidMessage)
        try checks.rejects(.messageTooLarge, "256KiB cap before response decoding") {
            _ = try SystemAccessWireCodec.decodeResponse(Data(repeating: 32, count: 262_145))
        }
        // Escaping expansion can exceed the frame cap even though individual strings are bounded.
        // Reject, never silently shorten metadata or allocate/send an unbounded frame.
        let escapedRows = try (0..<128).map { index in
            try SystemTrafficConnection(id: String(index), host: String(repeating: "\"", count: 253), destination: String(repeating: "\\", count: 64),
                port: 0, process: String(repeating: "\"", count: 256), rule: String(repeating: "\"", count: 128),
                chain: Array(repeating: String(repeating: "\"", count: 64), count: 8), upload: .max, download: .max)
        }
        changedTraffic["connections"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(escapedRows)); changedTraffic["totalConnectionCount"] = 128
        changed["trafficSnapshot"] = changedTraffic
        let unchecked = try JSONDecoder().decode(SystemAccessResponse.self, from: JSONSerialization.data(withJSONObject: changed))
        try checks.rejects(.messageTooLarge, "escaping expansion is still frame bounded before encode") { _ = try SystemAccessWireCodec.encodeResponse(unchecked) }
        print("Typed traffic codec checks: \(checks.count) assertions passed; maximal response \(maximumBytes.count) bytes.")
        return checks.count
    }
}

#if SYSTEM_TRAFFIC_INTERNAL_CHECKS
extension TrafficSnapshotChecks {
    static func permissionChecks() async throws -> Int {
        guard geteuid() != 0 else { throw TrafficCheckFailure.failed("unprivileged permission fixtures only") }
        var checks = TrafficAssertions()
        let now = Int64(Date().timeIntervalSince1970 * 1_000), instant: UInt64 = 100
        let credential = SystemLeaseCredential(leaseID: UUID(), secret: .init())
        let peer = AuthenticatedSystemPeer(uid: getuid(), pid: getpid(), pidVersion: 7, auditSessionID: 42,
            codeHash: Data(repeating: 1, count: 20), auditTokenDigest: Data(repeating: 2, count: 32))
        let generationID = UUID(), protectionID = UUID(), instance = UUID()
        let lease = PersistedSystemLease(id: credential.leaseID, profileID: UUID(), generationID: generationID,
            generationDigest: Data(repeating: 3, count: 32), mode: .tun, durationSeconds: 30,
            secretDigest: systemAccessDigest(Data(credential.leaseID.uuidString.utf8) + credential.secret.bytes),
            uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID,
            codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest, expiresAtMilliseconds: now + 30_000)
        var journal = SystemAccessJournal.initial(instance: instance)
        journal.phase = .reserved; journal.lease = lease; journal.activeGenerationID = generationID
        journal.protection = .armed(protectionID: protectionID, generationID: generationID); journal.protectionOwnerUID = peer.uid
        let request = SystemAccessRequest(serviceInstanceID: instance, command: .trafficSnapshot(lease: credential))
        func authorize(_ state: SystemAccessJournal, _ request: SystemAccessRequest, _ peer: AuthenticatedSystemPeer,
                       deadline: UInt64? = 200, at wall: Int64? = nil, uptime: UInt64 = 100, inFlight: UUID? = nil) throws -> AuthorizedSystemTrafficRead {
            try state.authorizeTrafficRead(request, peer: peer, leaseDeadlineNanoseconds: deadline, operationInFlight: inFlight,
                nowMilliseconds: wall ?? now, nowNanoseconds: uptime)
        }
        let before = journal
        let authorized = try authorize(journal, request, peer)
        try checks.expect(journal == before, "authorized read leaves all journal state unchanged")
        try checks.expect(authorized.requestID == request.id && authorized.serviceInstanceID == instance && authorized.leaseID == credential.leaseID &&
            authorized.generationID == generationID && authorized.protectionID == protectionID && authorized.generationDigest == lease.generationDigest,
            "opaque read binds every authorization identity")
        try checks.expect(Mirror(reflecting: authorized).children.isEmpty, "read authorization diagnostics opaque")
        do {
            _ = try await RejectingSystemOperationHandler().trafficSnapshot(for: authorized)
            throw TrafficCheckFailure.failed("default read handler accepted")
        } catch SystemAccessError.unsupportedOperation { checks.count += 1 }
        try checks.expect(journal == before, "unsupported readonly backend cannot poison recovery/intent")
        let sample = try SystemTrafficSnapshot(for: authorized, uploadTotal: 1, downloadTotal: 2, connections: [], totalConnectionCount: 0, isTruncated: false)
        try checks.expect(sample.matches(authorized), "handler convenience builder binds returned sample")
        let second = try authorize(journal, .init(serviceInstanceID: instance, command: .trafficSnapshot(lease: credential)), peer)
        try checks.expect(!sample.matches(second), "old sample cannot satisfy a new read request")
        for changedPeer in [
            AuthenticatedSystemPeer(uid: peer.uid + 1, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid + 1, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion + 1, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID + 1, codeHash: peer.codeHash, auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: Data(repeating: 4, count: 20), auditTokenDigest: peer.auditTokenDigest),
            AuthenticatedSystemPeer(uid: peer.uid, pid: peer.pid, pidVersion: peer.pidVersion, auditSessionID: peer.auditSessionID, codeHash: peer.codeHash, auditTokenDigest: Data(repeating: 5, count: 32))] {
            try checks.rejects(.leaseOwnerMismatch, "every kernel peer component is bound") { _ = try authorize(journal, request, changedPeer) }
        }
        try checks.rejects(.staleServiceInstance, "read requires epoch") { _ = try authorize(journal, .init(command: .trafficSnapshot(lease: credential)), peer) }
        try checks.rejects(.staleServiceInstance, "read rejects stale epoch") { _ = try authorize(journal, .init(serviceInstanceID: UUID(), command: .trafficSnapshot(lease: credential)), peer) }
        try checks.rejects(.leaseOwnerMismatch, "read requires current secret") {
            _ = try authorize(journal, .init(serviceInstanceID: instance, command: .trafficSnapshot(lease: .init(leaseID: credential.leaseID, secret: .init()))), peer)
        }
        try checks.rejects(.leaseUnavailable, "read requires current lease ID") {
            _ = try authorize(journal, .init(serviceInstanceID: instance, command: .trafficSnapshot(lease: .init(leaseID: UUID(), secret: credential.secret))), peer)
        }
        try checks.rejects(.invalidMessage, "mutation cannot enter typed read authorization") { _ = try authorize(journal, .init(serviceInstanceID: instance, command: .heartbeat(credential)), peer) }
        try checks.rejects(.leaseUnavailable, "expired wall lease rejected without reaping") { _ = try authorize(journal, request, peer, at: now + 30_000) }
        try checks.rejects(.leaseUnavailable, "expired monotonic lease rejected") { _ = try authorize(journal, request, peer, uptime: 200) }
        try checks.rejects(.leaseUnavailable, "missing monotonic lease rejected") { _ = try authorize(journal, request, peer, deadline: nil) }
        try checks.rejects(.operationBusy, "read forbidden during mutation") { _ = try authorize(journal, request, peer, inFlight: UUID()) }
        var altered = journal; altered.pendingOperation = .init(id: UUID(), kind: .applyPolicy, targetGenerationID: generationID, leaseID: lease.id)
        try checks.rejects(.operationBusy, "read forbidden during pending durable operation") { _ = try authorize(altered, request, peer) }
        altered = journal; altered.phase = .recoveryRequired
        try checks.rejects(.recoveryRequired, "read cannot claim recovery is healthy") { _ = try authorize(altered, request, peer) }
        altered = journal; altered.activeGenerationID = nil
        try checks.rejects(.generationUnavailable, "management-only lease grants no traffic read") { _ = try authorize(altered, request, peer) }
        altered = journal; altered.activeGenerationID = UUID()
        try checks.rejects(.generationUnavailable, "read active generation must match lease") { _ = try authorize(altered, request, peer) }
        altered = journal; altered.protection = .unarmed
        try checks.rejects(.protectionConflict, "read requires armed protection binding") { _ = try authorize(altered, request, peer) }
        altered = journal; altered.protection = .armed(protectionID: protectionID, generationID: UUID())
        try checks.rejects(.protectionConflict, "read protection generation must match") { _ = try authorize(altered, request, peer) }
        altered = journal; altered.protectionOwnerUID = peer.uid + 1
        try checks.rejects(.protectionConflict, "read requires protection owner") { _ = try authorize(altered, request, peer) }
        try checks.expect(journal == before && instant == 100, "all denied reads leave original journal untouched")
        print("Typed traffic permission/default-handler checks: \(checks.count) assertions passed (synthetic, unprivileged).")
        let probeChecks = try await ProxyProbeChecks.permissionChecks(journal: journal, credential: credential, peer: peer, now: now)
        return checks.count + probeChecks
    }
}

@main private struct SystemTrafficInternalChecks {
    static func main() async throws {
        let codec = try TrafficSnapshotChecks.run()
        let probeCodec = try ProxyProbeChecks.run()
        let permission = try await TrafficSnapshotChecks.permissionChecks()
        print("SystemTrafficContract: \(codec + probeCodec + permission) assertions passed.")
    }
}
#endif
