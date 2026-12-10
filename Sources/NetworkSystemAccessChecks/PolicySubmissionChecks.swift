import Foundation
import Security
import NetworkPolicy
import NetworkSystemAccess

private enum SubmissionCheckFailure: Error { case failed(String) }
private struct SubmissionAssertions {
    var count = 0
    mutating func expect(_ condition: Bool, _ name: String) throws {
        guard condition else { throw SubmissionCheckFailure.failed(name) }; count += 1
    }
    mutating func rejects(_ name: String, _ operation: () throws -> Void) throws {
        do { try operation() }
        catch is SystemAccessError { count += 1; return }
        catch is SystemPolicySubmissionError { count += 1; return }
        catch { throw SubmissionCheckFailure.failed(name + ": unexpected error type") }
        throw SubmissionCheckFailure.failed(name + ": accepted")
    }
}
enum PolicySubmissionChecks {
    static func run() async throws -> Int {
        var checks = SubmissionAssertions()
        let reference = "fixture.reference"
        let secret = "dummy-private-fixture-value"
        let proxy = ProxyEndpoint(name: "Fixture proxy", kind: .socks5, host: "proxy.example.test", port: 1080,
                                  username: "fixture", credentialReference: reference, options: .init(udp: true))
        let profile = NetworkProfile(name: "System fixture", defaultAction: .proxy, defaultProxyID: proxy.id)
        let submission = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: secret])
        try checks.expect(submission.profile == profile && submission.proxies == [proxy], "typed read-only policy")
        try checks.expect(submission.systemAccess == .init(), "default system tunnel/global settings")
        try checks.expect(Mirror(reflecting: submission).children.isEmpty && !String(reflecting: submission).contains(secret), "opaque submission diagnostics")
        let provider = submission.credentialProvider
        try checks.expect(Mirror(reflecting: provider).children.isEmpty && !String(reflecting: provider).contains(secret), "opaque credential provider diagnostics")
        try checks.expect(try await provider.password(for: reference) == secret, "exact ephemeral credential resolution")
        try checks.expect(try await provider.password(for: "unknown") == nil, "no fallback credential source")
        let encoded = try JSONEncoder().encode(submission)
        try checks.expect(try JSONDecoder().decode(SystemPolicySubmission.self, from: encoded) == submission, "typed submission round trip")
        try checks.rejects("missing exact reference") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [:]) }
        try checks.rejects("extra credential rejected") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: secret, "extra": secret]) }
        try checks.rejects("empty credential rejected") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: ""]) }
        try checks.rejects("credential byte bound") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: String(repeating: "s", count: 4_097)]) }
        try checks.rejects("NUL credential rejected") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: "a\0b"]) }
        var unsafeReference = proxy; unsafeReference.credentialReference = "/tmp/credential"
        try checks.rejects("reference is not a local path") { _ = try SystemPolicySubmission(profile: profile, proxies: [unsafeReference], ephemeralCredentials: ["/tmp/credential": secret]) }
        try checks.rejects("local mode cannot become system capture") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: secret], systemAccess: .legacyLocal) }
        try checks.rejects("global protection cannot be disabled") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: secret], systemAccess: .init(protection: .disabled)) }
        try checks.rejects("MTU bound") { _ = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: secret], systemAccess: .init(mtu: 1501)) }
        let minimumMTU = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: secret], systemAccess: .init(mtu: 1280))
        try checks.expect(minimumMTU.systemAccess.mtu == 1280, "MTU remains typed compiler input")
        try checks.rejects("proxy count bound before validation") { _ = try SystemPolicySubmission(profile: profile, proxies: Array(repeating: proxy, count: 65), ephemeralCredentials: [reference: secret]) }
        var oversized = profile
        oversized.rules = (0..<129).map { RoutingRule(name: "rule \($0)", priority: $0, match: .init(value: "r\($0).example.test")) }
        try checks.rejects("rule count bound") { _ = try SystemPolicySubmission(profile: oversized, proxies: [proxy], ephemeralCredentials: [reference: secret]) }
        var invalid = proxy; invalid.username = ""
        try checks.rejects("incomplete SOCKS authentication") { _ = try SystemPolicySubmission(profile: profile, proxies: [invalid], ephemeralCredentials: [reference: secret]) }
        var vmess = proxy; vmess.kind = .vmess; vmess.username = ""; vmess.options = .init()
        try checks.rejects("VMess requires UUID credential") { _ = try SystemPolicySubmission(profile: profile, proxies: [vmess], ephemeralCredentials: [reference: secret]) }
        let credential = SystemLeaseCredential(leaseID: UUID(), secret: SystemAccessNonce())
        let commands: [SystemAccessCommand] = [
            .applyPolicy(lease: credential, submission: submission),
            .restoreGeneration(lease: credential, generationID: UUID()),
            .unlockNetwork(lease: credential),
            .acquireManagement(try .init(mode: .tun)),
            .adoptProtection(protectionID: UUID(), durationSeconds: 30)
        ]
        for command in commands {
            let request = SystemAccessRequest(serviceInstanceID: UUID(), command: command)
            try checks.expect(try SystemAccessWireCodec.decodeRequest(SystemAccessWireCodec.encodeRequest(request)) == request, "new typed operation round trip")
        }
        let request = SystemAccessRequest(serviceInstanceID: UUID(), command: .applyPolicy(lease: credential, submission: submission))
        let wire = try SystemAccessWireCodec.encodeRequest(request)
        var object = try JSONSerialization.jsonObject(with: wire) as! [String: Any]
        var command = object["command"] as! [String: Any]
        var apply = command["applyPolicy"] as! [String: Any]
        var input = apply["submission"] as! [String: Any]
        var inputProfile = input["profile"] as! [String: Any]
        inputProfile["executablePath"] = "/bin/false"; input["profile"] = inputProfile
        apply["submission"] = input; command["applyPolicy"] = apply; object["command"] = command
        try checks.rejects("recursive unknown execution field") { _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: object)) }
        let duplicate = String(decoding: wire, as: UTF8.self).replacingOccurrences(of: "\"\(reference)\":\"\(secret)\"", with: "\"\(reference)\":\"\(secret)\",\"\(reference)\":\"\(secret)\"")
        try checks.rejects("duplicate credential map keys") { _ = try SystemAccessWireCodec.decodeRequest(Data(duplicate.utf8)) }
        let external = SystemAdministratorAuthorization(externalForm: AuthorizationExternalForm())
        let unlock = SystemAccessRequest(serviceInstanceID: UUID(), command: .unlockNetwork(lease: credential), administratorAuthorization: external)
        try checks.expect(try SystemAccessWireCodec.decodeRequest(SystemAccessWireCodec.encodeRequest(unlock)) == unlock, "fixed-size admin external form wire round trip")
        try checks.expect(Mirror(reflecting: external).children.isEmpty, "administrator form diagnostics redacted")
        try checks.rejects("admin form illegal on status") { _ = try SystemAccessWireCodec.encodeRequest(SystemAccessRequest(command: .status, administratorAuthorization: external)) }
        try checks.rejects("admin form fixed size") { _ = try JSONDecoder().decode(SystemAdministratorAuthorization.self, from: Data("\"AA==\"".utf8)) }
        let rejecting = RejectingSystemOperationHandler()
        try checks.expect(rejecting.supportedOperations.isEmpty, "default backend denies every operation")
        try checks.expect(await rejecting.currentCaptureEvidence() == nil, "default backend makes no capture claim")
        try checks.rejects("service hash cannot be a prefix") { _ = try DarwinSocketServiceAuthenticator(expectedCodeHashes: [Data(repeating: 1, count: 8)]) }
        try checks.rejects("adoption duration revalidated") { _ = try SystemAccessWireCodec.encodeRequest(SystemAccessRequest(command: .adoptProtection(protectionID: UUID(), durationSeconds: 0))) }
        let longestSecret = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: [reference: String(repeating: "s", count: 4_096)])
        let longestRequest = SystemAccessRequest(command: .applyPolicy(lease: credential, submission: longestSecret))
        try checks.expect(try SystemAccessWireCodec.decodeRequest(SystemAccessWireCodec.encodeRequest(longestRequest)) == longestRequest, "maximum credential byte size round trip")
        var longestReferenceProxy = proxy; let longestReference = String(repeating: "r", count: 256)
        longestReferenceProxy.credentialReference = longestReference
        let longestReferenceSubmission = try SystemPolicySubmission(profile: profile, proxies: [longestReferenceProxy], ephemeralCredentials: [longestReference: secret])
        let longestReferenceRequest = SystemAccessRequest(command: .applyPolicy(lease: credential, submission: longestReferenceSubmission))
        try checks.expect(try SystemAccessWireCodec.decodeRequest(SystemAccessWireCodec.encodeRequest(longestReferenceRequest)) == longestReferenceRequest, "maximum reference key size round trip")
        checks.count += try responseChecks()
        print("Typed submission/operation checks: \(checks.count) assertions passed; no root backend invoked.")
        return checks.count
    }
    private static func responseChecks() throws -> Int {
        var checks = SubmissionAssertions()
        let id = UUID().uuidString
        let status: [String: Any] = ["serviceInstanceID": UUID().uuidString, "phase": "idle", "protection": ["unarmed": [:]],
                                     "dataPlaneAvailable": false, "captureHealth": "unavailable", "supportedOperations": []]
        let response: [String: Any] = ["protocolVersion": SystemAccessLimits.protocolVersion, "id": id, "status": status]
        _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: response))
        try checks.expect(true, "bounded unavailable response accepted")
        var invalid = response; var invalidStatus = status
        invalidStatus["dataPlaneAvailable"] = true; invalid["status"] = invalidStatus
        try checks.rejects("bare data-plane boolean is not evidence") { _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: invalid)) }
        invalidStatus = status; invalidStatus["captureHealth"] = "verified"; invalid["status"] = invalidStatus
        try checks.rejects("verified enum is not evidence") { _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: invalid)) }
        invalidStatus = status; invalidStatus["phase"] = "reserved"; invalid["status"] = invalidStatus
        try checks.rejects("reserved phase requires actual lease") { _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: invalid)) }
        invalidStatus = status; invalidStatus["supportedOperations"] = ["applyPolicy", "applyPolicy"]; invalid["status"] = invalidStatus
        try checks.rejects("duplicate capability values rejected") { _ = try SystemAccessWireCodec.decodeResponse(JSONSerialization.data(withJSONObject: invalid)) }
        let now = Int64(Date().timeIntervalSince1970 * 1_000)
        let evidence: [String: Any] = ["operationID": UUID().uuidString, "requestID": id, "serviceInstanceID": status["serviceInstanceID"]!,
            "leaseID": UUID().uuidString, "generationID": UUID().uuidString, "generationDigest": Data(repeating: 1, count: 32).base64EncodedString(),
            "protectionID": UUID().uuidString, "ownedTunInterface": "utun42", "firewallReceiptID": UUID().uuidString,
            "dnsReceiptID": UUID().uuidString, "routeReceiptID": UUID().uuidString, "observedAtMilliseconds": now]
        let decoded = try JSONDecoder().decode(SystemCaptureEvidence.self, from: JSONSerialization.data(withJSONObject: evidence))
        try checks.rejects("unprivileged code cannot refresh fabricated evidence") {
            _ = try decoded.revalidated(ownedTunInterface: decoded.ownedTunInterface, firewallReceiptID: decoded.firewallReceiptID,
                                        dnsReceiptID: decoded.dnsReceiptID, routeReceiptID: decoded.routeReceiptID)
        }
        return checks.count
    }
}
