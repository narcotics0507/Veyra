import Foundation
import Darwin
import NetworkSystemAccess

private enum CheckFailure: Error { case failed(String) }
private struct Checks {
    var count = 0
    mutating func expect(_ value: @autoclosure () throws -> Bool, _ name: String) throws {
        guard try value() else { throw CheckFailure.failed(name) }; count += 1
    }
    mutating func rejects(_ expected: SystemAccessError? = nil, _ name: String, _ operation: () throws -> Void) throws {
        do { try operation() }
        catch let error as SystemAccessError {
            if let expected, error != expected { throw CheckFailure.failed("\(name): unexpected typed error \(error.rawValue)") }
            count += 1; return
        }
        catch { throw CheckFailure.failed("\(name): untyped error") }
        throw CheckFailure.failed("\(name): did not reject")
    }
}

/// No root, install, external network, subprocess, XCTest, or host network-setting changes.
@main
struct NetworkSystemAccessChecks {
    static func main() async throws {
        guard geteuid() != 0 else { throw CheckFailure.failed("These unprivileged checks must not run as root.") }
        if CommandLine.arguments.count > 1 {
            guard CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--peer-identity-fixture" else { throw CheckFailure.failed("Unknown fixture arguments.") }
            try PeerIdentitySocketChecks.runFixture(socketPath: CommandLine.arguments[2]); return
        }
        var checks = Checks()
        try wireChecks(&checks)
        try replayChecks(&checks)
        try framingChecks(&checks)
        try identityAndPlanChecks(&checks)
        checks.count += try PeerIdentitySocketChecks.run()
        checks.count += try await PolicySubmissionChecks.run()
        checks.count += try TrafficSnapshotChecks.run()
        checks.count += try ProxyProbeChecks.run()
        print("NetworkSystemAccessChecks: \(checks.count) assertions passed (unprivileged foundation and live kernel peer authentication only).")
    }
    private static func wireChecks(_ checks: inout Checks) throws {
        let profile = UUID(); let generation = UUID(); let instance = UUID()
        let acquisition = try SystemLeaseAcquisition(profileID: profile, generationID: generation, mode: .tun)
        let credential = SystemLeaseCredential(leaseID: UUID(), secret: SystemAccessNonce())
        let commands: [SystemAccessCommand] = [.status, .acquire(acquisition), .heartbeat(credential), .disconnectKeepingProtection(credential)]
        for command in commands {
            let request = SystemAccessRequest(serviceInstanceID: instance, command: command)
            let bytes = try SystemAccessWireCodec.encodeRequest(request)
            try checks.expect(try SystemAccessWireCodec.decodeRequest(bytes) == request, "typed command round trip")
        }
        let request = SystemAccessRequest(serviceInstanceID: instance, command: .acquire(acquisition))
        let bytes = try SystemAccessWireCodec.encodeRequest(request)
        var object = try JSONSerialization.jsonObject(with: bytes) as! [String: Any]
        object["yaml"] = "never accepted"
        try checks.rejects(.invalidMessage, "unknown top-level fields") { _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: object)) }
        object.removeValue(forKey: "yaml")
        var command = object["command"] as! [String: Any]
        var acquire = command["acquire"] as! [String: Any]
        var payload = acquire["_0"] as! [String: Any]
        payload["controllerURL"] = "http://127.0.0.1:1"
        acquire["_0"] = payload; command["acquire"] = acquire; object["command"] = command
        try checks.rejects(.invalidMessage, "unknown recursively nested fields") { _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: object)) }
        payload.removeValue(forKey: "controllerURL"); payload["durationSeconds"] = 0
        acquire["_0"] = payload; command["acquire"] = acquire; object["command"] = command
        try checks.rejects(.invalidMessage, "decoded duration is revalidated") { _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: object)) }
        var text = String(decoding: bytes, as: UTF8.self)
        text = text.replacingOccurrences(of: "\"durationSeconds\":30", with: "\"durationSeconds\":30,\"durationSeconds\":30")
        try checks.rejects(.invalidMessage, "nested duplicate keys") { _ = try SystemAccessWireCodec.decodeRequest(Data(text.utf8)) }
        text = String(decoding: bytes, as: UTF8.self).replacingOccurrences(of: "\"protocolVersion\":1", with: "\"protocolVersion\":1,\"\\u0070rotocolVersion\":1")
        try checks.rejects(.invalidMessage, "escaped duplicate keys") { _ = try SystemAccessWireCodec.decodeRequest(Data(text.utf8)) }
        text = String(decoding: bytes, as: UTF8.self).replacingOccurrences(of: "\"protocolVersion\":1", with: "\"protocolVersion\":2")
        try checks.rejects(.unsupportedVersion, "version mismatch") { _ = try SystemAccessWireCodec.decodeRequest(Data(text.utf8)) }
        var scalar = try JSONSerialization.jsonObject(with: bytes) as! [String: Any]
        scalar["nonce"] = Data(repeating: 7, count: 31).base64EncodedString()
        try checks.rejects(.invalidMessage, "short nonce") { _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: scalar)) }
        scalar["nonce"] = Data(repeating: 7, count: 33).base64EncodedString()
        try checks.rejects(.invalidMessage, "long nonce") { _ = try SystemAccessWireCodec.decodeRequest(JSONSerialization.data(withJSONObject: scalar)) }
        try checks.rejects(.messageTooLarge, "oversized frame") { _ = try SystemAccessWireCodec.decodeRequest(Data(repeating: 32, count: SystemAccessLimits.maximumFrameBytes + 1)) }
        let deep = String(repeating: "[", count: SystemAccessLimits.maximumJSONDepth + 2) + "0" + String(repeating: "]", count: SystemAccessLimits.maximumJSONDepth + 2)
        try checks.rejects(.messageTooLarge, "depth bound before decoding") { _ = try SystemAccessWireCodec.decodeRequest(Data(deep.utf8)) }
        let scalarOverflow = "{\"" + String(repeating: "a", count: 257) + "\":0}"
        try checks.rejects(.messageTooLarge, "scalar bound before decoding") { _ = try SystemAccessWireCodec.decodeRequest(Data(scalarOverflow.utf8)) }
        try checks.expect(Mirror(reflecting: credential).children.isEmpty, "credential reflection redacted")
        try checks.expect(!String(reflecting: credential).contains(credential.secret.description + ")"), "credential debug description opaque")
        try checks.rejects(.invalidMessage, "constructor rejects excessive lease") { _ = try SystemLeaseAcquisition(profileID: profile, generationID: generation, mode: .tun, durationSeconds: 61) }
    }
    private static func replayChecks(_ checks: inout Checks) throws {
        let now: Int64 = 100_000
        let nonce = SystemAccessNonce()
        var window = SystemAccessReplayWindow()
        try window.consume(nonce: nonce, issuedAtMilliseconds: now, nowMilliseconds: now)
        try checks.rejects(.replayedRequest, "nonce replay") { try window.consume(nonce: nonce, issuedAtMilliseconds: now, nowMilliseconds: now) }
        try checks.rejects(.staleRequest, "expired request") { try window.consume(nonce: SystemAccessNonce(), issuedAtMilliseconds: now - 30_001, nowMilliseconds: now) }
        try checks.rejects(.staleRequest, "future request") { try window.consume(nonce: SystemAccessNonce(), issuedAtMilliseconds: now + 5_001, nowMilliseconds: now) }
        try checks.rejects(.staleRequest, "clock rollback") { try window.consume(nonce: SystemAccessNonce(), issuedAtMilliseconds: now - 1, nowMilliseconds: now - 1) }
        try checks.rejects(.staleRequest, "timestamp overflow") { try window.consume(nonce: SystemAccessNonce(), issuedAtMilliseconds: Int64.max, nowMilliseconds: now) }
        var full = SystemAccessReplayWindow()
        var retained: SystemAccessNonce?
        for index in 0..<SystemAccessLimits.maximumReplayEntries {
            let item = SystemAccessNonce()
            if index == 0 { retained = item }
            try full.consume(nonce: item, issuedAtMilliseconds: now, nowMilliseconds: now)
            try checks.expect(true, "bounded replay admission \(index)")
        }
        try checks.rejects(.replayCapacityExceeded, "no live eviction at capacity") { try full.consume(nonce: SystemAccessNonce(), issuedAtMilliseconds: now, nowMilliseconds: now) }
        try checks.rejects(.replayedRequest, "old nonce retained at capacity") { try full.consume(nonce: retained!, issuedAtMilliseconds: now, nowMilliseconds: now) }
        try full.consume(nonce: SystemAccessNonce(), issuedAtMilliseconds: now + 30_001, nowMilliseconds: now + 30_001)
        try checks.expect(true, "expired replay entries pruned")
    }
    private static func framingChecks(_ checks: inout Checks) throws {
        func pair() throws -> [Int32] {
            var sockets: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { throw CheckFailure.failed("socketpair") }
            return sockets
        }
        func send(_ bytes: Data, to fd: Int32) throws {
            try bytes.withUnsafeBytes { buffer in
                guard Darwin.write(fd, buffer.baseAddress!, buffer.count) == buffer.count else { throw CheckFailure.failed("fixture write") }
            }
        }
        do {
            let sockets = try pair(); defer { sockets.forEach { Darwin.close($0) } }
            let channel = try LengthPrefixedIPCChannel(connectedSocket: sockets[0])
            let oversized = UInt32(SystemAccessLimits.maximumFrameBytes + 1)
            try send(Data([UInt8((oversized >> 24) & 255), UInt8((oversized >> 16) & 255),
                           UInt8((oversized >> 8) & 255), UInt8(oversized & 255)]), to: sockets[1])
            try checks.rejects(.messageTooLarge, "oversized declared frame rejected before body") { _ = try channel.receiveResponse(timeoutMilliseconds: 100) }
        }
        do {
            let sockets = try pair(); defer { sockets.forEach { Darwin.close($0) } }
            let channel = try LengthPrefixedIPCChannel(connectedSocket: sockets[0])
            try send(Data([0, 0]), to: sockets[1])
            try checks.rejects(.deadlineExceeded, "partial header deadline") { _ = try channel.receiveResponse(timeoutMilliseconds: 20) }
        }
        do {
            let sockets = try pair(); defer { sockets.forEach { Darwin.close($0) } }
            let channel = try LengthPrefixedIPCChannel(connectedSocket: sockets[0])
            try send(Data([0, 0, 0, 0]), to: sockets[1])
            try checks.rejects(.messageTooLarge, "empty declared frame") { _ = try channel.receiveResponse(timeoutMilliseconds: 100) }
        }
        do {
            let sockets = try pair(); defer { sockets.forEach { Darwin.close($0) } }
            let channel = try LengthPrefixedIPCChannel(connectedSocket: sockets[0])
            let request = SystemAccessRequest(command: .status)
            try channel.sendRequest(request, timeoutMilliseconds: 100)
            var buffer = [UInt8](repeating: 0, count: 4_096)
            let received = recv(sockets[1], &buffer, buffer.count, MSG_DONTWAIT)
            guard received >= 4 else { throw CheckFailure.failed("outbound frame") }
            let length = buffer.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            try checks.expect(Int(length) == received - 4, "big-endian length prefix")
            try checks.expect(try SystemAccessWireCodec.decodeRequest(Data(buffer[4..<received])) == request, "outbound bounded frame payload")
        }
    }
    private static func identityAndPlanChecks(_ checks: inout Checks) throws {
        try checks.rejects(.invalidRegistration, "root is not a GUI registration") { _ = try SystemClientRegistration(uid: 0, codeHashes: [Data(repeating: 1, count: 20)]) }
        try checks.rejects(.invalidRegistration, "no empty code hash registration") { _ = try SystemClientRegistration(uid: getuid(), codeHashes: []) }
        try checks.rejects(.invalidRegistration, "no code hash prefixes") { _ = try SystemClientRegistration(uid: getuid(), codeHashes: [Data(repeating: 1, count: 8)]) }
        let registration = try SystemClientRegistration(uid: getuid(), codeHashes: [Data(repeating: 0, count: 20)])
        let authenticator = try DarwinSocketPeerAuthenticator(registration: registration)
        let descriptor = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else { throw CheckFailure.failed("open harmless fixture") }
        defer { Darwin.close(descriptor) }
        try checks.rejects(.peerUnavailable, "non-socket peer has no identity") { _ = try authenticator.authenticate(connectedSocket: descriptor) }
        try checks.rejects(.rootRequired, "production store has no unprivileged bypass") { _ = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: "/")) }
        try checks.rejects(.invalidMessage, "privileged listener port") { _ = try SystemGenerationPlan(profileID: UUID(), mode: .systemProxy, loopbackHTTPPort: 80, loopbackSOCKSPort: 1080) }
        let mixed = try SystemGenerationPlan(profileID: UUID(), mode: .tun, loopbackHTTPPort: 17890, loopbackSOCKSPort: 17890)
        try checks.expect(mixed.loopbackHTTPPort == mixed.loopbackSOCKSPort, "single explicit HTTP/SOCKS mixed listener")
        let plan = try SystemGenerationPlan(profileID: UUID(), mode: .systemProxy, loopbackHTTPPort: 7890, loopbackSOCKSPort: 7891)
        try checks.expect(try JSONDecoder().decode(SystemGenerationPlan.self, from: JSONEncoder().encode(plan)) == plan, "typed generation metadata round trip")
    }
}
