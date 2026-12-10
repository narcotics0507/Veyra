import Foundation
import Darwin
import NetworkPolicy
@testable import NetworkRuntime

/// Also runnable by the CLT-only runner when XCTest is not installed. All HTTP stays on loopback.
enum RuntimeProductAPIRegression {
    struct Failure: Error, CustomStringConvertible { let description: String }

    static func run(locations: EngineLocations? = nil, buildRoot: URL) async throws -> Int {
        var checks = 0
        func require(_ condition: Bool, _ message: String) throws {
            guard condition else { throw Failure(description: message) }
            checks += 1
        }
        let secret = "local-fixture-private-secret-12345"
        let connection = "{\"id\":\"connection-1\",\"metadata\":{\"host\":\"local.test\",\"destinationIP\":\"127.0.0.1\",\"destinationPort\":\"8080\",\"process\":\"fixture\"},\"upload\":12,\"download\":34,\"chains\":[\"DIRECT\"],\"rule\":\"Match\",\"rulePayload\":\"\"}"
        let payload = "{\"uploadTotal\":123,\"downloadTotal\":456,\"connections\":[\(connection)]}"
        let server = try ProductHTTPFixture { request in
            guard request.contains("Authorization: Bearer " + secret) else { return .init(status: 401, body: Data()) }
            return .init(body: Data(payload.utf8))
        }
        defer { server.stop() }
        let client = LocalControlClient(access: LocalControlAccess(port: server.port, secret: secret))
        let first = try await client.connections()
        try require(first.uploadTotal == 123 && first.downloadTotal == 456, "Control counters were not read from HTTP.")
        try require(first.connections.first?.runtimeValue.host == "local.test" && first.connections.first?.runtimeValue.port == 8080, "Connection metadata did not decode.")
        try require(server.requests.first?.hasPrefix("GET /connections HTTP/1.1") == true, "Traffic API did not use read-only /connections.")
        var sampler = RuntimeTrafficSampler()
        let generation = UUID(), instant = ContinuousClock.now
        let initial = sampler.sample(first, generationID: generation, at: instant)
        try require(initial.upBytesPerSecond == nil && initial.downBytesPerSecond == nil, "First sample fabricated rates.")
        let nextData = Data("{\"uploadTotal\":323,\"downloadTotal\":1056,\"connections\":null}".utf8)
        let next = try JSONDecoder().decode(ControlConnectionsResponse.self, from: nextData)
        let second = sampler.sample(next, generationID: generation, at: instant + .seconds(2))
        try require(second.upBytesPerSecond == 100 && second.downBytesPerSecond == 300, "Rates were not actual counter deltas over elapsed time.")
        try require(sampler.sample(next, generationID: UUID(), at: instant + .seconds(4)).upBytesPerSecond == nil, "Generation changes reused stale rates.")
        _ = sampler.sample(next, generationID: generation, at: instant + .seconds(6))
        try require(sampler.sample(first, generationID: generation, at: instant + .seconds(8)).upBytesPerSecond == nil, "Counter reset underflowed or fabricated rates.")

        let delayServer = try ProductHTTPFixture { _ in .init(body: Data("{\"delay\":17}".utf8)) }
        defer { delayServer.stop() }
        let proxyID = UUID()
        let explicitURL = URL(string: "http://127.0.0.1:12345/health?a=one%20two&token=literal%26value#fragment")!
        let delay = try await LocalControlClient(access: .init(port: delayServer.port, secret: secret)).delay(proxyID: proxyID, url: explicitURL)
        try require(delay == 17, "Latency response was not returned.")
        let target = delayServer.requests[0].components(separatedBy: " ")[1]
        let query = URLComponents(string: "http://127.0.0.1" + target)!
        try require(query.path == "/proxies/proxy-\(proxyID.uuidString.lowercased())/delay" && query.queryItems?.first(where: { $0.name == "url" })?.value == explicitURL.absoluteString, "Explicit delay URL was not safely encoded.")

        let redirect = try ProductHTTPFixture { _ in .init(status: 302, body: Data(), headers: ["Location": "http://127.0.0.1:\(delayServer.port)/must-not-follow"]) }
        defer { redirect.stop() }
        do {
            _ = try await LocalControlClient(access: .init(port: redirect.port, secret: secret)).connections()
            throw Failure(description: "Redirect unexpectedly succeeded.")
        } catch let error as EngineRuntimeError {
            try require(error == .controlUnavailable && delayServer.requests.count == 1, "Redirect forwarded credentials or request.")
        }
        let huge = try ProductHTTPFixture { _ in .init(body: Data(repeating: 32, count: LocalControlClient.maximumResponseBytes + 1)) }
        defer { huge.stop() }
        do {
            _ = try await LocalControlClient(access: .init(port: huge.port, secret: secret)).connections()
            throw Failure(description: "Oversized response succeeded.")
        } catch let error as EngineRuntimeError { try require(error == .controlResponseTooLarge, "2 MiB cap was not enforced.") }
        let many = "{\"uploadTotal\":1,\"downloadTotal\":1,\"connections\":[" + Array(repeating: connection, count: 1001).joined(separator: ",") + "]}"
        let manyServer = try ProductHTTPFixture { _ in .init(body: Data(many.utf8)) }
        defer { manyServer.stop() }
        do {
            _ = try await LocalControlClient(access: .init(port: manyServer.port, secret: secret)).connections()
            throw Failure(description: "Oversized connection list succeeded.")
        } catch let error as EngineRuntimeError { try require(error == .controlResponseTooLarge, "1000 connection cap was not enforced.") }
        let invalid = try ProductHTTPFixture { _ in .init(body: Data("{\"connections\":[]}".utf8)) }
        defer { invalid.stop() }
        do {
            _ = try await LocalControlClient(access: .init(port: invalid.port, secret: secret)).connections()
            throw Failure(description: "Missing counters became fabricated zeros.")
        } catch let error as EngineRuntimeError {
            try require(error == .controlResponseInvalid && !error.localizedDescription.contains(secret) && !error.localizedDescription.contains("127.0.0.1"), "Control error leaked raw data or fabricated counters.")
        }

        let legacy = Data("{\"mixedPort\":17890,\"mihomoDNSPort\":11053,\"coreDNSPort\":15353}".utf8)
        try require(try JSONDecoder().decode(EngineListenSettings.self, from: legacy).controllerPort == nil, "Old listener Codable lost compatibility.")
        try require(EngineListenSettings.preview.controllerPort == nil && EngineListenSettings.isolated.controllerPort == nil, "Controller became enabled by default.")
        let preflightPorts = try ProductHTTPFixture.reservePorts(count: 3)
        do {
            try EngineProbe.preflight(listeners: .init(mixedPort: preflightPorts[0], mihomoDNSPort: preflightPorts[1], coreDNSPort: preflightPorts[2], controllerPort: server.port))
            throw Failure(description: "Occupied controller port was accepted.")
        } catch let error as EngineRuntimeError { try require(error == .portUnavailable, "Controller preflight did not check TCP availability.") }
        _ = try await client.connections()
        try require(server.requests.count == 2, "Controller preflight interfered with the existing listener.")
        do {
            try EngineListenSettings(mixedPort: 17890, mihomoDNSPort: 11053, coreDNSPort: 15353, controllerPort: 17890).validate()
            throw Failure(description: "Colliding controller port was accepted.")
        } catch is CompilerError { checks += 1 }
        let missing = URL(fileURLWithPath: "/nonexistent-owned-engine")
        let stopped = ManagedEngineDriver(locations: .init(hostURL: missing, mihomoURL: missing, coreDNSURL: missing), runtimeRoot: missing)
        do {
            _ = try await stopped.testProxy(id: proxyID, url: explicitURL)
            throw Failure(description: "Unloaded proxy was tested.")
        } catch let error as EngineRuntimeError { try require(error == .notLoaded, "Unloaded proxy has no fixed notLoaded error.") }

        let coordinator = SwitchCoordinator(driver: SimulationDriver())
        let manual = NetworkProfile(name: "Explicit selection", context: .unknown, defaultAction: .direct)
        let manualResult = await coordinator.switchProfile(to: manual, proxies: [], authorization: .manual)
        try require(manualResult.success, "Manual product selection still required legacy office classification.")
        let mismatch = await coordinator.switchProfile(to: manual, proxies: [], authorization: .automation(.init(state: .selected, profileID: UUID(), reason: "fixture")))
        try require(!mismatch.success, "Mismatched automation authorization applied a profile.")
        let unknown = await coordinator.switchProfile(to: manual, proxies: [], authorization: .automation(.init(state: .unknown, profileID: manual.id, reason: "fixture")))
        try require(!unknown.success, "Unknown automation authorization applied a profile.")
        let matched = await coordinator.switchProfile(to: manual, proxies: [], authorization: .automation(.init(state: .selected, profileID: manual.id, reason: "fixture")))
        try require(matched.success, "Exact selected automation profile was rejected.")
        var invalidProfile = manual
        invalidProfile.name = ""
        let invalidManual = await coordinator.switchProfile(to: invalidProfile, proxies: [], authorization: .manual)
        try require(!invalidManual.success, "Manual authorization bypassed policy validation.")

        let root = buildRoot.appendingPathComponent("product-api-regression-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let prepared = try await RuntimeConfigurationBuilder.prepare(profile: manual, proxies: [], listeners: .init(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353, controllerPort: server.port), runtimeRoot: root, credentialProvider: NoEngineCredentials())
        let access = try LocalControlAccess.load(generation: prepared, root: root)
        try require(access.port == server.port && !access.secret.isEmpty, "Private control file did not load.")
        let encoded = try JSONEncoder().encode(prepared)
        try require(!String(decoding: encoded, as: UTF8.self).contains(access.secret), "Prepared generation exposed control secret.")
        let oldDictionary = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        var oldGeneration = oldDictionary; oldGeneration.removeValue(forKey: "controlAccessPath")
        try require(try JSONDecoder().decode(PreparedGeneration.self, from: JSONSerialization.data(withJSONObject: oldGeneration)).controlAccessPath == nil, "Old generation Codable lost compatibility.")
        let controlURL = URL(fileURLWithPath: prepared.controlAccessPath!)
        let originalControl = try Data(contentsOf: controlURL)
        let sibling = root.appendingPathComponent("other-control.json")
        try originalControl.write(to: sibling); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: sibling.path)
        try FileManager.default.removeItem(at: controlURL)
        try FileManager.default.createSymbolicLink(at: controlURL, withDestinationURL: sibling)
        do {
            _ = try LocalControlAccess.load(generation: prepared, root: root)
            throw Failure(description: "Symlinked control access file was accepted.")
        } catch let error as EngineRuntimeError { try require(error == .unsafePath, "Control no-follow validation failed.") }
        try FileManager.default.removeItem(at: controlURL)
        try originalControl.write(to: controlURL); try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: controlURL.path)
        do {
            _ = try LocalControlAccess.load(generation: prepared, root: root)
            throw Failure(description: "World-readable control access file was accepted.")
        } catch let error as EngineRuntimeError { try require(error == .unsafePath, "Control privacy validation failed.") }

        if let locations {
            checks += try await realManagedChecks(locations: locations, root: root)
        }
        return checks
    }

    private static func realManagedChecks(locations: EngineLocations, root: URL) async throws -> Int {
        func require(_ condition: Bool, _ message: String) throws {
            if !condition { throw Failure(description: message) }
        }
        let target = try ProductHTTPFixture(allowLoopbackTunnel: true) { _ in .init(body: Data("local-health".utf8)) }
        defer { target.stop() }
        let ports = try ProductHTTPFixture.reservePorts(count: 4)
        let listeners = EngineListenSettings(mixedPort: ports[0], mihomoDNSPort: ports[1], coreDNSPort: ports[2], controllerPort: ports[3])
        let driver = ManagedEngineDriver(locations: locations, runtimeRoot: root, listeners: listeners)
        let proxy = ProxyEndpoint(name: "local-only-http", kind: .http, host: "127.0.0.1", port: target.port)
        let profile = NetworkProfile(name: "Real local controller", defaultAction: .proxy, defaultProxyID: proxy.id, defaultProxyTCPOnly: true)
        do {
            let configuration = try ConfigurationCompiler.compile(profile: profile, proxies: [proxy])
            try await driver.apply(profile: profile, proxies: [proxy], configuration: configuration)
            let before = try await driver.trafficSnapshot()
            try require(before.upBytesPerSecond == nil, "Managed first response fabricated rates.")
            let snapshot = try await driver.snapshot()
            let status = await driver.status()
            let file = root.appendingPathComponent(status.generationID!.uuidString.lowercased()).appendingPathComponent("control.json")
            let secretBytes = try Data(contentsOf: file)
            let delay = try await driver.testProxy(id: proxy.id, url: URL(string: "http://127.0.0.1:\(target.port)/explicit-only")!)
            try require(delay >= 0 && !target.requests.isEmpty, "Loaded proxy did not perform the explicit local delay test.")
            let after = try await driver.trafficSnapshot()
            try require(after.upBytesPerSecond != nil && after.downBytesPerSecond != nil, "Managed second valid response had no derived rates.")
            do {
                _ = try await driver.testProxy(id: UUID(), url: URL(string: "http://127.0.0.1:\(target.port)/unused")!)
                throw Failure(description: "Unreferenced runtime proxy was tested.")
            } catch let error as EngineRuntimeError { try require(error == .notLoaded, "Unreferenced proxy did not report notLoaded.") }
            try Data("modified".utf8).write(to: file)
            let direct = NetworkProfile(name: "Other generation", defaultAction: .direct)
            try await driver.apply(profile: direct, proxies: [proxy], configuration: ConfigurationCompiler.compile(profile: direct, proxies: [proxy]))
            do {
                _ = try await driver.testProxy(id: proxy.id, url: URL(string: "http://127.0.0.1:\(target.port)/not-loaded-here")!)
                throw Failure(description: "Proxy metadata leaked from the previous generation.")
            } catch let error as EngineRuntimeError { try require(error == .notLoaded, "Current generation did not control proxy inventory.") }
            try await driver.restore(snapshot: snapshot)
            try require(try Data(contentsOf: file) == secretBytes, "Exact snapshot restore did not preserve the original control secret.")
            try require(try await driver.trafficSnapshot().upBytesPerSecond == nil, "Restore reused old sample baseline.")
            let restoredDelay = try await driver.testProxy(id: proxy.id, url: URL(string: "http://127.0.0.1:\(target.port)/restored")!)
            try require(restoredDelay >= 0, "Restored generation did not recover its proxy metadata.")
            let running = await driver.status()
            guard let victim = running.mihomoPID else { throw Failure(description: "Owned engine PID is missing.") }
            try require(Darwin.kill(victim, SIGTERM) == 0, "Cannot terminate the owned regression engine.")
            let deadline = ContinuousClock.now + .seconds(3)
            var failed = await driver.status()
            while failed.state == .running, ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(20))
                failed = await driver.status()
            }
            try require(failed.state == .failed && failed.profileID == nil, "Runtime kept claiming readiness after owned engine loss.")
            do {
                _ = try await driver.trafficSnapshot()
                throw Failure(description: "Failed engine fabricated statistics.")
            } catch let error as EngineRuntimeError { try require(error == .controlUnavailable, "Failed generation did not reject statistics.") }
            try await driver.restore(snapshot: snapshot)
            try await driver.stop()
            do {
                _ = try await driver.trafficSnapshot()
                throw Failure(description: "Stopped engine fabricated statistics.")
            } catch let error as EngineRuntimeError { try require(error == .controlUnavailable, "Stopped controller error was not fixed.") }
            return 12
        } catch {
            try? await driver.stop()
            throw error
        }
    }
}

private final class ProductHTTPFixture: @unchecked Sendable {
    struct Response: Sendable {
        var status: Int = 200
        var body: Data
        var headers: [String: String] = [:]
    }
    let port: Int
    private let socket: Int32
    private let lock = NSLock()
    private var stopped = false
    private var captured: [String] = []
    private let handler: @Sendable (String) -> Response
    private let allowLoopbackTunnel: Bool
    var requests: [String] { lock.withLock { captured } }

    init(allowLoopbackTunnel: Bool = false, handler: @escaping @Sendable (String) -> Response) throws {
        self.handler = handler; self.allowLoopbackTunnel = allowLoopbackTunnel
        let (descriptor, port) = try Self.bindSocket()
        socket = descriptor; self.port = port
        guard Darwin.listen(descriptor, 8) == 0 else { Darwin.close(descriptor); throw RuntimeProductAPIRegression.Failure(description: "Cannot listen on local HTTP fixture.") }
        DispatchQueue.global(qos: .utility).async { [self] in serve() }
    }

    func stop() {
        lock.withLock { stopped = true }
        // The server queue owns descriptor closure; polling makes shutdown bounded without fd reuse races.
    }

    private func serve() {
        defer { Darwin.close(socket) }
        while !lock.withLock({ stopped }) {
            var descriptor = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 100) > 0 else { continue }
            let client = Darwin.accept(socket, nil, nil)
            guard client >= 0 else { continue }
            defer { Darwin.close(client) }
            var timeout = timeval(tv_sec: 2, tv_usec: 0), noSignal: Int32 = 1
            _ = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
            guard var request = readRequest(client) else { continue }
            if request.hasPrefix("CONNECT "), allowLoopbackTunnel {
                let authority = request.components(separatedBy: " ")[1]
                guard authority == "127.0.0.1:\(port)" else { continue }
                send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), to: client)
                guard let tunneled = readRequest(client) else { continue }
                request = tunneled
            }
            lock.withLock { captured.append(request) }
            let response = request.hasPrefix("GET ") ? handler(request) : Response(status: 405, body: Data())
            var header = "HTTP/1.1 \(response.status) Fixture\r\nContent-Length: \(response.body.count)\r\nConnection: close\r\nContent-Type: application/json\r\n"
            for (name, value) in response.headers { header += "\(name): \(value)\r\n" }
            header += "\r\n"
            send(Data(header.utf8), to: client); send(response.body, to: client)
        }
    }
    private func readRequest(_ descriptor: Int32) -> String? {
        var data = Data(), bytes = [UInt8](repeating: 0, count: 2048)
        while data.count < 16384 {
            let count = Darwin.recv(descriptor, &bytes, bytes.count, 0)
            guard count > 0 else { return nil }
            data.append(contentsOf: bytes.prefix(count))
            if data.range(of: Data("\r\n\r\n".utf8)) != nil { return String(decoding: data, as: UTF8.self) }
        }
        return nil
    }
    private func send(_ data: Data, to descriptor: Int32) {
        data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let count = Darwin.send(descriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
                guard count > 0 else { return }
                offset += count
            }
        }
    }
    static func reservePorts(count: Int) throws -> [Int] {
        var sockets: [Int32] = [], ports: [Int] = []
        defer { sockets.forEach { Darwin.close($0) } }
        for _ in 0..<count {
            let (socket, port) = try bindSocket()
            sockets.append(socket); ports.append(port)
        }
        return ports
    }
    private static func bindSocket() throws -> (Int32, Int) {
        let descriptor = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw RuntimeProductAPIRegression.Failure(description: "Cannot create local fixture socket.") }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let inspected = withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &size) } }
        guard bound == 0, inspected == 0 else { Darwin.close(descriptor); throw RuntimeProductAPIRegression.Failure(description: "Cannot bind local fixture socket.") }
        return (descriptor, Int(UInt16(bigEndian: address.sin_port)))
    }
}

#if canImport(XCTest)
import XCTest
@MainActor
final class RuntimeProductAPITests: XCTestCase {
    func testReadOnlyLocalControlAndProductAuthorization() async throws {
        let package = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let build = package.appendingPathComponent(".build", isDirectory: true)
        let locations = try? EngineLocations.discover(developmentBuildRoot: build)
        let checks = try await RuntimeProductAPIRegression.run(locations: locations, buildRoot: build)
        XCTAssertGreaterThanOrEqual(checks, 27)
    }
}
#endif
