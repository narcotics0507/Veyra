import Foundation
import Darwin
import NetworkRuntime

/// Real explicit-proxy/socket regression checks, reusable without XCTest or external traffic.
/// Both the CLI and XCTest wrapper call this one physical implementation.
public enum ProxyRouteVerifierChecks {
    public struct Failure: Error, CustomStringConvertible { public let description: String }
    public struct Report: Sendable {
        public let checks: Int
        public let proxyGETs: Int
        public let originGETs: Int
        public let connectRequests: Int
        public let stoppedProxyOriginDelta: Int
        public let refusedProxyOriginDelta: Int
        public let timeoutMilliseconds: Int
        public let cancellationMilliseconds: Int
    }

    static func require(_ condition: @autoclosure () -> Bool, _ message: String) throws {
        guard condition() else { throw Failure(description: message) }
    }

    private static func expect(_ expected: ProxyRouteVerificationError, port: Int, url: URL, context: String = "response") async throws {
        let started = ContinuousClock.now
        do {
            _ = try await ProxyRouteVerifier.verify(port: port, url: url)
            throw Failure(description: "An expected route failure succeeded.")
        } catch let error as ProxyRouteVerificationError {
            try require(error == expected, "\(context): expected \(expected); received \(error).")
        }
        try require(started.duration(to: .now) < .seconds(15), "A route failure exceeded the deadline.")
    }

    public static func run() async throws -> Report {
        var checks = 0
        let origin = try RouteSocketFixture(host: "127.0.0.1") { request, socket in
            guard let first = request.components(separatedBy: "\r\n").first else { return }
            let path = first.components(separatedBy: " ").dropFirst().first ?? ""
            switch path {
            case "/success":
                try RouteSocketFixture.send("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n", to: socket)
            case "/wrong-status":
                try RouteSocketFixture.send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody", to: socket)
            case "/wrong-body":
                try RouteSocketFixture.send("HTTP/1.1 204 No Content\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody", to: socket)
            case "/oversize":
                try RouteSocketFixture.send("HTTP/1.1 204 No Content\r\nContent-Length: 32769\r\nConnection: close\r\n\r\n" + String(repeating: "x", count: 32769), to: socket)
            case "/chunked-body":
                try RouteSocketFixture.send("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nbody\r\n0\r\n\r\n", to: socket)
            default:
                try RouteSocketFixture.send("HTTP/1.1 500 Unexpected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", to: socket)
            }
        }
        defer { origin.stop() }
        let proxy = try RouteSocketFixture.forwarder(originPort: origin.port)
        defer { proxy.stop() }
        func target(_ path: String) -> URL { URL(string: "http://127.0.0.1:\(origin.port)/" + path)! }

        let before = Date()
        let result = try await ProxyRouteVerifier.verify(port: proxy.port, url: target("success"))
        try require(result.latencyMilliseconds >= 0 && result.latencyMilliseconds < 15000 && result.verifiedAt >= before && result.verifiedAt <= Date(), "Successful route metadata was invalid.")
        try require(proxy.requests.count == 1 && proxy.methods == ["GET"] && origin.requests.count == 1 && origin.methods == ["GET"], "The successful request did not traverse proxy and origin exactly once (proxy requests=\(proxy.requests.count), origin requests=\(origin.requests.count), proxy TCP=\(proxy.connections), origin TCP=\(origin.connections)).")
        try require(proxy.requests[0].hasPrefix("GET http://127.0.0.1:"), "The proxy did not receive an absolute HTTP proxy request.")
        try require(origin.requests[0].hasPrefix("GET /success HTTP/1.1"), "The proxy did not really forward the request to the origin.")
        checks += 1

        let stopped = try RouteSocketFixture.forwarder(originPort: origin.port)
        let stoppedPort = stopped.port
        stopped.stop()
        let countBeforeStopped = origin.requests.count, connectionsBeforeStopped = origin.connections
        try await expect(.connectionFailed, port: stoppedPort, url: target("success"), context: "stopped proxy")
        try await Task.sleep(for: .milliseconds(100))
        let stoppedDelta = origin.requests.count - countBeforeStopped
        try require(stoppedDelta == 0 && origin.connections == connectionsBeforeStopped, "A stopped proxy fell back directly to the origin.")
        checks += 1

        // Close a reserved loopback port before probing: on Darwin a still-bound,
        // non-listening TCP socket drops SYNs (timeout) rather than refusing them.
        let refused = try RouteSocketFixture.refusingSocket()
        Darwin.close(refused.fd)
        let countBeforeRefused = origin.requests.count, connectionsBeforeRefused = origin.connections
        try await expect(.connectionFailed, port: refused.port, url: target("success"), context: "refused HTTP proxy")
        let refusedDelta = origin.requests.count - countBeforeRefused
        try require(refusedDelta == 0 && origin.connections == connectionsBeforeRefused, "A refused proxy fell back directly to the origin.")
        checks += 1

        for path in ["wrong-status", "wrong-body", "oversize", "chunked-body"] {
            let proxyBefore = proxy.requests.count, originBefore = origin.requests.count
            try await expect(.unexpectedResponse, port: proxy.port, url: target(path))
            try require(proxy.requests.count == proxyBefore + 1 && origin.requests.count == originBefore + 1, "An invalid response retried or changed routes.")
            checks += 1
        }

        let redirectTarget = try RouteSocketFixture { _, socket in
            try RouteSocketFixture.send("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n", to: socket)
        }
        defer { redirectTarget.stop() }
        let redirect = try RouteSocketFixture { _, socket in
            try RouteSocketFixture.send("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:\(redirectTarget.port)/must-not-follow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", to: socket)
        }
        defer { redirect.stop() }
        let originBeforeRedirect = origin.requests.count
        try await expect(.unexpectedResponse, port: redirect.port, url: target("success"))
        try require(redirect.requests.count == 1 && redirectTarget.requests.isEmpty && origin.requests.count == originBeforeRedirect, "A redirect was followed or retried.")
        checks += 1

        let auth = try RouteSocketFixture { _, socket in
            try RouteSocketFixture.send("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"fixture\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", to: socket)
        }
        defer { auth.stop() }
        try await expect(.connectionFailed, port: auth.port, url: target("success"), context: "proxy authentication")
        try require(auth.requests.count == 1 && !auth.requests[0].lowercased().contains("proxy-authorization:"), "Proxy authentication used credentials or retried.")
        checks += 1

        // A 502 proves native HTTPS uses CONNECT, with no external TLS server or DNS.
        let connectProxy = try RouteSocketFixture { _, socket in
            try RouteSocketFixture.send("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", to: socket)
        }
        defer { connectProxy.stop() }
        let originBeforeCONNECT = origin.requests.count, connectionsBeforeCONNECT = origin.connections
        let httpsTarget = URL(string: "https://127.0.0.1:\(origin.port)/success")!
        try await expect(.connectionFailed, port: connectProxy.port, url: httpsTarget, context: "failed HTTPS CONNECT")
        try require(connectProxy.methods == ["CONNECT"], "HTTPS did not use exactly one configured HTTP CONNECT proxy request.")
        try require(origin.requests.count == originBeforeCONNECT && origin.connections == connectionsBeforeCONNECT, "Failed CONNECT bypassed the proxy to reach the origin.")
        let connectRequests = connectProxy.requests.count
        checks += 1

        let httpsOriginBeforeRefusal = origin.requests.count, httpsConnectionsBeforeRefusal = origin.connections
        try await expect(.connectionFailed, port: refused.port, url: httpsTarget, context: "refused HTTPS proxy")
        try require(origin.requests.count == httpsOriginBeforeRefusal && origin.connections == httpsConnectionsBeforeRefusal, "Refused HTTPS proxy reached the origin directly.")
        checks += 1

        let hang = try RouteSocketFixture { _, socket in RouteSocketFixture.waitForClose(socket) }
        defer { hang.stop() }
        let startedTimeout = ContinuousClock.now
        try await expect(.timedOut, port: hang.port, url: target("success"))
        let timeoutMilliseconds = milliseconds(startedTimeout.duration(to: .now))
        try require(timeoutMilliseconds >= 10000 && timeoutMilliseconds < 15000 && hang.requests.count == 1, "The hard deadline did not bound one stalled request.")
        checks += 1

        let cancelServer = try RouteSocketFixture { _, socket in RouteSocketFixture.waitForClose(socket) }
        defer { cancelServer.stop() }
        let task = Task { try await ProxyRouteVerifier.verify(port: cancelServer.port, url: target("success")) }
        try await waitUntil { !cancelServer.requests.isEmpty }
        let startedCancellation = ContinuousClock.now
        task.cancel()
        do {
            _ = try await task.value
            throw Failure(description: "A cancelled request succeeded.")
        } catch is CancellationError { }
        let cancellationMilliseconds = milliseconds(startedCancellation.duration(to: .now))
        try require(cancellationMilliseconds < 1500 && cancelServer.requests.count == 1, "Cancellation was not prompt or retried the request.")
        checks += 1

        let cancelledFirst = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await ProxyRouteVerifier.verify(port: proxy.port, url: target("success"))
        }
        let beforePrecancel = proxy.requests.count
        do {
            _ = try await cancelledFirst.value
            throw Failure(description: "An already-cancelled request succeeded.")
        } catch is CancellationError { }
        try require(proxy.requests.count == beforePrecancel, "An already-cancelled probe made a request.")
        checks += 1

        let invalidURLs = [
            "http://example.invalid/", "http://localhost/success", "ftp://127.0.0.1/success",
            "https://user:password@127.0.0.1/success", "https://127.0.0.1/success?secret=value",
            "https://127.0.0.1/success#fragment", "https://127.0.0.1/success?", "https://127.0.0.1/success#"
        ]
        let beforeInvalid = proxy.requests.count
        for value in invalidURLs {
            try await expect(.invalidTarget, port: proxy.port, url: URL(string: value)!)
            checks += 1
        }
        for port in [-1, 0, 80, 1023, 65536] {
            try await expect(.invalidTarget, port: port, url: target("success"))
            checks += 1
        }
        try require(proxy.requests.count == beforeInvalid, "An invalid request touched the proxy.")
        for error in [ProxyRouteVerificationError.invalidTarget, .connectionFailed, .unexpectedResponse, .timedOut] {
            try require(!(error.errorDescription ?? "").contains("127.0.0.1") && !(error.errorDescription ?? "").contains("secret"), "Public errors exposed request information.")
        }
        checks += 1
        return Report(checks: checks, proxyGETs: proxy.methods.filter { $0 == "GET" }.count,
                      originGETs: origin.methods.filter { $0 == "GET" }.count,
                      connectRequests: connectRequests, stoppedProxyOriginDelta: stoppedDelta,
                      refusedProxyOriginDelta: refusedDelta, timeoutMilliseconds: timeoutMilliseconds,
                      cancellationMilliseconds: cancellationMilliseconds)
    }

    private static func milliseconds(_ duration: Duration) -> Int {
        let parts = duration.components
        return Int(parts.seconds * 1000 + parts.attoseconds / 1_000_000_000_000_000)
    }

    private static func waitUntil(_ predicate: @escaping @Sendable () -> Bool) async throws {
        let started = ContinuousClock.now
        while !predicate() {
            try require(started.duration(to: .now) < .seconds(3), "The loopback fixture did not receive the request.")
            try await Task.sleep(for: .milliseconds(10))
        }
    }
}

private final class RouteSocketFixture: @unchecked Sendable {
    typealias Handler = @Sendable (String, Int32) throws -> Void
    private let lock = NSLock()
    private let listener: Int32
    private let handler: Handler
    private var stopped = false
    private var clients: Set<Int32> = []
    private var recordedRequests: [String] = []
    private var recordedConnections = 0
    let port: Int

    var requests: [String] { lock.withLock { recordedRequests } }
    var methods: [String] { requests.map { String($0.prefix { $0 != " " }) } }
    var connections: Int { lock.withLock { recordedConnections } }

    init(host: String = "127.0.0.1", handler: @escaping Handler) throws {
        let bound = try Self.refusingSocket(host: host)
        listener = bound.fd
        port = bound.port
        self.handler = handler
        guard Darwin.listen(listener, 16) == 0 else {
            Darwin.close(listener)
            throw ProxyRouteVerifierChecks.Failure(description: "Loopback fixture listen failed.")
        }
        DispatchQueue.global(qos: .utility).async { [self] in acceptConnections() }
    }

    deinit { stop() }

    func stop() {
        lock.withLock {
            guard !stopped else { return }
            stopped = true
            Darwin.shutdown(listener, SHUT_RDWR)
            Darwin.close(listener)
            for client in clients { Darwin.shutdown(client, SHUT_RDWR) }
        }
    }

    private func acceptConnections() {
        while !lock.withLock({ stopped }) {
            let client = Darwin.accept(listener, nil, nil)
            guard client >= 0 else { return }
            let accepted = lock.withLock {
                guard !stopped else { return false }
                clients.insert(client)
                recordedConnections += 1
                return true
            }
            guard accepted else { Darwin.close(client); return }
            Self.configure(client)
            DispatchQueue.global(qos: .utility).async { [self] in
                defer {
                    _ = lock.withLock { clients.remove(client) }
                    Darwin.close(client)
                }
                do {
                    let request = try Self.readHeaders(client)
                    guard !request.isEmpty else { return }
                    lock.withLock { recordedRequests.append(request) }
                    try handler(request, client)
                } catch { /* Only explicit counter/error assertions determine a check's result. */ }
            }
        }
    }

    static func refusingSocket(host: String = "127.0.0.1") throws -> (fd: Int32, port: Int) {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ProxyRouteVerifierChecks.Failure(description: "Loopback fixture socket failed.") }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = in_addr(s_addr: inet_addr(host))
        address.sin_port = 0
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &size) }
        }
        guard bound == 0 && named == 0 else {
            Darwin.close(fd)
            throw ProxyRouteVerifierChecks.Failure(description: "Loopback fixture bind failed.")
        }
        configure(fd)
        return (fd, Int(UInt16(bigEndian: address.sin_port)))
    }

    static func forwarder(originPort: Int) throws -> RouteSocketFixture {
        try RouteSocketFixture { request, client in
            let lines = request.components(separatedBy: "\r\n")
            let first = (lines.first ?? "").components(separatedBy: " ")
            guard first.count == 3, first[0] == "GET",
                  let target = URLComponents(string: first[1]), target.scheme == "http",
                  target.host == "127.0.0.1", target.port == originPort,
                  target.user == nil, target.password == nil, target.query == nil, target.fragment == nil else {
                throw ProxyRouteVerifierChecks.Failure(description: "The fixture refused a non-loopback route.")
            }
            let upstream = try connectLoopback(port: originPort)
            defer { Darwin.close(upstream) }
            let forwarded = "GET " + (target.percentEncodedPath.isEmpty ? "/" : target.percentEncodedPath) + " HTTP/1.1\r\nHost: 127.0.0.1:\(originPort)\r\nConnection: close\r\n\r\n"
            try send(forwarded, to: upstream)
            var buffer = [UInt8](repeating: 0, count: 4096)
            while true {
                let count = Darwin.recv(upstream, &buffer, buffer.count, 0)
                if count == 0 { break }
                guard count > 0 else { throw ProxyRouteVerifierChecks.Failure(description: "The fixture upstream read failed.") }
                try buffer.withUnsafeBytes { try sendBytes($0.baseAddress!, count: count, to: client) }
            }
        }
    }

    static func connectLoopback(port: Int, host: String = "127.0.0.1") throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ProxyRouteVerifierChecks.Failure(description: "The fixture upstream socket failed.") }
        configure(fd)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = in_addr(s_addr: inet_addr(host))
        address.sin_port = UInt16(port).bigEndian
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0 else {
            Darwin.close(fd)
            throw ProxyRouteVerifierChecks.Failure(description: "The fixture upstream connect failed.")
        }
        return fd
    }

    static func configure(_ fd: Int32) {
        var enabled: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 2, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    }

    static func readHeaders(_ fd: Int32) throws -> String {
        var bytes = [UInt8]()
        while bytes.count < 16384 {
            var byte: UInt8 = 0
            let count = Darwin.recv(fd, &byte, 1, 0)
            guard count == 1 else { return "" }
            bytes.append(byte)
            if bytes.suffix(4).elementsEqual([13, 10, 13, 10]) { return String(decoding: bytes, as: UTF8.self) }
        }
        throw ProxyRouteVerifierChecks.Failure(description: "The fixture request header exceeded its bound.")
    }

    static func send(_ text: String, to fd: Int32) throws {
        try Array(text.utf8).withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress else { return }
            try sendBytes(base, count: bytes.count, to: fd)
        }
    }

    private static func sendBytes(_ pointer: UnsafeRawPointer, count: Int, to fd: Int32) throws {
        var offset = 0
        while offset < count {
            let sent = Darwin.send(fd, pointer.advanced(by: offset), count - offset, 0)
            guard sent > 0 else { throw ProxyRouteVerifierChecks.Failure(description: "The fixture write failed.") }
            offset += sent
        }
    }

    static func waitForClose(_ fd: Int32) {
        let started = ContinuousClock.now
        var byte: UInt8 = 0
        while started.duration(to: .now) < .seconds(16) {
            let count = Darwin.recv(fd, &byte, 1, 0)
            if count == 0 { return }
            if count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR { return }
        }
    }
}
