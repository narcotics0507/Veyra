import Foundation
import Darwin

private func localAddress(_ port: Int) -> sockaddr_in {
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET); address.sin_port = UInt16(port).bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    return address
}

private func configure(_ socket: Int32, timeoutSeconds: Int = 2) {
    var noSignal: Int32 = 1
    _ = setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
    var timeout = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
    _ = setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
}

private func bindLocal(type: Int32 = SOCK_STREAM, port: Int = 0) throws -> (Int32, Int) {
    let socket = Darwin.socket(AF_INET, type, 0)
    guard socket >= 0 else { throw ModernCheckFailure("Cannot allocate an isolated loopback socket.") }
    configure(socket)
    var address = localAddress(port)
    let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(socket, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let inspected = withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(socket, $0, &length) } }
    guard bound == 0, inspected == 0 else { Darwin.close(socket); throw ModernCheckFailure("Cannot bind the isolated loopback socket.") }
    return (socket, Int(UInt16(bigEndian: address.sin_port)))
}

func unusedLocalPorts(count: Int) throws -> [Int] {
    var descriptors: [Int32] = [], ports: [Int] = []
    defer { descriptors.forEach { Darwin.close($0) } }
    for _ in 0..<(count * 10) where ports.count < count {
        let (tcp, port) = try bindLocal()
        guard let (udp, _) = try? bindLocal(type: SOCK_DGRAM, port: port) else { Darwin.close(tcp); continue }
        descriptors += [tcp, udp]; ports.append(port)
    }
    guard ports.count == count else { throw ModernCheckFailure("Cannot reserve distinct local fixture ports.") }
    return ports
}

private func connectLocal(_ port: Int) throws -> Int32 {
    let socket = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard socket >= 0 else { throw ModernCheckFailure("Cannot create the explicit local request socket.") }
    configure(socket)
    _ = fcntl(socket, F_SETFL, O_NONBLOCK)
    var address = localAddress(port)
    let result = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(socket, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    if result != 0 {
        guard errno == EINPROGRESS else { Darwin.close(socket); throw ModernCheckFailure("Explicit local fixture connection failed.") }
        var descriptor = pollfd(fd: socket, events: Int16(POLLOUT), revents: 0)
        var error: Int32 = 0, size = socklen_t(MemoryLayout<Int32>.size)
        guard poll(&descriptor, 1, 2000) > 0,
              getsockopt(socket, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else {
            Darwin.close(socket); throw ModernCheckFailure("Explicit local fixture connect timed out or failed.")
        }
    }
    _ = fcntl(socket, F_SETFL, 0)
    return socket
}

private func sendAll(_ socket: Int32, _ data: Data) throws {
    try data.withUnsafeBytes { bytes in
        var offset = 0
        while offset < bytes.count {
            let count = Darwin.send(socket, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
            guard count > 0 else { throw ModernCheckFailure("Local fixture send failed.") }
            offset += count
        }
    }
}

private func receive(_ socket: Int32, count: Int) throws -> [UInt8] {
    var result = [UInt8](repeating: 0, count: count), offset = 0
    while offset < count {
        let amount = result.withUnsafeMutableBytes { Darwin.recv(socket, $0.baseAddress!.advanced(by: offset), count - offset, 0) }
        guard amount > 0 else { throw ModernCheckFailure("Local fixture response ended or exceeded its receive timeout.") }
        offset += amount
    }
    return result
}

enum NonceHTTPObservation: String, Sendable {
    case success, peerClosed, readTimeout, socksRejected, incorrectResponse
}

func nonceHTTPViaSOCKS(mixedPort: Int, originPort: Int, nonce: String, timeoutSeconds: Int = 2) async throws -> Bool {
    try await nonceHTTPObservationViaSOCKS(mixedPort: mixedPort, originPort: originPort, nonce: nonce, timeoutSeconds: timeoutSeconds) == .success
}

/// Carries the actual transport outcome, so a password negative cannot pass on an arbitrary thrown error.
func nonceHTTPObservationViaSOCKS(mixedPort: Int, originPort: Int, nonce: String, timeoutSeconds: Int = 2) async throws -> NonceHTTPObservation {
    try await Task.detached { () throws -> NonceHTTPObservation in
        let socket = try connectLocal(mixedPort)
        defer { Darwin.close(socket) }
        configure(socket, timeoutSeconds: timeoutSeconds)
        try sendAll(socket, Data([5, 1, 0]))
        guard try receive(socket, count: 2) == [5, 0] else { throw ModernCheckFailure("Generated mixed listener did not accept SOCKS5.") }
        try sendAll(socket, Data([5, 1, 0, 1, 127, 0, 0, 1, UInt8(originPort >> 8), UInt8(originPort & 255)]))
        let reply = try receive(socket, count: 4)
        guard reply[0] == 5, reply[1] == 0 else { return .socksRejected }
        switch reply[3] {
        case 1: _ = try receive(socket, count: 6)
        case 4: _ = try receive(socket, count: 18)
        case 3:
            let length = Int(try receive(socket, count: 1)[0])
            _ = try receive(socket, count: length + 2)
        default: throw ModernCheckFailure("Malformed local SOCKS5 fixture response.")
        }
        let request = "GET /nonce/\(nonce) HTTP/1.1\r\nHost: 127.0.0.1:\(originPort)\r\nConnection: close\r\n\r\n"
        try sendAll(socket, Data(request.utf8))
        let deadline = ContinuousClock.now + .seconds(8)
        var data = Data(), bytes = [UInt8](repeating: 0, count: 4096)
        while ContinuousClock.now < deadline, data.count < 65_536 {
            let count = Darwin.recv(socket, &bytes, bytes.count, 0)
            if count == 0 { break }
            if count < 0, errno == EAGAIN || errno == EWOULDBLOCK { return .readTimeout }
            guard count > 0 else { throw ModernCheckFailure("Local nonce HTTP receive failed in an unclassified transport category.") }
            data.append(contentsOf: bytes.prefix(count))
        }
        if data.isEmpty { return .peerClosed }
        let response = String(decoding: data, as: UTF8.self)
        return response.hasPrefix("HTTP/1.1 200") && response.components(separatedBy: "\r\n\r\n").last == nonce ? .success : .incorrectResponse
    }.value
}

final class LocalNonceOrigin: @unchecked Sendable {
    let port: Int
    let nonce = UUID().uuidString.lowercased()
    private let socket: Int32
    private let lock = NSLock()
    private var stopped = false
    private var finished = false
    private var received = 0
    var requestCount: Int { lock.withLock { received } }

    init() throws {
        (socket, port) = try bindLocal()
        guard Darwin.listen(socket, 16) == 0 else { Darwin.close(socket); throw ModernCheckFailure("Cannot listen for local nonce HTTP.") }
        DispatchQueue.global(qos: .utility).async { [self] in serve() }
    }

    @discardableResult func stop() async -> Bool {
        lock.withLock { stopped = true }
        let deadline = ContinuousClock.now + .seconds(3)
        while !lock.withLock({ finished }), ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(20)) }
        return lock.withLock { finished }
    }

    private func serve() {
        defer { Darwin.close(socket); lock.withLock { finished = true } }
        while !lock.withLock({ stopped }) {
            var descriptor = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 100) > 0 else { continue }
            let client = Darwin.accept(socket, nil, nil)
            guard client >= 0 else { continue }
            defer { Darwin.close(client) }
            configure(client)
            var data = Data(), bytes = [UInt8](repeating: 0, count: 2048)
            let deadline = ContinuousClock.now + .seconds(3)
            while data.count < 16_384, ContinuousClock.now < deadline {
                let count = Darwin.recv(client, &bytes, bytes.count, 0)
                guard count > 0 else { break }
                data.append(contentsOf: bytes.prefix(count))
                if data.range(of: Data("\r\n\r\n".utf8)) != nil { break }
            }
            let valid = String(decoding: data, as: UTF8.self).hasPrefix("GET /nonce/\(nonce) HTTP/1.1\r\n")
            if valid { lock.withLock { received += 1 } }
            let body = valid ? nonce : "invalid-local-fixture-request"
            let response = "HTTP/1.1 \(valid ? 200 : 404) Fixture\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
            try? sendAll(client, Data(response.utf8))
        }
    }
}
