import Foundation
import Darwin

struct CheckFailure: Error, CustomStringConvertible, Sendable {
    let description: String
    init(_ description: String) { self.description = description }
}

private func socketError(_ operation: String) -> CheckFailure {
    CheckFailure("\(operation) failed (errno \(errno))")
}

func loopbackAddress(_ port: Int) -> sockaddr_in {
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = UInt16(port).bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    return address
}

func configureSocket(_ fd: Int32, timeout: Int = 4) {
    var noSignal: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
    var interval = timeval(tv_sec: timeout, tv_usec: 0)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &interval, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &interval, socklen_t(MemoryLayout<timeval>.size))
}

func bindLoopback(type: Int32, port: Int = 0) throws -> (Int32, Int) {
    let fd = Darwin.socket(AF_INET, type, 0)
    guard fd >= 0 else { throw socketError("socket") }
    configureSocket(fd)
    var address = loopbackAddress(port)
    let result = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard result == 0 else { Darwin.close(fd); throw socketError("bind loopback") }
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
    }
    if type == SOCK_STREAM, listen(fd, 16) != 0 {
        Darwin.close(fd); throw socketError("listen")
    }
    return (fd, Int(UInt16(bigEndian: address.sin_port)))
}

func freeEnginePort(excluding: Set<Int>) throws -> Int {
    for _ in 0..<30 {
        let (tcp, port) = try bindLoopback(type: SOCK_STREAM)
        defer { Darwin.close(tcp) }
        guard !excluding.contains(port), port >= 1024 else { continue }
        if let (udp, _) = try? bindLoopback(type: SOCK_DGRAM, port: port) {
            Darwin.close(udp)
            return port
        }
    }
    throw CheckFailure("Unable to reserve a free TCP+UDP loopback port")
}

func connectLoopback(_ port: Int, timeout: Int = 5) throws -> Int32 {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw socketError("socket") }
    configureSocket(fd, timeout: timeout)
    var address = loopbackAddress(port)
    let result = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard result == 0 else { Darwin.close(fd); throw socketError("connect loopback") }
    return fd
}

func writeSocket(_ fd: Int32, _ bytes: [UInt8]) throws {
    var sent = 0
    while sent < bytes.count {
        let count = bytes.withUnsafeBytes { buffer in
            Darwin.send(fd, buffer.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
        }
        guard count > 0 else { throw socketError("send") }
        sent += count
    }
}

func readSocket(_ fd: Int32, count: Int) throws -> [UInt8] {
    guard count >= 0, count <= 65_535 else { throw CheckFailure("Oversized fixture frame") }
    var bytes = [UInt8](repeating: 0, count: count)
    var received = 0
    while received < count {
        let amount = bytes.withUnsafeMutableBytes { buffer in
            Darwin.recv(fd, buffer.baseAddress!.advanced(by: received), count - received, 0)
        }
        guard amount > 0 else { throw socketError("receive exact frame") }
        received += amount
    }
    return bytes
}

func readHeaders(_ fd: Int32) throws -> [UInt8] {
    var result: [UInt8] = []
    while result.count < 16_384 {
        result += try readSocket(fd, count: 1)
        if result.suffix(4).elementsEqual([13, 10, 13, 10]) { return result }
    }
    throw CheckFailure("Oversized HTTP headers")
}

final class TCPFixture: @unchecked Sendable {
    let port: Int
    private let fd: Int32
    private let lock = NSLock()
    private var stopped = false
    private let group = DispatchGroup()
    private let handler: @Sendable (Int32) -> Void

    init(handler: @escaping @Sendable (Int32) -> Void) throws {
        (fd, port) = try bindLoopback(type: SOCK_STREAM)
        self.handler = handler
        group.enter()
        DispatchQueue.global().async { [self] in
            defer { group.leave() }
            while !lock.withLock({ stopped }) {
                var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                guard poll(&descriptor, 1, 100) > 0 else { continue }
                let client = accept(fd, nil, nil)
                guard client >= 0 else { continue }
                configureSocket(client)
                group.enter()
                DispatchQueue.global().async { [self] in
                    defer { Darwin.close(client); group.leave() }
                    handler(client)
                }
            }
        }
    }

    func stop() {
        let first = lock.withLock { () -> Bool in
            guard !stopped else { return false }
            stopped = true
            return true
        }
        guard first else { return }
        _ = group.wait(timeout: .now() + 6)
        Darwin.close(fd)
    }
}

enum DNSFixtureMode: Sendable {
    case answer(ttl: UInt32), nxdomain, servfail, discard
}

struct DNSReply: Sendable {
    let rcode: Int
    let answerTTLs: [UInt32]
    let ipv4Answers: [String]
}

private func word(_ bytes: [UInt8], _ at: Int) -> Int {
    Int(bytes[at]) << 8 | Int(bytes[at + 1])
}

private func wireWord(_ value: Int) -> [UInt8] { [UInt8((value >> 8) & 255), UInt8(value & 255)] }
private func wireDWord(_ value: UInt32) -> [UInt8] {
    [UInt8((value >> 24) & 255), UInt8((value >> 16) & 255), UInt8((value >> 8) & 255), UInt8(value & 255)]
}

private func dnsQuestion(_ bytes: [UInt8]) throws -> (name: String, end: Int, type: Int) {
    guard bytes.count >= 17, word(bytes, 4) == 1 else { throw CheckFailure("Malformed DNS fixture question") }
    var at = 12
    var labels: [String] = []
    while at < bytes.count {
        let length = Int(bytes[at]); at += 1
        if length == 0 { break }
        guard length <= 63, at + length <= bytes.count else { throw CheckFailure("Invalid DNS label") }
        labels.append(String(decoding: bytes[at..<(at + length)], as: UTF8.self))
        at += length
    }
    guard at + 4 <= bytes.count else { throw CheckFailure("Truncated DNS question") }
    return (labels.joined(separator: ".").lowercased(), at + 4, word(bytes, at))
}

private func skipDNSName(_ bytes: [UInt8], from start: Int) throws -> Int {
    var at = start
    for _ in 0..<128 {
        guard at < bytes.count else { throw CheckFailure("Truncated DNS name") }
        let length = Int(bytes[at]); at += 1
        if length == 0 { return at }
        if length & 0xc0 == 0xc0 {
            guard at < bytes.count else { throw CheckFailure("Truncated DNS pointer") }
            return at + 1
        }
        guard length <= 63, at + length <= bytes.count else { throw CheckFailure("Bad DNS label") }
        at += length
    }
    throw CheckFailure("Unbounded DNS name")
}

func dnsQuery(port: Int, name: String, tcp: Bool = false, timeout: Int = 8) throws -> DNSReply {
    let id = UInt16.random(in: 1...65535)
    var request = wireWord(Int(id)) + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") {
        guard label.utf8.count <= 63 else { throw CheckFailure("Query label too long") }
        request += [UInt8(label.utf8.count)] + Array(label.utf8)
    }
    request += [0, 0, 1, 0, 1]
    let response: [UInt8]
    if tcp {
        let fd = try connectLoopback(port, timeout: timeout)
        defer { Darwin.close(fd) }
        try writeSocket(fd, wireWord(request.count) + request)
        let size = try readSocket(fd, count: 2)
        response = try readSocket(fd, count: word(size, 0))
    } else {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw socketError("DNS socket") }
        defer { Darwin.close(fd) }
        configureSocket(fd, timeout: timeout)
        var address = loopbackAddress(port)
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { pointer in
                request.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, pointer, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
        }
        guard result == request.count else { throw socketError("DNS send") }
        var buffer = [UInt8](repeating: 0, count: 65_535)
        let count = recv(fd, &buffer, buffer.count, 0)
        guard count >= 12 else { throw socketError("DNS receive") }
        response = Array(buffer.prefix(count))
    }
    guard response.count >= 12, word(response, 0) == Int(id), response[2] & 0x80 != 0 else {
        throw CheckFailure("DNS response ID/QR mismatch")
    }
    var at = try dnsQuestion(response).end
    var ttls: [UInt32] = []
    var addresses: [String] = []
    for _ in 0..<word(response, 6) {
        at = try skipDNSName(response, from: at)
        guard at + 10 <= response.count else { throw CheckFailure("Truncated DNS answer") }
        let type = word(response, at)
        let ttl = response[(at + 4)..<(at + 8)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let length = word(response, at + 8)
        at += 10
        guard at + length <= response.count else { throw CheckFailure("Truncated DNS data") }
        if type == 1, length == 4 {
            ttls.append(ttl)
            addresses.append(response[at..<(at + 4)].map(String.init).joined(separator: "."))
        }
        at += length
    }
    return DNSReply(rcode: Int(response[3] & 15), answerTTLs: ttls, ipv4Answers: addresses)
}

struct DNSObservation: Sendable {
    let name: String
    let type: Int
    let tcp: Bool
    let uptimeNanoseconds: UInt64
}

final class DNSFixture: @unchecked Sendable {
    let port: Int
    private let udp: Int32
    private let tcp: Int32
    private let lock = NSLock()
    private var stopped = false
    private var counts: [String: Int] = [:]
    private var countsTCP: [String: Int] = [:]
    private var observations: [DNSObservation] = []
    private let modes: [String: DNSFixtureMode]
    private let defaultMode: DNSFixtureMode
    private let group = DispatchGroup()

    init(modes: [String: DNSFixtureMode] = [:], defaultMode: DNSFixtureMode = .answer(ttl: 30)) throws {
        (udp, port) = try bindLoopback(type: SOCK_DGRAM)
        do { (tcp, _) = try bindLoopback(type: SOCK_STREAM, port: port) }
        catch { Darwin.close(udp); throw error }
        self.modes = modes
        self.defaultMode = defaultMode
        for tcpMode in [false, true] {
            group.enter()
            DispatchQueue.global().async { [self] in
                defer { group.leave() }
                let fd = tcpMode ? tcp : udp
                while !lock.withLock({ stopped }) {
                    var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                    guard poll(&descriptor, 1, 100) > 0 else { continue }
                    if tcpMode {
                        let client = accept(fd, nil, nil)
                        guard client >= 0 else { continue }
                        configureSocket(client, timeout: 3)
                        defer { Darwin.close(client) }
                        do {
                            let size = try readSocket(client, count: 2)
                            let request = try readSocket(client, count: word(size, 0))
                            if let reply = try reply(to: request, tcp: true) {
                                try writeSocket(client, wireWord(reply.count) + reply)
                            }
                        } catch { /* Fixture records malformed requests as no response. */ }
                    } else {
                        var source = sockaddr_in()
                        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
                        var buffer = [UInt8](repeating: 0, count: 4096)
                        let count = withUnsafeMutablePointer(to: &source) {
                            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) }
                        }
                        guard count > 0, let reply = try? reply(to: Array(buffer.prefix(count)), tcp: false) else { continue }
                        withUnsafePointer(to: &source) {
                            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { destination in
                                _ = reply.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, destination, length) }
                            }
                        }
                    }
                }
            }
        }
    }

    private func reply(to request: [UInt8], tcp: Bool) throws -> [UInt8]? {
        let question = try dnsQuestion(request)
        lock.withLock {
            counts[question.name, default: 0] += 1
            if tcp { countsTCP[question.name, default: 0] += 1 }
            observations.append(DNSObservation(name: question.name, type: question.type, tcp: tcp,
                                               uptimeNanoseconds: DispatchTime.now().uptimeNanoseconds))
        }
        let mode = modes.keys.sorted { $0.count > $1.count }.first {
            question.name == $0 || question.name.hasSuffix("." + $0)
        }.flatMap { modes[$0] } ?? defaultMode
        let rcode: Int
        let ttl: UInt32?
        switch mode {
        case .discard: return nil // Bound UDP socket consumes the packet without an ICMP rejection.
        case .nxdomain: rcode = 3; ttl = nil
        case .servfail: rcode = 2; ttl = nil
        case .answer(let value): rcode = 0; ttl = question.type == 1 ? value : nil
        }
        var response = Array(request.prefix(2)) + [0x81, UInt8(0x80 | rcode), 0, 1]
        response += wireWord(ttl == nil ? 0 : 1) + [0, 0, 0, 0]
        response += request[12..<question.end]
        if let ttl { response += [0xc0, 0x0c, 0, 1, 0, 1] + wireDWord(ttl) + [0, 4, 127, 0, 0, 1] }
        return response
    }

    func snapshot() -> [DNSObservation] { lock.withLock { observations } }

    func count(suffix: String, tcpOnly: Bool = false) -> Int {
        lock.withLock {
            (tcpOnly ? countsTCP : counts).filter { $0.key == suffix || $0.key.hasSuffix("." + suffix) }.values.reduce(0, +)
        }
    }

    func stop() {
        let first = lock.withLock { () -> Bool in
            guard !stopped else { return false }; stopped = true; return true
        }
        guard first else { return }
        _ = group.wait(timeout: .now() + 5)
        Darwin.close(udp); Darwin.close(tcp)
    }
}

final class HTTPObservations: @unchecked Sendable {
    private let lock = NSLock()
    private var paths: [String] = []
    private var contacts: [UInt64] = []
    func recordContact() { lock.withLock { contacts.append(DispatchTime.now().uptimeNanoseconds) } }
    func contactTimes() -> [UInt64] { lock.withLock { contacts } }
    func record(_ headers: String) { lock.withLock { paths.append(headers.components(separatedBy: "\r\n").first ?? "") } }
    func count(containing value: String) -> Int { lock.withLock { paths.filter { $0.contains(value) }.count } }
}

struct SOCKSObservation: Sendable {
    let destination: String
    let port: Int
    let authenticated: Bool
}

final class SOCKSObservations: @unchecked Sendable {
    private let lock = NSLock()
    private var records: [SOCKSObservation] = []
    func record(_ record: SOCKSObservation) { lock.withLock { records.append(record) } }
    func snapshot() -> [SOCKSObservation] { lock.withLock { records } }
}

func makeHTTPFixture(nonce: String, observations: HTTPObservations) throws -> TCPFixture {
    try TCPFixture { fd in
        observations.recordContact()
        do {
            let headers = String(decoding: try readHeaders(fd), as: UTF8.self)
            observations.record(headers)
            let body = "origin-\(nonce)"
            try writeSocket(fd, Array("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8))
        } catch { }
    }
}

func makeSOCKSFixture(originPort: Int, allowedDomain: String, username: String, password: String,
                      observations: SOCKSObservations) throws -> TCPFixture {
    try TCPFixture { fd in
        do {
            let greeting = try readSocket(fd, count: 2)
            guard greeting[0] == 5 else { return }
            let methods = try readSocket(fd, count: Int(greeting[1]))
            guard methods.contains(2) else { try writeSocket(fd, [5, 255]); return }
            try writeSocket(fd, [5, 2])
            let authentication = try readSocket(fd, count: 2)
            guard authentication[0] == 1 else { return }
            let user = String(decoding: try readSocket(fd, count: Int(authentication[1])), as: UTF8.self)
            let size = try readSocket(fd, count: 1)
            let secret = String(decoding: try readSocket(fd, count: Int(size[0])), as: UTF8.self)
            guard user == username, secret == password else { try writeSocket(fd, [1, 1]); return }
            try writeSocket(fd, [1, 0])
            let request = try readSocket(fd, count: 4)
            guard request[0] == 5, request[1] == 1 else { return }
            let destination: String
            switch request[3] {
            case 1: destination = try readSocket(fd, count: 4).map(String.init).joined(separator: ".")
            case 3:
                let size = try readSocket(fd, count: 1)
                destination = String(decoding: try readSocket(fd, count: Int(size[0])), as: UTF8.self)
            default: return
            }
            let portBytes = try readSocket(fd, count: 2)
            let port = word(portBytes, 0)
            observations.record(SOCKSObservation(destination: destination, port: port, authenticated: true))
            guard port == originPort, destination == allowedDomain || destination == "127.0.0.1" else {
                try writeSocket(fd, [5, 2, 0, 1, 127, 0, 0, 1, 0, 0]); return
            }
            let origin = try connectLoopback(originPort)
            defer { Darwin.close(origin) }
            try writeSocket(fd, [5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            try writeSocket(origin, try readHeaders(fd))
            var response: [UInt8] = []
            var buffer = [UInt8](repeating: 0, count: 4096)
            while response.count < 65_536 {
                let count = recv(origin, &buffer, buffer.count, 0)
                if count <= 0 { break }
                response += buffer.prefix(count)
            }
            try writeSocket(fd, response)
        } catch { }
    }
}

func mixedHTTP(port: Int, domain: String, destinationPort: Int, path: String) throws -> String {
    let fd = try connectLoopback(port, timeout: 8)
    defer { Darwin.close(fd) }
    try writeSocket(fd, [5, 1, 0])
    guard try readSocket(fd, count: 2) == [5, 0] else { throw CheckFailure("Mixed SOCKS greeting rejected") }
    guard domain.utf8.count <= 255 else { throw CheckFailure("SOCKS domain too long") }
    try writeSocket(fd, [5, 1, 0, 3, UInt8(domain.utf8.count)] + Array(domain.utf8) + wireWord(destinationPort))
    let response = try readSocket(fd, count: 4)
    guard response[0] == 5, response[1] == 0 else { throw CheckFailure("Mixed SOCKS connect rejected (reply \(response[1]))") }
    switch response[3] {
    case 1: _ = try readSocket(fd, count: 6)
    case 4: _ = try readSocket(fd, count: 18)
    case 3:
        let length = try readSocket(fd, count: 1)
        _ = try readSocket(fd, count: Int(length[0]) + 2)
    default: throw CheckFailure("Invalid SOCKS bind address")
    }
    try writeSocket(fd, Array("GET /\(path) HTTP/1.1\r\nHost: \(domain)\r\nConnection: close\r\n\r\n".utf8))
    var bytes: [UInt8] = []
    var buffer = [UInt8](repeating: 0, count: 4096)
    while bytes.count < 65_536 {
        let count = recv(fd, &buffer, buffer.count, 0)
        if count == 0 { break }
        guard count > 0 else { throw socketError("HTTP response") }
        bytes += buffer.prefix(count)
    }
    return String(decoding: bytes, as: UTF8.self)
}
