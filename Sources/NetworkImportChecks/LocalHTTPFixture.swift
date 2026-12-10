import Foundation
import Darwin

// A deliberately tiny HTTP fixture. Binds IPv4 loopback only and never opens an outbound connection.
final class LocalHTTPFixture: @unchecked Sendable {
    let port: UInt16
    private let socketFD: Int32
    private let queue = DispatchQueue(label: "veyra.import.fixture")
    private let stopped = NSLock()
    private var isStopped = false

    convenience init(handler: @escaping @Sendable (String) -> Data) throws {
        try self.init(requestHandler: { path, _ in handler(path) })
    }

    init(requestHandler: @escaping @Sendable (String, [String: String]) -> Data) throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw FixtureError.unavailable }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        address.sin_port = 0
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0, Darwin.listen(fd, 8) == 0 else { Darwin.close(fd); throw FixtureError.unavailable }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let result = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        guard result == 0 else { Darwin.close(fd); throw FixtureError.unavailable }
        self.port = UInt16(bigEndian: address.sin_port)
        self.socketFD = fd
        queue.async { [weak self] in
            while self?.stopped.withLock({ self?.isStopped == false }) == true {
                let client = Darwin.accept(fd, nil, nil)
                guard client >= 0 else { break }
                var noSignal: Int32 = 1
                setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
                var timeout = timeval(tv_sec: 3, tv_usec: 0)
                setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                var buffer = [UInt8](repeating: 0, count: 8192)
                let count = Darwin.recv(client, &buffer, buffer.count, 0)
                if count > 0 {
                    let request = String(decoding: buffer.prefix(count), as: UTF8.self)
                    let path = request.split(separator: " ").dropFirst().first.map(String.init) ?? "/"
                    var headers: [String: String] = [:]
                    for line in request.components(separatedBy: "\r\n").dropFirst() {
                        guard let colon = line.firstIndex(of: ":") else { continue }
                        headers[String(line[..<colon]).lowercased()] = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                    }
                    let response = requestHandler(path, headers)
                    response.withUnsafeBytes { bytes in
                        var sent = 0
                        while sent < bytes.count {
                            let count = Darwin.send(client, bytes.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
                            guard count > 0 else { break }
                            sent += count
                        }
                    }
                }
                Darwin.close(client)
            }
        }
    }
    func stop() {
        let shouldStop = stopped.withLock { () -> Bool in
            guard !isStopped else { return false }; isStopped = true; return true
        }
        if shouldStop { Darwin.shutdown(socketFD, SHUT_RDWR); Darwin.close(socketFD) }
    }
    deinit { stop() }
    func url(_ path: String = "/") -> URL { URL(string: "http://127.0.0.1:\(port)\(path)")! }
    static func response(_ body: Data, status: String = "200 OK", headers: String = "") -> Data {
        Data("HTTP/1.1 \(status)\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\(headers)\r\n".utf8) + body
    }
}

enum FixtureError: Error { case unavailable, checkFailed(String) }
