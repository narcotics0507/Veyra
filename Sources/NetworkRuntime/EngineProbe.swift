import Foundation
import Darwin
import NetworkPolicy

/// Loopback-only probes. Never uses the system resolver or an external network address.
public enum EngineProbe {
    public static func queryTXT(name: String, port: Int, timeout: TimeInterval = 1) async throws -> String {
        try await Task.detached { try queryTXTSynchronously(name: name, port: port, timeout: timeout) }.value
    }

    public static func socksGreeting(port: Int, timeout: TimeInterval = 1) async throws {
        try await Task.detached {
            let fd = try connectLoopback(port: port, timeout: timeout)
            defer { Darwin.close(fd) }
            var greeting: [UInt8] = [5, 1, 0]
            guard Darwin.send(fd, &greeting, greeting.count, 0) == greeting.count else { throw EngineRuntimeError.readinessFailed }
            try wait(fd, events: Int16(POLLIN), timeout: timeout)
            var reply = [UInt8](repeating: 0, count: 2)
            guard Darwin.recv(fd, &reply, 2, MSG_WAITALL) == 2, reply == [5, 0] else { throw EngineRuntimeError.readinessFailed }
        }.value
    }

    public static func tcpReadiness(port: Int, timeout: TimeInterval = 1) async throws {
        try await Task.detached {
            let fd = try connectLoopback(port: port, timeout: timeout)
            Darwin.close(fd)
        }.value
    }

    public static func preflight(listeners: EngineListenSettings) throws {
        do { try LoopbackListenerAvailability.check(listeners) }
        catch is CompilerError { throw EngineRuntimeError.invalidRequest }
        catch { throw EngineRuntimeError.portUnavailable }
    }

    private static func queryTXTSynchronously(name: String, port: Int, timeout: TimeInterval) throws -> String {
        let labels = name.trimmingCharacters(in: CharacterSet(charactersIn: ".")).split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty, labels.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 63 }), name.utf8.count <= 253 else { throw EngineRuntimeError.invalidRequest }
        let id = UInt16.random(in: 1...UInt16.max)
        var packet: [UInt8] = [UInt8(id >> 8), UInt8(id & 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in labels { packet.append(UInt8(label.utf8.count)); packet.append(contentsOf: label.utf8) }
        packet.append(contentsOf: [0, 0, 16, 0, 1])
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw EngineRuntimeError.readinessFailed }
        defer { Darwin.close(fd) }
        var target = address(port)
        let connected = withUnsafePointer(to: &target) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0, Darwin.send(fd, packet, packet.count, 0) == packet.count else { throw EngineRuntimeError.readinessFailed }
        try wait(fd, events: Int16(POLLIN), timeout: timeout)
        var bytes = [UInt8](repeating: 0, count: 4096)
        let count = Darwin.recv(fd, &bytes, bytes.count, 0)
        guard count >= 12 else { throw EngineRuntimeError.readinessFailed }
        bytes = Array(bytes.prefix(count))
        guard word(bytes, 0) == Int(id), bytes[2] & 0x80 != 0, bytes[2] & 0x02 == 0, bytes[3] & 15 == 0 else { throw EngineRuntimeError.readinessFailed }
        var cursor = 12
        for _ in 0..<word(bytes, 4) { try skipName(bytes, &cursor); cursor += 4; guard cursor <= count else { throw EngineRuntimeError.readinessFailed } }
        for _ in 0..<word(bytes, 6) {
            try skipName(bytes, &cursor)
            guard cursor + 10 <= count else { throw EngineRuntimeError.readinessFailed }
            let type = word(bytes, cursor), length = word(bytes, cursor + 8)
            cursor += 10
            guard cursor + length <= count else { throw EngineRuntimeError.readinessFailed }
            if type == 16 {
                let end = cursor + length
                var value: [UInt8] = []
                while cursor < end {
                    let segment = Int(bytes[cursor]); cursor += 1
                    guard cursor + segment <= end else { throw EngineRuntimeError.readinessFailed }
                    value.append(contentsOf: bytes[cursor..<(cursor + segment)]); cursor += segment
                }
                guard let text = String(bytes: value, encoding: .utf8) else { throw EngineRuntimeError.readinessFailed }
                return text
            }
            cursor += length
        }
        throw EngineRuntimeError.readinessFailed
    }

    private static func word(_ bytes: [UInt8], _ offset: Int) -> Int { Int(bytes[offset]) << 8 | Int(bytes[offset + 1]) }
    private static func skipName(_ bytes: [UInt8], _ cursor: inout Int) throws {
        var labels = 0
        while cursor < bytes.count {
            let length = Int(bytes[cursor]); cursor += 1
            if length == 0 { return }
            if length & 0xc0 == 0xc0 {
                guard cursor < bytes.count else { break }; cursor += 1; return
            }
            guard length <= 63, cursor + length <= bytes.count, labels < 128 else { break }
            cursor += length; labels += 1
        }
        throw EngineRuntimeError.readinessFailed
    }
    private static func address(_ port: Int) -> sockaddr_in {
        var value = sockaddr_in(); value.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        value.sin_family = sa_family_t(AF_INET); value.sin_port = UInt16(clamping: port).bigEndian
        value.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1")); return value
    }
    private static func connectLoopback(port: Int, timeout: TimeInterval) throws -> Int32 {
        guard (1...65535).contains(port) else { throw EngineRuntimeError.invalidRequest }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw EngineRuntimeError.readinessFailed }
        var noSignal: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        var target = address(port)
        let result = withUnsafePointer(to: &target) { pointer in pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        do {
            if result != 0 {
                guard errno == EINPROGRESS else { throw EngineRuntimeError.readinessFailed }
                try wait(fd, events: Int16(POLLOUT), timeout: timeout)
                var error: Int32 = 0; var size = socklen_t(MemoryLayout<Int32>.size)
                guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else { throw EngineRuntimeError.readinessFailed }
            }
            // Keep reads nonblocking; a partial SOCKS response fails rather than exceeding its deadline.
            return fd
        } catch { Darwin.close(fd); throw error }
    }
    private static func wait(_ fd: Int32, events: Int16, timeout: TimeInterval) throws {
        var descriptor = pollfd(fd: fd, events: events, revents: 0)
        guard poll(&descriptor, 1, Int32(max(1, min(timeout, 10) * 1000))) > 0, descriptor.revents & events != 0 else { throw EngineRuntimeError.readinessFailed }
    }
}
