import Foundation
import Darwin

public enum SystemAccessWireCodec {
    public static func encodeRequest(_ request: SystemAccessRequest) throws -> Data {
        try request.validate(); return try encode(request)
    }
    public static func decodeRequest(_ data: Data) throws -> SystemAccessRequest {
        let request: SystemAccessRequest = try decode(data)
        try request.validate(); return request
    }
    public static func encodeResponse(_ response: SystemAccessResponse) throws -> Data { try response.validate(); return try encode(response) }
    public static func decodeResponse(_ data: Data) throws -> SystemAccessResponse {
        let response: SystemAccessResponse = try decode(data)
        try response.validate()
        return response
    }
    private static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(value)
        guard !data.isEmpty, data.count <= SystemAccessLimits.maximumFrameBytes else { throw SystemAccessError.messageTooLarge }
        return data
    }
    private static func decode<T: Codable>(_ data: Data) throws -> T {
        guard !data.isEmpty, data.count <= SystemAccessLimits.maximumFrameBytes else { throw SystemAccessError.messageTooLarge }
        do {
            var shape = BoundedJSONShape(bytes: Array(data))
            try shape.validate()
            let value = try JSONDecoder().decode(T.self, from: data)
            // Codable normally silently ignores unknown fields. Do not permit future generic payload smuggling.
            let original = try JSONSerialization.jsonObject(with: data) as? NSDictionary
            let roundTrip = try JSONSerialization.jsonObject(with: encode(value)) as? NSDictionary
            guard let original, let roundTrip, original.isEqual(roundTrip) else {
                throw SystemAccessError.invalidMessage
            }
            return value
        } catch let error as SystemAccessError { throw error }
        catch { throw SystemAccessError.invalidMessage }
    }
}

/// Allocation, recursion, duplicate-key and scalar bounds are enforced BEFORE Foundation JSON decoding.
/// JSONDecoder still performs the definitive scalar grammar and type checks.
private struct BoundedJSONShape {
    let bytes: [UInt8]
    var index = 0
    mutating func validate() throws {
        try value(depth: 0); whitespace()
        guard index == bytes.count else { throw SystemAccessError.invalidMessage }
    }
    mutating func whitespace() { while index < bytes.count, [UInt8(9), 10, 13, 32].contains(bytes[index]) { index += 1 } }
    mutating func take(_ byte: UInt8) -> Bool {
        whitespace(); guard index < bytes.count, bytes[index] == byte else { return false }; index += 1; return true
    }
    mutating func string(maximum: Int = 258) throws -> String { // Includes quotes around at most 256 ASCII reference bytes.
        whitespace(); let start = index
        guard take(34) else { throw SystemAccessError.invalidMessage }
        var escaped = false
        while index < bytes.count {
            let byte = bytes[index]; index += 1
            guard index - start <= maximum else { throw SystemAccessError.messageTooLarge }
            if !escaped, byte == 34 {
                guard let result = try? JSONDecoder().decode(String.self, from: Data(bytes[start..<index])) else { throw SystemAccessError.invalidMessage }
                return result
            }
            if !escaped, byte == 92 { escaped = true } else { escaped = false }
        }
        throw SystemAccessError.invalidMessage
    }
    mutating func value(depth: Int) throws {
        guard depth <= SystemAccessLimits.maximumJSONDepth else { throw SystemAccessError.messageTooLarge }
        whitespace(); guard index < bytes.count else { throw SystemAccessError.invalidMessage }
        switch bytes[index] {
        case 123:
            index += 1; var keys = Set<String>()
            if take(125) { return }
            repeat {
                let key = try string()
                guard keys.count < 128, keys.insert(key).inserted, take(58) else { throw SystemAccessError.invalidMessage }
                try value(depth: depth + 1)
                if take(125) { return }
                guard take(44) else { throw SystemAccessError.invalidMessage }
            } while true
        case 91:
            index += 1; var count = 0
            if take(93) { return }
            repeat {
                count += 1; guard count <= 128 else { throw SystemAccessError.messageTooLarge }
                try value(depth: depth + 1)
                if take(93) { return }
                guard take(44) else { throw SystemAccessError.invalidMessage }
            } while true
        case 34: _ = try string(maximum: 24_576) // Final typed fields impose their smaller semantic UTF-8 limits.
        default:
            let start = index
            while index < bytes.count, ![UInt8(9), 10, 13, 32, 44, 93, 125].contains(bytes[index]) { index += 1 }
            guard index > start, index - start <= 32 else { throw SystemAccessError.invalidMessage }
        }
    }
}

/// Owns a close-on-exec duplicate, never changes descriptor blocking flags, and imposes a single deadline
/// on header + body. Intended for one serial request/response loop per accepted Unix-stream connection.
/// The listener path/permissions and global accepted-connection cap remain the service executable's responsibility.
public final class LengthPrefixedIPCChannel {
    private let descriptor: Int32
    private var authenticatedService: AuthenticatedSystemService?
    public init(connectedSocket: Int32) throws {
        let duplicate = fcntl(connectedSocket, F_DUPFD_CLOEXEC, 0)
        guard duplicate >= 0 else { throw SystemAccessError.connectionClosed }
        var noSignal: Int32 = 1
        guard setsockopt(duplicate, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout.size(ofValue: noSignal))) == 0 else {
            Darwin.close(duplicate); throw SystemAccessError.connectionClosed
        }
        descriptor = duplicate
    }
    deinit { Darwin.close(descriptor) }

    public func receiveRequest(authenticator: DarwinSocketPeerAuthenticator, timeoutMilliseconds: Int32 = 5_000) throws -> (request: SystemAccessRequest, peer: AuthenticatedSystemPeer) {
        _ = try authenticator.authenticate(connectedSocket: descriptor)
        let request = try SystemAccessWireCodec.decodeRequest(readFrame(timeoutMilliseconds: timeoutMilliseconds))
        let peer = try authenticator.authenticate(connectedSocket: descriptor)
        return (request, peer)
    }
    public func sendResponse(_ response: SystemAccessResponse, timeoutMilliseconds: Int32 = 5_000) throws {
        try writeFrame(SystemAccessWireCodec.encodeResponse(response), timeoutMilliseconds: timeoutMilliseconds)
    }
    /// Authenticate before sending ANY policy or ephemeral secret. Expected hashes are trusted locally,
    /// never discovered from the server. The same service audit identity is pinned for the channel lifetime.
    public func authenticateService(using authenticator: DarwinSocketServiceAuthenticator) throws -> AuthenticatedSystemService {
        let service = try authenticator.authenticate(connectedSocket: descriptor)
        if let authenticatedService, authenticatedService != service { throw SystemAccessError.peerRejected }
        authenticatedService = service; return service
    }
    public func sendRequest(_ request: SystemAccessRequest, authenticator: DarwinSocketServiceAuthenticator, timeoutMilliseconds: Int32 = 5_000) throws {
        _ = try authenticateService(using: authenticator)
        try writeFrame(SystemAccessWireCodec.encodeRequest(request), timeoutMilliseconds: timeoutMilliseconds)
    }
    public func receiveResponse(authenticator: DarwinSocketServiceAuthenticator, timeoutMilliseconds: Int32 = 5_000) throws -> SystemAccessResponse {
        _ = try authenticateService(using: authenticator)
        let response = try SystemAccessWireCodec.decodeResponse(readFrame(timeoutMilliseconds: timeoutMilliseconds))
        _ = try authenticateService(using: authenticator)
        return response
    }
    /// Transport-only/testing primitive. Production UI code MUST use the authenticator overload.
    public func sendRequest(_ request: SystemAccessRequest, timeoutMilliseconds: Int32 = 5_000) throws {
        try writeFrame(SystemAccessWireCodec.encodeRequest(request), timeoutMilliseconds: timeoutMilliseconds)
    }
    public func receiveResponse(timeoutMilliseconds: Int32 = 5_000) throws -> SystemAccessResponse {
        try SystemAccessWireCodec.decodeResponse(readFrame(timeoutMilliseconds: timeoutMilliseconds))
    }
    private func deadline(_ timeout: Int32) throws -> UInt64 {
        guard (1...30_000).contains(timeout) else { throw SystemAccessError.invalidMessage }
        return DispatchTime.now().uptimeNanoseconds + UInt64(timeout) * 1_000_000
    }
    private func wait(events: Int16, until deadline: UInt64) throws {
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw SystemAccessError.deadlineExceeded }
            let remaining = Int32(min(UInt64(Int32.max), (deadline - now + 999_999) / 1_000_000))
            var item = pollfd(fd: descriptor, events: events, revents: 0)
            let result = poll(&item, 1, remaining)
            if result < 0, errno == EINTR { continue }
            guard result >= 0 else { throw SystemAccessError.connectionClosed }
            guard result > 0 else { throw SystemAccessError.deadlineExceeded }
            if item.revents & events != 0 { return }
            throw SystemAccessError.connectionClosed
        }
    }
    private func readExactly(_ count: Int, until deadline: UInt64) throws -> Data {
        var data = Data(count: count); var offset = 0
        try data.withUnsafeMutableBytes { buffer in
            while offset < count {
                try wait(events: Int16(POLLIN), until: deadline)
                let read = recv(descriptor, buffer.baseAddress!.advanced(by: offset), count - offset, MSG_DONTWAIT)
                if read < 0, errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                guard read > 0 else { throw SystemAccessError.connectionClosed }
                offset += read
            }
        }
        return data
    }
    private func readFrame(timeoutMilliseconds: Int32) throws -> Data {
        let deadline = try deadline(timeoutMilliseconds)
        let header = try readExactly(4, until: deadline)
        let length = header.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard length > 0, length <= SystemAccessLimits.maximumFrameBytes else { throw SystemAccessError.messageTooLarge }
        return try readExactly(Int(length), until: deadline)
    }
    private func writeFrame(_ data: Data, timeoutMilliseconds: Int32) throws {
        guard !data.isEmpty, data.count <= SystemAccessLimits.maximumFrameBytes else { throw SystemAccessError.messageTooLarge }
        let deadline = try deadline(timeoutMilliseconds)
        let size = UInt32(data.count)
        var framed = Data([UInt8((size >> 24) & 255), UInt8((size >> 16) & 255), UInt8((size >> 8) & 255), UInt8(size & 255)])
        framed.append(data)
        try framed.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                try wait(events: Int16(POLLOUT), until: deadline)
                let written = Darwin.send(descriptor, buffer.baseAddress!.advanced(by: offset), buffer.count - offset, MSG_DONTWAIT)
                if written < 0, errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                guard written > 0 else { throw SystemAccessError.connectionClosed }
                offset += written
            }
        }
    }
}
