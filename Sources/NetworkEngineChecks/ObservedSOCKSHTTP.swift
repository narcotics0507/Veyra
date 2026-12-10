import Foundation
import Darwin

/// Unlike the older smoke-test client, this client distinguishes a real peer EOF/reset
/// from deadlines, malformed SOCKS frames, DNS failures and arbitrary socket errors.
enum SOCKSPolicyClosure: Error, CustomStringConvertible {
    case eof, reset, reply(UInt8)

    var description: String {
        switch self {
        case .eof: return "peer-EOF"
        case .reset: return "peer-ECONNRESET"
        case .reply(let code): return "SOCKS-REP-\(code)"
        }
    }

    var isExpectedPolicyRejection: Bool {
        switch self {
        case .eof, .reset, .reply(2): return true
        default: return false
        }
    }
}

struct ObservedSOCKSHTTP {
    let response: String
    let closure: SOCKSPolicyClosure?
    let stage: String
    let connectSentAt: UInt64
    let connectReplyAt: UInt64?
    let completedAt: UInt64

    var isPolicyRejection: Bool { response.isEmpty && closure?.isExpectedPolicyRejection == true }
    var outcome: String { closure.map { "\($0)@\(stage)" } ?? "HTTP-response" }
}

/// A single absolute six-second deadline covers the whole flow. The target hostname
/// is sent verbatim with ATYP=3; the harness never asks system DNS to resolve it.
/// Numeric controls use ATYP=1 and are restricted to the same loopback origin.
func observedSOCKSHTTP(port: Int, domain: String, destinationPort: Int, path: String,
                       numericLoopback: Bool = false) throws -> ObservedSOCKSHTTP {
    let fd = try connectLoopback(port, timeout: 2)
    defer { Darwin.close(fd) }
    let deadline = DispatchTime.now().uptimeNanoseconds + 6_000_000_000
    var stage = "greeting"
    var connectSentAt: UInt64 = 0
    var connectReplyAt: UInt64?

    func ready(_ event: Int16) throws {
        let now = DispatchTime.now().uptimeNanoseconds
        guard now < deadline else { throw CheckFailure("Observed SOCKS absolute deadline at \(stage)") }
        let milliseconds = Int32(min((deadline - now) / 1_000_000 + 1, UInt64(Int32.max)))
        var descriptor = pollfd(fd: fd, events: event, revents: 0)
        guard poll(&descriptor, 1, milliseconds) > 0 else {
            throw CheckFailure("Observed SOCKS poll/deadline at \(stage) (errno \(errno))")
        }
    }

    func send(_ bytes: [UInt8]) throws {
        var sent = 0
        while sent < bytes.count {
            try ready(Int16(POLLOUT))
            let count = bytes.withUnsafeBytes {
                Darwin.send(fd, $0.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
            }
            if count < 0, errno == ECONNRESET { throw SOCKSPolicyClosure.reset }
            // EPIPE alone is not evidence of policy REJECT and intentionally fails.
            guard count > 0 else { throw CheckFailure("Observed SOCKS send at \(stage) (errno \(errno))") }
            sent += count
        }
    }

    func receive(_ count: Int) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        var received = 0
        while received < count {
            try ready(Int16(POLLIN))
            let amount = bytes.withUnsafeMutableBytes {
                Darwin.recv(fd, $0.baseAddress!.advanced(by: received), count - received, 0)
            }
            if amount <= 0, received > 0 { throw CheckFailure("Truncated observed SOCKS frame at \(stage)") }
            if amount == 0 { throw SOCKSPolicyClosure.eof }
            if amount < 0, errno == ECONNRESET { throw SOCKSPolicyClosure.reset }
            guard amount > 0 else { throw CheckFailure("Observed SOCKS receive at \(stage) (errno \(errno))") }
            received += amount
        }
        return bytes
    }

    do {
        try send([5, 1, 0])
        guard try receive(2) == [5, 0] else { throw CheckFailure("Observed SOCKS greeting rejected") }
        let address: [UInt8]
        if numericLoopback {
            guard domain == "127.0.0.1" else { throw CheckFailure("Non-loopback numeric SOCKS control forbidden") }
            address = [1, 127, 0, 0, 1]
        } else {
            guard !domain.isEmpty, domain.utf8.count <= 255 else { throw CheckFailure("Invalid observed SOCKS hostname") }
            address = [3, UInt8(domain.utf8.count)] + Array(domain.utf8)
        }
        stage = "CONNECT-send"
        connectSentAt = DispatchTime.now().uptimeNanoseconds
        try send([5, 1, 0] + address + [UInt8(destinationPort >> 8), UInt8(destinationPort & 255)])
        stage = "CONNECT-reply"
        let reply = try receive(4)
        guard reply[0] == 5, reply[2] == 0 else { throw CheckFailure("Malformed observed SOCKS reply") }
        if reply[1] != 0 { throw SOCKSPolicyClosure.reply(reply[1]) }
        switch reply[3] {
        case 1: _ = try receive(6)
        case 4: _ = try receive(18)
        case 3:
            let size = try receive(1)
            _ = try receive(Int(size[0]) + 2)
        default: throw CheckFailure("Malformed observed SOCKS bind address")
        }
        connectReplyAt = DispatchTime.now().uptimeNanoseconds
        stage = "HTTP-send"
        try send(Array("GET /\(path) HTTP/1.1\r\nHost: \(domain)\r\nConnection: close\r\n\r\n".utf8))
        stage = "HTTP-response"
        var bytes: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 4096)
        while bytes.count < 65_536 {
            try ready(Int16(POLLIN))
            let count = Darwin.recv(fd, &buffer, buffer.count, 0)
            if count == 0 {
                if bytes.isEmpty { throw SOCKSPolicyClosure.eof }
                return ObservedSOCKSHTTP(response: String(decoding: bytes, as: UTF8.self), closure: nil,
                                         stage: stage, connectSentAt: connectSentAt, connectReplyAt: connectReplyAt,
                                         completedAt: DispatchTime.now().uptimeNanoseconds)
            }
            if count < 0, errno == ECONNRESET, bytes.isEmpty { throw SOCKSPolicyClosure.reset }
            guard count > 0 else { throw CheckFailure("Observed HTTP receive failed (errno \(errno)); bytes=\(bytes.count)") }
            bytes += buffer.prefix(count)
        }
        throw CheckFailure("Oversized observed HTTP response")
    } catch let closure as SOCKSPolicyClosure {
        guard stage == "CONNECT-reply" || stage == "HTTP-send" || stage == "HTTP-response" else {
            throw CheckFailure("Unexpected \(closure) at \(stage), not policy rejection")
        }
        return ObservedSOCKSHTTP(response: "", closure: closure, stage: stage,
                                 connectSentAt: connectSentAt, connectReplyAt: connectReplyAt,
                                 completedAt: DispatchTime.now().uptimeNanoseconds)
    }
}
