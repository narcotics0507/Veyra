import Darwin
import Foundation

public enum SystemProxyError: LocalizedError {
    case serviceUnavailable, serviceRejected, restoreFailed
    public var errorDescription: String? {
        switch self {
        case .serviceUnavailable: "系统代理服务未运行，请重新安装 Veyra。"
        case .serviceRejected: "macOS 未能启用系统代理。"
        case .restoreFailed: "原系统代理设置的恢复尚未确认。"
        }
    }
}

public enum SystemProxySocket {
    public static let path = "/var/run/com.veyra.system-proxy.sock"
    public static let launchdSocket = "SystemProxy"
    public static let success: UInt8 = 1

    public static func connect() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SystemProxyError.serviceUnavailable }
        var fdOwned = true
        defer { if fdOwned { close(fd) } }
        configure(fd)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8CString)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        var uid: uid_t = .max, gid: gid_t = .max
        guard result == 0, getpeereid(fd, &uid, &gid) == 0, uid == 0 else {
            throw SystemProxyError.serviceUnavailable
        }
        fdOwned = false
        return fd
    }

    public static func configure(_ fd: Int32) {
        var one: Int32 = 1
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout.size(ofValue: one)))
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
    }

    public static func read(_ count: Int, from fd: Int32) -> [UInt8]? {
        var data = [UInt8](repeating: 0, count: count)
        let complete = data.withUnsafeMutableBytes { bytes in
            var offset = 0
            while offset < count {
                let amount = Darwin.read(fd, bytes.baseAddress!.advanced(by: offset), count - offset)
                if amount < 0 && errno == EINTR { continue }
                guard amount > 0 else { return false }
                offset += amount
            }
            return true
        }
        return complete ? data : nil
    }

    @discardableResult
    public static func write(_ data: [UInt8], to fd: Int32) -> Bool {
        data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let amount = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if amount < 0 && errno == EINTR { continue }
                guard amount > 0 else { return false }
                offset += amount
            }
            return true
        }
    }
}

/// The socket is scoped to one running engine. A crash closes it in the kernel.
public final class SystemProxyConnection: @unchecked Sendable {
    private let lock = NSLock()
    private var socketFD: Int32 = -1
    public init() {}
    deinit { if socketFD >= 0 { close(socketFD) } }

    public func enable(port: Int) throws {
        try lock.withLock {
            if socketFD >= 0 { return }
            guard let value = UInt16(exactly: port), value >= 1024 else { throw SystemProxyError.serviceRejected }
            let fd = try SystemProxySocket.connect()
            let request = [UInt8(value >> 8), UInt8(truncatingIfNeeded: value)]
            guard SystemProxySocket.write(request, to: fd),
                  SystemProxySocket.read(1, from: fd) == [SystemProxySocket.success] else {
                close(fd)
                throw SystemProxyError.serviceRejected
            }
            socketFD = fd
        }
    }

    public func disable() throws {
        try lock.withLock {
            let fd = socketFD
            guard fd >= 0 else { return }
            socketFD = -1
            defer { close(fd) }
            guard SystemProxySocket.write([0], to: fd),
                  SystemProxySocket.read(1, from: fd) == [SystemProxySocket.success] else {
                throw SystemProxyError.restoreFailed
            }
        }
    }

    public var active: Bool {
        lock.withLock {
            guard socketFD >= 0 else { return false }
            var info = pollfd(fd: socketFD, events: Int16(POLLIN), revents: 0)
            if poll(&info, 1, 0) == 0 { return true }
            close(socketFD)
            socketFD = -1
            return false
        }
    }
}
