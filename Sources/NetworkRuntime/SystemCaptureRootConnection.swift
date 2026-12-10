import Darwin
import Foundation
import NetworkSystemAccess

/// No caller-selectable socket/controller path. The exact root dynamic code identity is checked
/// before ANY request (including credentials) and again before its response is accepted.
actor SystemCaptureRootConnection: SystemCaptureConnection {
    static let socketPath = "/Library/Application Support/NetworkClientSystem/ipc/service.sock"
    private let socket: SystemCaptureSocket
    private let channel: LengthPrefixedIPCChannel
    private let authenticator: DarwinSocketServiceAuthenticator
    private let peer: AuthenticatedSystemService

    init(expectedCodeHashes: [Data]) throws {
        let authenticator = try DarwinSocketServiceAuthenticator(expectedCodeHashes: expectedCodeHashes)
        let socket = try SystemCaptureSocket(path: Self.socketPath)
        let peer = try socket.withDescriptor { try authenticator.authenticate(connectedSocket: $0) }
        let channel = try socket.withDescriptor { try LengthPrefixedIPCChannel(connectedSocket: $0) }
        self.authenticator = authenticator; self.socket = socket; self.peer = peer; self.channel = channel
    }

    func exchange(_ request: SystemAccessRequest) async throws -> SystemAccessResponse {
        try Task.checkCancellation()
        let socket = self.socket
        let deadline = DispatchTime.now().uptimeNanoseconds + 30_000_000_000
        func remainingMilliseconds() throws -> Int32 {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw SystemAccessError.deadlineExceeded }
            return Int32(min(30_000, (deadline - now + 999_999) / 1_000_000))
        }
        return try await withTaskCancellationHandler {
            guard try socket.withDescriptor({ try authenticator.authenticate(connectedSocket: $0) }) == peer else {
                throw SystemCaptureError.serverRejected
            }
            try channel.sendRequest(request, authenticator: authenticator, timeoutMilliseconds: remainingMilliseconds())
            let response = try channel.receiveResponse(authenticator: authenticator, timeoutMilliseconds: remainingMilliseconds())
            guard try socket.withDescriptor({ try authenticator.authenticate(connectedSocket: $0) }) == peer else {
                throw SystemCaptureError.serverRejected
            }
            return response
        } onCancel: { socket.interrupt() }
    }

    func close() { socket.close() }
}

/// Interrupting I/O never closes/recycles the descriptor until this owner explicitly closes it.
private final class SystemCaptureSocket: @unchecked Sendable {
    private let lock = NSLock()
    private var descriptor: Int32

    init(path: String) throws {
        let bytes = Array(path.utf8)
        var address = sockaddr_un()
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { throw SystemCaptureError.setupRequired }
        let descriptor = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw SystemCaptureError.setupRequired }
        var kept = false
        defer { if !kept { Darwin.close(descriptor) } }
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 else { throw SystemCaptureError.setupRequired }
        let flags = fcntl(descriptor, F_GETFL, 0)
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0 else { throw SystemCaptureError.setupRequired }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { destination in
            destination.initializeMemory(as: UInt8.self, repeating: 0)
            destination.copyBytes(from: bytes)
        }
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if result != 0 {
            guard errno == EINPROGRESS else { throw SystemCaptureError.setupRequired }
            var pending = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
            let deadline = ContinuousClock.now + .seconds(5)
            while true {
                guard ContinuousClock.now < deadline else { throw SystemCaptureError.setupRequired }
                let polled = Darwin.poll(&pending, 1, 100)
                if polled < 0, errno == EINTR { continue }
                guard polled >= 0 else { throw SystemCaptureError.setupRequired }
                if polled == 0 { continue }
                var error: Int32 = 0
                var size = socklen_t(MemoryLayout<Int32>.size)
                guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else { throw SystemCaptureError.setupRequired }
                break
            }
        }
        self.descriptor = descriptor
        kept = true
    }

    deinit { close() }

    func withDescriptor<T>(_ action: (Int32) throws -> T) throws -> T {
        try lock.withLock {
            guard descriptor >= 0 else { throw SystemAccessError.connectionClosed }
            return try action(descriptor)
        }
    }

    func interrupt() {
        lock.withLock { if descriptor >= 0 { _ = Darwin.shutdown(descriptor, SHUT_RDWR) } }
    }

    func close() {
        lock.withLock {
            guard descriptor >= 0 else { return }
            _ = Darwin.shutdown(descriptor, SHUT_RDWR)
            Darwin.close(descriptor)
            descriptor = -1
        }
    }
}
