import Foundation
import Darwin
import NetworkSystemAccess

/// A single machine listener; at most eight accepted channels and fixed per-frame deadlines.
/// The channel reauthenticates the kernel audit-token/exact registered CDHash for EVERY request.
final class GuestIPCServer: @unchecked Sendable {
    private let coordinator: SystemLeaseCoordinator
    private let authenticator: DarwinSocketPeerAuthenticator
    private let listener: Int32
    private let directory: Int32
    private let connectionLock = NSLock()
    private var connectionCount = 0
    private let acceptQueue = DispatchQueue(label: "org.networkclient.system.accept", qos: .utility)

    init(store: RootOwnedSystemStore, coordinator: SystemLeaseCoordinator) throws {
        try GuestAuthority.require()
        self.coordinator = coordinator
        let registration = try store.loadClientRegistration()
        guard registration.codeHashes.count == 1 else { throw ServiceFailure.invalidInput }
        authenticator = try DarwinSocketPeerAuthenticator(registration: registration)
        directory = try RootFiles.openDirectory(ServicePaths.base + "/ipc")
        do {
            try RootFiles.directory(directory, mode: 0o711, gid: 0)
            var info = stat()
            if fstatat(directory, "service.sock", &info, AT_SYMLINK_NOFOLLOW) == 0 {
                // Root store flock already excludes another cooperating daemon. Never unlink files/links.
                guard info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == 0, info.st_gid == 0,
                      info.st_nlink == 1 else { throw ServiceFailure.unsafeFilesystem }
                try GuestAuthority.require()
                guard unlinkat(directory, "service.sock", 0) == 0 else { throw ServiceFailure.ioFailure }
            } else if errno != ENOENT { throw ServiceFailure.unsafeFilesystem }
            let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
            guard descriptor >= 0 else { throw ServiceFailure.ioFailure }
            do {
                guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
                      fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else { throw ServiceFailure.ioFailure }
                var address = try Self.address(ServicePaths.socket)
                try GuestAuthority.require()
                let bound = withUnsafePointer(to: &address) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
                }
                guard bound == 0 else { throw ServiceFailure.ioFailure }
                // World-connectable is not authorization. Data is admitted only after exact kernel identity.
                // Root-owned socket in a non-writable root directory cannot be substituted by the owner UI.
                try GuestAuthority.require()
                guard fchmodat(directory, "service.sock", 0o666, AT_SYMLINK_NOFOLLOW) == 0,
                      listen(descriptor, 8) == 0, fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
                listener = descriptor
            } catch { close(descriptor); throw error }
        } catch { close(directory); throw error }
    }
    deinit {
        // Closing does not clear protection or delete the socket pathname. A later locked owner validates it.
        close(listener); close(directory)
    }
    private func claimConnection() -> Bool {
        connectionLock.lock(); defer { connectionLock.unlock() }
        guard connectionCount < 8 else { return false }; connectionCount += 1; return true
    }
    private func releaseConnection() { connectionLock.lock(); connectionCount -= 1; connectionLock.unlock() }

    func run() async throws {
        let timer = Task.detached { [coordinator] in
            while !Task.isCancelled {
                try await Task.sleep(for: .seconds(1))
                try GuestAuthority.require()
                try await coordinator.reapExpiredLease()
            }
        }
        defer { timer.cancel() }
        while !Task.isCancelled {
            try GuestAuthority.require()
            guard let client = try await acceptNext() else { continue }
            guard fcntl(client, F_SETFD, FD_CLOEXEC) == 0, claimConnection() else { close(client); continue }
            Task.detached { [self] in
                defer { close(client); releaseConnection() }
                await handle(client)
            }
        }
    }
    private func acceptNext() async throws -> Int32? {
        try await withCheckedThrowingContinuation { continuation in
            acceptQueue.async { [self] in
                var item = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
                let result = poll(&item, 1, 250)
                if result == 0 || (result < 0 && errno == EINTR) { continuation.resume(returning: nil); return }
                guard result > 0 else { continuation.resume(throwing: ServiceFailure.ioFailure); return }
                let client = accept(listener, nil, nil)
                if client < 0 && (errno == EAGAIN || errno == EINTR) { continuation.resume(returning: nil); return }
                guard client >= 0 else { continuation.resume(throwing: ServiceFailure.ioFailure); return }
                continuation.resume(returning: client)
            }
        }
    }
    private func handle(_ descriptor: Int32) async {
        var acquisitionOwner: (peer: AuthenticatedSystemPeer, leaseID: UUID)?
        do {
            let channel = try BlockingChannelOwner(connectedSocket: descriptor)
            while !Task.isCancelled {
                let message = try await channel.receive(authenticator: authenticator,
                    timeout: acquisitionOwner == nil ? 5_000 : 30_000)
                try GuestAuthority.require()
                let response = try await coordinator.process(message.request, peer: message.peer)
                if response.error == nil {
                    switch message.request.command {
                    case .acquire, .acquireManagement, .adoptProtection:
                        if let credential = response.credential { acquisitionOwner = (message.peer, credential.leaseID) }
                    case .disconnectKeepingProtection, .unlockNetwork: acquisitionOwner = nil
                    default: break
                    }
                }
                try await channel.send(response)
            }
        } catch {
            // Never print payloads, peers, file paths, credentials, compiler errors or controller responses.
        }
        if let owner = acquisitionOwner {
            do {
                try GuestAuthority.require()
                try await coordinator.peerDisconnected(owner.peer, expectedLeaseID: owner.leaseID)
            } catch { /* Persisted armed intent remains; no unlock/reset fallback. */ }
        }
    }

    static func address(_ path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path), !bytes.contains(0) else { throw ServiceFailure.invalidInput }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size); address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            raw.copyBytes(from: bytes)
        }
        return address
    }
}
