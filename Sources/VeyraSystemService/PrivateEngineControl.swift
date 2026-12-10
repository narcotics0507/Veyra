import Foundation
import Darwin
import NetworkPolicy
import CSystemTun

struct PrivateEngineHealth: Sendable {
    let mihomoIdentityVerified: Bool
    let coreDNSIdentityVerified: Bool
    let controllerVerified: Bool
    let generationDNSVerified: Bool
    var ready: Bool { mihomoIdentityVerified && coreDNSIdentityVerified && controllerVerified && generationDNSVerified }
}

enum PrivateEngineControl {
    enum Read: Sendable {
        case version, connections
        /// Constructed ONLY from the actor's ACTUALLY APPLIED default proxy, never a request-selected node.
        case appliedDefaultProxyDelay(UUID)
        var path: String {
            switch self {
            case .version: return "/version"
            case .connections: return "/connections"
            case .appliedDefaultProxyDelay(let id):
                return "/proxies/proxy-" + id.uuidString.lowercased() +
                    "/delay?url=https%3A%2F%2Fwww.google.com%2Fgenerate_204&timeout=11000"
            }
        }
        var timeoutNanoseconds: UInt64 {
            if case .appliedDefaultProxyDelay = self { return 12_000_000_000 }
            return 2_000_000_000
        }
    }

    /// A fixed private Unix HTTP GET, never a URL/method/header/body forwarding primitive.
    /// The server kernel UID AND PID must be the exact unreaped Mihomo child before any read.
    static func read(_ operation: Read, child: Int32, identity: EngineIdentity) throws -> [String: Any] {
        try GuestAuthority.require()
        guard veyratun_child_matches(child, identity.uid, identity.gid, VEYRATUN_ROLE_MIHOMO) == 0 else { throw ServiceFailure.childFailed }
        try validateSocketDirectory(identity: identity)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ServiceFailure.controllerUnavailable }; defer { close(fd) }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw ServiceFailure.controllerUnavailable }
        let deadline = DispatchTime.now().uptimeNanoseconds + operation.timeoutNanoseconds
        var address = try GuestIPCServer.address(SystemRuntimeBinding.controllerSocketPath)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        if connected != 0 {
            guard errno == EINPROGRESS else { throw ServiceFailure.controllerUnavailable }
            try wait(fd, Int16(POLLOUT), deadline: deadline)
            var error: Int32 = 0, length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0, error == 0 else { throw ServiceFailure.controllerUnavailable }
        }
        var uid: uid_t = 0, gid: gid_t = 0, pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        guard getpeereid(fd, &uid, &gid) == 0, uid == identity.uid, gid == identity.gid,
              getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0, pid == child,
              veyratun_child_matches(child, identity.uid, identity.gid, VEYRATUN_ROLE_MIHOMO) == 0 else { throw ServiceFailure.controllerUnavailable }
        var noSignal: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size)) == 0 else { throw ServiceFailure.controllerUnavailable }
        let request = Data("GET \(operation.path) HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".utf8)
        try request.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                try wait(fd, Int16(POLLOUT), deadline: deadline)
                let written = send(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset, MSG_DONTWAIT)
                if written < 0, errno == EINTR || errno == EAGAIN { continue }
                guard written > 0 else { throw ServiceFailure.controllerUnavailable }; offset += written
            }
        }
        var parser = BoundedHTTPResponse(), buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            try wait(fd, Int16(POLLIN), deadline: deadline)
            let count = recv(fd, &buffer, buffer.count, MSG_DONTWAIT)
            if count < 0, errno == EINTR || errno == EAGAIN { continue }
            guard count >= 0 else { throw ServiceFailure.controllerUnavailable }
            if count == 0 {
                guard veyratun_child_matches(child, identity.uid, identity.gid, VEYRATUN_ROLE_MIHOMO) == 0 else { throw ServiceFailure.childFailed }
                return try decodeObject(parser.finish())
            }
            if let body = try parser.append(Data(buffer.prefix(count))) {
                guard veyratun_child_matches(child, identity.uid, identity.gid, VEYRATUN_ROLE_MIHOMO) == 0 else { throw ServiceFailure.childFailed }
                return try decodeObject(body)
            }
        }
    }
    private static func decodeObject(_ body: Data) throws -> [String: Any] {
        guard !body.isEmpty, body.count <= BoundedHTTPResponse.maximumBody,
              let value = try JSONSerialization.jsonObject(with: body) as? [String: Any] else { throw ServiceFailure.controllerUnavailable }
        return value
    }
    private static func validateSocketDirectory(identity: EngineIdentity) throws {
        let parent = try RootFiles.openDirectory(ServicePaths.base); defer { close(parent) }
        let directory = openat(parent, "control", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw ServiceFailure.unsafeFilesystem }; defer { close(directory) }
        var info = stat(), fs = statfs()
        guard fstat(directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == 0, info.st_gid == identity.gid, info.st_mode & 0o7777 == 0o730,
              fstatfs(directory, &fs) == 0, fs.f_flags & UInt32(MNT_LOCAL) != 0,
              fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) == 0 else { throw ServiceFailure.unsafeFilesystem }
        try RootFiles.noACL(directory)
        guard fstatat(directory, "core.sock", &info, AT_SYMLINK_NOFOLLOW) == 0,
              info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == identity.uid, info.st_gid == identity.gid else { throw ServiceFailure.unsafeFilesystem }
    }
    static func wait(_ fd: Int32, _ events: Int16, deadline: UInt64 = DispatchTime.now().uptimeNanoseconds + 2_000_000_000) throws {
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw ServiceFailure.controllerUnavailable }
            var item = pollfd(fd: fd, events: events, revents: 0)
            let result = poll(&item, 1, Int32(min((deadline - now + 999_999) / 1_000_000, 2000)))
            if result == 0 || (result < 0 && errno == EINTR) { continue }
            guard result > 0, item.revents & events != 0 || (events == Int16(POLLIN) && item.revents & Int16(POLLHUP) != 0) else { throw ServiceFailure.controllerUnavailable }; return
        }
    }

    static func verifyProxyListeners(_ listeners: EngineListenSettings) throws {
        for port in listeners.proxyPorts {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw ServiceFailure.controllerUnavailable }
            defer { close(fd) }
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
                throw ServiceFailure.controllerUnavailable
            }
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = UInt16(port).bigEndian
            address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            let result = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if result == 0 { continue }
            guard errno == EINPROGRESS else { throw ServiceFailure.controllerUnavailable }
            try wait(fd, Int16(POLLOUT), deadline: DispatchTime.now().uptimeNanoseconds + 500_000_000)
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0, error == 0 else {
                throw ServiceFailure.controllerUnavailable
            }
        }
    }

    /// Random per-generation TXT readiness is checked through BOTH CoreDNS and Mihomo DNS listeners.
    /// No arbitrary DNS name or destination can be supplied through the service's health/test API.
    static func verifyDNS(_ generation: PreparedGeneration) throws {
        for port in [generation.listeners.coreDNSPort, generation.listeners.mihomoDNSPort] {
            let fd = socket(AF_INET, SOCK_DGRAM, 0)
            guard fd >= 0 else { throw ServiceFailure.controllerUnavailable }; defer { close(fd) }
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw ServiceFailure.controllerUnavailable }
            var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET); address.sin_port = UInt16(port).bigEndian
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let result = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            guard result == 0 else { throw ServiceFailure.controllerUnavailable }
            let id = UInt16.random(in: 1...UInt16.max)
            var query = Data([UInt8(id >> 8), UInt8(id & 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            for label in generation.probeName.split(separator: ".") {
                guard label.utf8.count <= 63 else { throw ServiceFailure.invalidInput }
                query.append(UInt8(label.utf8.count)); query.append(contentsOf: label.utf8)
            }
            query.append(contentsOf: [0, 0, 16, 0, 1])
            guard query.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == query.count else { throw ServiceFailure.controllerUnavailable }
            try wait(fd, Int16(POLLIN))
            var response = [UInt8](repeating: 0, count: 4096)
            let count = recv(fd, &response, response.count, MSG_DONTWAIT)
            guard count >= 12, response[0] == UInt8(id >> 8), response[1] == UInt8(id & 255),
                  response[2] & 0x80 != 0, response[2] & 0x02 == 0, response[3] & 0x0f == 0,
                  response[6] != 0 || response[7] != 0,
                  Data(response.prefix(count)).range(of: Data(generation.probeValue.utf8)) != nil else { throw ServiceFailure.controllerUnavailable }
        }
    }
}
