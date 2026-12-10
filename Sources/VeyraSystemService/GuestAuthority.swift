import Foundation
import Darwin
import NetworkSystemNetworking
import CPhysicalHostAuthority

enum ServiceFailure: String, Error {
    case usage, rootRequired, guestRequired, unsafeFilesystem, invalidInput, ioFailure
    case installRequired, digestMismatch, recoveryRequired, backendProofUnavailable
    case childFailed, controllerUnavailable, routeUncertain, machineBusy
}

enum ServicePaths {
    static let lab = "/Library/Application Support/VeyraSystemLab"
    static let base = "/Library/Application Support/NetworkClientSystem"
    static let store = base + "/access"
    static let runtime = base + "/generations"
    static let control = base + "/control"
    static let socket = base + "/ipc/service.sock"
    static let install = "/Library/PrivilegedHelperTools/org.networkclient.system"
    static let daemon = install + "/VeyraSystemService"
    static let launchPlist = "/Library/LaunchDaemons/org.networkclient.system.plist"
    static let label = "org.networkclient.system"
}

enum GuestAuthority {
    static func requireRootVirtualMac() throws {
        guard getuid() == 0, geteuid() == 0 else { throw ServiceFailure.rootRequired }
        var bytes = [CChar](repeating: 0, count: 128), size = 128
        guard sysctlbyname("hw.model", &bytes, &size, nil, 0) == 0,
              size > 1, size <= bytes.count, bytes[size - 1] == 0,
              String(decoding: bytes.prefix(size - 1).map { UInt8(bitPattern: $0) }, as: UTF8.self).hasPrefix("VirtualMac") else {
            throw ServiceFailure.guestRequired
        }
    }
    static func bootSessionID() throws -> UUID {
        try require()
        var bytes = [CChar](repeating: 0, count: 128), size = 128
        guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0,
              size > 1, size <= bytes.count, bytes[size - 1] == 0,
              let id = UUID(uuidString: String(decoding: bytes.prefix(size - 1).map { UInt8(bitPattern: $0) }, as: UTF8.self)) else { throw ServiceFailure.backendProofUnavailable }
        return id
    }
    static func isVirtualMac() throws -> Bool {
        var bytes = [CChar](repeating: 0, count: 128), size = 128
        guard sysctlbyname("hw.model", &bytes, &size, nil, 0) == 0,
              size > 1, size <= bytes.count, bytes[size - 1] == 0 else { throw ServiceFailure.backendProofUnavailable }
        return bytes.prefix(10).map { UInt8(bitPattern: $0) }.elementsEqual("VirtualMac".utf8)
    }

    static func requireCapture() throws {
        try require()
        if try !isVirtualMac(), veyra_host_can_activate() != 0 { throw ServiceFailure.backendProofUnavailable }
    }

    static func require() throws {
        guard getuid() == 0, geteuid() == 0 else { throw ServiceFailure.rootRequired }
        if try !isVirtualMac() {
            guard veyra_host_authorized() == 0 else { throw ServiceFailure.installRequired }
            return
        }
        try requireRootVirtualMac()
        try VeyraDNSLabAuthority.requireAuthorizedGuest()
        let directory = try RootFiles.openDirectory(ServicePaths.lab)
        defer { close(directory) }
        let marker: Marker = try StrictJSON.decode(RootFiles.read(directory, "guest-authority.json", maximum: 4096))
        guard marker.schemaVersion == 1, marker.guestOnly, marker.labID == "VeyraLab-34qbp4i8" else { throw ServiceFailure.guestRequired }
    }
    private struct Marker: Codable {
        let schemaVersion: Int
        let guestOnly: Bool
        let labID: String
    }

    /// The ONLY marker-creation path. It has no force flag or host override.
    static func provisionMarker() throws {
        try requireRootVirtualMac()
        try RootFiles.createDirectory(ServicePaths.lab, mode: 0o700, bootstrap: true)
        let directory = try RootFiles.openDirectory(ServicePaths.lab)
        defer { close(directory) }
        if try RootFiles.readOptional(directory, "guest-authority.json", maximum: 4096) != nil {
            try require(); return
        }
        let marker = Data("{\"schemaVersion\":1,\"guestOnly\":true,\"labID\":\"VeyraLab-34qbp4i8\"}\n".utf8)
        try RootFiles.writeNew(marker, directory: directory, name: "guest-authority.json", bootstrap: true)
        try require()
    }
}

/// No caller-selected filesystem inputs cross IPC. All uses are compile-time paths or internal UUID names.
/// Every traversal rejects links, extended ACLs, nonlocal and ownership-disabled filesystems.
enum RootFiles {
    static func noACL(_ fd: Int32) throws {
        guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
            if errno == ENOENT { return } // macOS uses ENOENT for a descriptor with no extended ACL.
            throw ServiceFailure.unsafeFilesystem
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        errno = 0
        guard acl_get_entry(acl, Int32(ACL_FIRST_ENTRY.rawValue), &entry) == -1, errno == EINVAL else {
            throw ServiceFailure.unsafeFilesystem
        }
    }
    static func directory(_ fd: Int32, mode: mode_t? = nil, gid: gid_t? = nil) throws {
        var info = stat(), fs = statfs()
        guard fstat(fd, &info) == 0, fstatfs(fd, &fs) == 0,
              info.st_mode & S_IFMT == S_IFDIR, info.st_uid == 0,
              info.st_nlink > 0, info.st_mode & 0o7022 == 0,
              mode == nil || info.st_mode & 0o7777 == mode!,
              gid == nil || info.st_gid == gid!,
              fs.f_flags & UInt32(MNT_LOCAL) != 0, fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) == 0 else {
            throw ServiceFailure.unsafeFilesystem
        }
        try noACL(fd)
    }
    static func openDirectory(_ path: String) throws -> Int32 {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard components.first == "", components.count >= 2,
              !components.dropFirst().contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else { throw ServiceFailure.unsafeFilesystem }
        var current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard current >= 0 else { throw ServiceFailure.ioFailure }
        do {
            try directory(current)
            for component in components.dropFirst() {
                let next = openat(current, String(component), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard next >= 0 else { throw ServiceFailure.unsafeFilesystem }
                close(current); current = next; try directory(current)
            }
            return current
        } catch { close(current); throw error }
    }
    static func createDirectory(_ path: String, mode: mode_t = 0o700, bootstrap: Bool = false) throws {
        if bootstrap { try GuestAuthority.requireRootVirtualMac() } else { try GuestAuthority.require() }
        let url = URL(fileURLWithPath: path)
        let parent = try openDirectory(url.deletingLastPathComponent().path)
        defer { close(parent) }
        let name = url.lastPathComponent
        let created = mkdirat(parent, name, mode) == 0
        guard created || errno == EEXIST else { throw ServiceFailure.ioFailure }
        let fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw ServiceFailure.unsafeFilesystem }
        defer { close(fd) }
        if created {
            // Honor the explicit public/private directory mode despite the daemon's restrictive umask.
            // Never chmod/chown an existing administrator or foreign object into apparent trust.
            if bootstrap { try GuestAuthority.requireRootVirtualMac() } else { try GuestAuthority.require() }
            guard fchown(fd, 0, 0) == 0, fchmod(fd, mode) == 0 else { throw ServiceFailure.ioFailure }
        }
        try directory(fd, mode: mode, gid: 0)
        guard fsync(parent) == 0 else { throw ServiceFailure.ioFailure }
    }
    static func file(_ fd: Int32, maximum: Int, mode: mode_t = 0o600, gid: gid_t = 0) throws -> stat {
        var info = stat(), fs = statfs()
        guard fstat(fd, &info) == 0, fstatfs(fd, &fs) == 0,
              info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0, info.st_gid == gid,
              info.st_mode & 0o7777 == mode, info.st_nlink == 1,
              info.st_size >= 0, info.st_size <= maximum,
              fs.f_flags & UInt32(MNT_LOCAL) != 0, fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) == 0 else { throw ServiceFailure.unsafeFilesystem }
        try noACL(fd); return info
    }
    static func readOptional(_ directory: Int32, _ name: String, maximum: Int, mode: mode_t = 0o600) throws -> Data? {
        let fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { if errno == ENOENT { return nil }; throw ServiceFailure.unsafeFilesystem }
        defer { close(fd) }
        let before = try file(fd, maximum: maximum, mode: mode)
        var data = Data(count: Int(before.st_size))
        try data.withUnsafeMutableBytes { raw in
            var offset = 0
            while offset < raw.count {
                let count = Darwin.read(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { throw ServiceFailure.ioFailure }; offset += count
            }
        }
        let after = try file(fd, maximum: maximum, mode: mode)
        guard before.st_ino == after.st_ino, before.st_size == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec, before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec, before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else { throw ServiceFailure.unsafeFilesystem }
        return data
    }
    static func read(_ directory: Int32, _ name: String, maximum: Int, mode: mode_t = 0o600) throws -> Data {
        guard let data = try readOptional(directory, name, maximum: maximum, mode: mode) else { throw ServiceFailure.installRequired }; return data
    }
    static func writeNew(_ data: Data, directory: Int32, name: String, mode: mode_t = 0o600, bootstrap: Bool = false) throws {
        if bootstrap { try GuestAuthority.requireRootVirtualMac() } else { try GuestAuthority.require() }
        try writeExclusive(data, directory: directory, name: name, mode: mode)
    }

    static func writePhysicalEnrollment(_ data: Data) throws {
        try PhysicalHostEnrollment.validateHostAdministrator()
        guard !data.isEmpty, data.count <= 4096 else { throw ServiceFailure.invalidInput }
        let directory = try openDirectory(ServicePaths.lab)
        defer { close(directory) }
        try self.directory(directory, mode: 0o700, gid: 0)
        try writeExclusive(data, directory: directory, name: PhysicalHostEnrollment.filename, mode: 0o600)
    }

    private static func writeExclusive(_ data: Data, directory: Int32, name: String, mode: mode_t) throws {
        let fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, mode)
        guard fd >= 0 else { throw ServiceFailure.ioFailure }
        defer { close(fd) }
        // Newly created by this root process only; never repair an existing object's permissions.
        guard fchown(fd, 0, 0) == 0, fchmod(fd, mode) == 0 else { throw ServiceFailure.ioFailure }
        _ = try file(fd, maximum: data.count, mode: mode)
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let count = Darwin.write(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { throw ServiceFailure.ioFailure }; offset += count
            }
        }
        guard fsync(fd) == 0, fcntl(fd, F_FULLFSYNC) == 0, fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
    }
    static func replace<T: Encodable>(_ value: T, directory: Int32, name: String) throws {
        try GuestAuthority.require()
        _ = try readOptional(directory, name, maximum: 1_048_576)
        let temporary = ".receipt-" + UUID().uuidString.lowercased()
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        try writeNew(try encoder.encode(value), directory: directory, name: temporary)
        try GuestAuthority.require()
        guard renameat(directory, temporary, directory, name) == 0, fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
    }
}
