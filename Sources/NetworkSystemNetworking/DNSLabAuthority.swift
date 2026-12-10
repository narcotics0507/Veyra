import Foundation
import CoreFoundation
import Darwin
import CPhysicalHostAuthority

/// Fixed installer authority, not evidence of a successful networking test.
/// There is no override, caller-provided path, or environment switch.
public enum VeyraDNSLabAuthority {
    public static let labID = "VeyraLab-34qbp4i8"
    public static let markerPath = "/Library/Application Support/VeyraSystemLab/guest-authority.json"

    public static func requireAuthorizedGuest() throws {
        guard getuid() == 0, geteuid() == 0 else { throw DNSNetworkingError.rootRequired }
        try requireAuthorizedGuest(model: hardwareModel())
    }

    /// Host enrollment remains sufficient for recovery after the activation permit expires.
    public static func requireAuthorizedHostOrGuest() throws {
        guard getuid() == 0, geteuid() == 0 else { throw DNSNetworkingError.rootRequired }
        let model = try hardwareModel()
        if model.hasPrefix("VirtualMac") {
            // A rejected guest marker must never fall through to host enrollment.
            try requireAuthorizedGuest(model: model)
        } else if veyra_host_authorized() != 0 {
            throw DNSNetworkingError.guestAuthorityRequired
        }
    }

    private static func hardwareModel() throws -> String {
        var model = [CChar](repeating: 0, count: 128), size = 128
        guard sysctlbyname("hw.model", &model, &size, nil, 0) == 0,
              size > 1, size <= model.count, model[size - 1] == 0 else { throw DNSNetworkingError.guestAuthorityRequired }
        return String(decoding: model.prefix(size - 1).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func requireAuthorizedGuest(model value: String) throws {
        let suffix = value.dropFirst("VirtualMac".count).split(separator: ",", omittingEmptySubsequences: false)
        guard value.hasPrefix("VirtualMac"), suffix.count == 2,
              suffix.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } }) else {
            throw DNSNetworkingError.guestAuthorityRequired
        }
        let directory = try DNSRootFiles.openLabDirectory()
        defer { close(directory) }
        let data = try DNSRootFiles.readPrivateFile(directory: directory, name: "guest-authority.json", maximum: 4096)
        guard let data, let object = try? JSONSerialization.jsonObject(with: data),
              let values = object as? [String: Any], Set(values.keys) == ["schemaVersion", "guestOnly", "labID"],
              let version = values["schemaVersion"] as? NSNumber,
              CFGetTypeID(version) != CFBooleanGetTypeID(),
              !CFNumberIsFloatType(unsafeBitCast(version, to: CFNumber.self)), version.int64Value == 1,
              let guest = values["guestOnly"] as? NSNumber,
              CFGetTypeID(guest) == CFBooleanGetTypeID(), guest.boolValue,
              values["labID"] as? String == labID else { throw DNSNetworkingError.guestAuthorityRequired }
    }
}

/// Fixed authority scopes for the live DNS adapters; neither can bypass checks.
enum DNSSystemAuthority {
    case guest, hostOrGuest

    func require() throws {
        switch self {
        case .guest: try VeyraDNSLabAuthority.requireAuthorizedGuest()
        case .hostOrGuest: try VeyraDNSLabAuthority.requireAuthorizedHostOrGuest()
        }
    }
}

/// Descriptor-relative traversal. Ownership-disabled volumes (including Forge caches) cannot supply trust.
enum DNSRootFiles {
    static func validateDirectory(_ descriptor: Int32) throws {
        var info = stat(), filesystem = statfs()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == 0, info.st_mode & 0o022 == 0,
              fstatfs(descriptor, &filesystem) == 0,
              filesystem.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) == 0 else { throw DNSNetworkingError.unsafeFilesystem }
        try validateACL(descriptor, privateFile: false)
    }
    // Mode bits alone do not prevent a named ACL principal from replacing an ancestor or writing a
    // root-owned 0600 marker. Read/deny-only directory ACLs (including Apple's deny-delete ACL) are OK.
    static func validateACL(_ descriptor: Int32, privateFile: Bool) throws {
        guard let access = acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED) else {
            if errno == ENOENT { return }
            throw DNSNetworkingError.unsafeFilesystem
        }
        defer { acl_free(UnsafeMutableRawPointer(access)) }
        guard acl_valid(access) == 0 else { throw DNSNetworkingError.unsafeFilesystem }
        let writes: [acl_perm_t] = [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD,
                                   ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER]
        let writeMask = writes.reduce(UInt64(0)) { $0 | UInt64($1.rawValue) }
        var entry: acl_entry_t?
        var selector = ACL_FIRST_ENTRY.rawValue
        while true {
            errno = 0
            if acl_get_entry(access, selector, &entry) != 0 {
                guard errno == EINVAL else { throw DNSNetworkingError.unsafeFilesystem }
                return
            }
            selector = ACL_NEXT_ENTRY.rawValue
            guard let entry else { throw DNSNetworkingError.unsafeFilesystem }
            var tag = ACL_UNDEFINED_TAG
            var mask: acl_permset_mask_t = 0
            guard acl_get_tag_type(entry, &tag) == 0, acl_get_permset_mask_np(entry, &mask) == 0 else {
                throw DNSNetworkingError.unsafeFilesystem
            }
            if tag == ACL_EXTENDED_ALLOW && (privateFile || mask & writeMask != 0) {
                throw DNSNetworkingError.unsafeFilesystem
            }
        }
    }
    static func openLabDirectory() throws -> Int32 {
        var current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard current >= 0 else { throw DNSNetworkingError.unsafeFilesystem }
        do {
            try validateDirectory(current)
            for component in ["Library", "Application Support", "VeyraSystemLab"] {
                let next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard next >= 0 else { throw DNSNetworkingError.unsafeFilesystem }
                do { try validateDirectory(next) }
                catch { close(next); throw error }
                close(current); current = next
            }
            return current
        } catch { close(current); throw error }
    }
    static func validatePrivateFile(_ descriptor: Int32, maximum: Int) throws -> stat {
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o7777 == 0o600, info.st_uid == 0, info.st_gid == 0,
              info.st_nlink == 1, info.st_size >= 0, info.st_size <= maximum else {
            throw DNSNetworkingError.unsafeFilesystem
        }
        try validateACL(descriptor, privateFile: true)
        return info
    }
    static func readPrivateFile(directory: Int32, name: String, maximum: Int) throws -> Data? {
        let descriptor = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else {
            if errno == ENOENT { return nil }
            throw DNSNetworkingError.unsafeFilesystem
        }
        defer { close(descriptor) }
        let before = try validatePrivateFile(descriptor, maximum: maximum)
        var bytes = [UInt8](repeating: 0, count: Int(before.st_size)), offset = 0
        while offset < bytes.count {
            let count = bytes.withUnsafeMutableBytes { raw in
                Darwin.read(descriptor, raw.baseAddress!.advanced(by: offset), raw.count - offset)
            }
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw DNSNetworkingError.receiptIOFailed }
            offset += count
        }
        let after = try validatePrivateFile(descriptor, maximum: maximum)
        guard before.st_size == after.st_size, before.st_ino == after.st_ino,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
              before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else { throw DNSNetworkingError.unsafeFilesystem }
        return Data(bytes)
    }
}

/// Fixed-path, root:wheel 0600 receipt, atomic replacement plus file and directory fsync.
/// Constructed only by an authorized DNS factory; no client-supplied paths are accepted.
final class DNSRootReceiptStore: DNSReceiptStore {
    static let fileName = "dns-recovery.json"
    static let maximumBytes = 1_048_576
    private let authority: DNSSystemAuthority

    init(authority: DNSSystemAuthority) {
        self.authority = authority
    }

    func load() throws -> DNSRecoveryReceipt? {
        try authority.require()
        let directory = try DNSRootFiles.openLabDirectory(); defer { close(directory) }
        guard let data = try DNSRootFiles.readPrivateFile(directory: directory, name: Self.fileName, maximum: Self.maximumBytes) else { return nil }
        do {
            let receipt = try JSONDecoder().decode(DNSRecoveryReceipt.self, from: data)
            try receipt.validate(); return receipt
        } catch { throw DNSNetworkingError.invalidReceipt }
    }
    func save(_ receipt: DNSRecoveryReceipt) throws {
        try authority.require(); try receipt.validate()
        let data = try JSONEncoder().encode(receipt)
        guard data.count <= Self.maximumBytes else { throw DNSNetworkingError.invalidReceipt }
        let directory = try DNSRootFiles.openLabDirectory(); defer { close(directory) }
        // Validate an existing destination before replacement; symlinks/hardlinks never get followed.
        _ = try DNSRootFiles.readPrivateFile(directory: directory, name: Self.fileName, maximum: Self.maximumBytes)
        let temporary = ".dns-recovery-\(UUID().uuidString).tmp"
        let descriptor = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard descriptor >= 0 else { throw DNSNetworkingError.receiptIOFailed }
        defer { close(descriptor); _ = unlinkat(directory, temporary, 0) }
        guard fchown(descriptor, 0, 0) == 0, fchmod(descriptor, 0o600) == 0 else { throw DNSNetworkingError.receiptIOFailed }
        _ = try DNSRootFiles.validatePrivateFile(descriptor, maximum: Self.maximumBytes)
        var offset = 0
        while offset < data.count {
            let count = data.withUnsafeBytes { raw in
                Darwin.write(descriptor, raw.baseAddress!.advanced(by: offset), raw.count - offset)
            }
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw DNSNetworkingError.receiptIOFailed }
            offset += count
        }
        guard fsync(descriptor) == 0 else { throw DNSNetworkingError.receiptIOFailed }
        // F_FULLFSYNC requests the device cache flush as well. Failure is fail-closed, before rename.
        guard fcntl(descriptor, F_FULLFSYNC) == 0,
              renameat(directory, temporary, directory, Self.fileName) == 0,
              fsync(directory) == 0 else { throw DNSNetworkingError.receiptIOFailed }
    }
    func remove() throws {
        try authority.require()
        let directory = try DNSRootFiles.openLabDirectory(); defer { close(directory) }
        guard try DNSRootFiles.readPrivateFile(directory: directory, name: Self.fileName, maximum: Self.maximumBytes) != nil else { return }
        guard unlinkat(directory, Self.fileName, 0) == 0, fsync(directory) == 0 else { throw DNSNetworkingError.receiptIOFailed }
    }
}
