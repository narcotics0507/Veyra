import Foundation
import Darwin

/// Pins a root-owned local filesystem directory and a non-unlinked flock inode for its entire lifetime.
/// Strict production checks have no ownership override or environment-variable test bypass.
/// createRoot creates ONLY the final 0700 component beneath already-safe root-owned ancestors.
/// An installer must provision a canonical path (e.g. /Library/...); symlink aliases such as /var are refused.
public final class RootOwnedSystemStore: @unchecked Sendable {
    let authorityID = UUID()
    private let root: Int32
    private let machineLock: Int32
    private let generations: Int32
    private let lock = NSLock()
    private var poisoned = false
    private var coordinatorClaimed = false
    private let createdMachineLock: Bool

    public init(rootURL: URL, createRoot: Bool = false) throws {
        guard geteuid() == 0 else { throw SystemAccessError.rootRequired }
        let root = try Self.openRoot(rootURL, create: createRoot)
        var machineLock: Int32 = -1
        var generations: Int32 = -1
        do {
            var created = false
            machineLock = openat(root, "machine.lock", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
            if machineLock >= 0 { created = true }
            else if errno == EEXIST { machineLock = openat(root, "machine.lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) }
            guard machineLock >= 0 else { throw SystemAccessError.unsafeFilesystem }
            try Self.checkFile(machineLock, maximum: 0)
            guard flock(machineLock, LOCK_EX | LOCK_NB) == 0 else {
                throw errno == EWOULDBLOCK ? SystemAccessError.machineBusy : SystemAccessError.filesystemFailure
            }
            if created { try Self.syncFile(machineLock); try Self.syncDirectory(root) }
            generations = openat(root, "generations", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if generations < 0, errno == ENOENT {
                guard mkdirat(root, "generations", 0o700) == 0 else { throw SystemAccessError.filesystemFailure }
                generations = openat(root, "generations", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                try Self.syncDirectory(root)
            }
            guard generations >= 0 else { throw SystemAccessError.unsafeFilesystem }
            try Self.checkDirectory(generations, privateMode: true)
            self.root = root; self.machineLock = machineLock; self.generations = generations; self.createdMachineLock = created
        } catch {
            if generations >= 0 { Darwin.close(generations) }
            if machineLock >= 0 { Darwin.close(machineLock) }
            Darwin.close(root)
            throw error
        }
    }
    deinit {
        Darwin.close(generations)
        // Do not unlink machine.lock, truncate the journal, or clear intent, including on poisoned teardown.
        // Kernel lock release on process exit is not authorization to ignore persisted recovery state.
        Darwin.close(machineLock); Darwin.close(root)
    }

    /// Registration is provisioned by an administrator/installer as 0600 root-owned JSON.
    /// This service never trusts a code hash offered by the connecting client.
    public func loadClientRegistration() throws -> SystemClientRegistration {
        try lock.withLock {
            try healthy()
            guard let bytes = try Self.readFile("registered-client.json", directory: root, maximum: 4_096) else {
                throw SystemAccessError.invalidRegistration
            }
            guard let registration = try? JSONDecoder().decode(SystemClientRegistration.self, from: bytes) else { throw SystemAccessError.invalidRegistration }
            try registration.validate(); return registration
        }
    }

    /// Writes only this bounded typed plan into a new UUID directory. Never accepts user-owned source files.
    /// This is metadata preparation, NOT a compiled engine configuration or a network mutation.
    public func createGeneration(_ plan: SystemGenerationPlan) throws -> StoredSystemGeneration {
        try lock.withLock {
            try healthy(); try plan.validate()
            let bytes = try Self.encode(plan)
            guard bytes.count <= SystemAccessLimits.maximumPlanBytes else { throw SystemAccessError.messageTooLarge }
            let name = plan.id.uuidString.lowercased()
            guard mkdirat(generations, name, 0o700) == 0 else { throw SystemAccessError.filesystemFailure }
            let directory = openat(generations, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard directory >= 0 else { poisoned = true; throw SystemAccessError.unsafeFilesystem }
            defer { Darwin.close(directory) }
            do {
                try Self.checkDirectory(directory, privateMode: true)
                try Self.writeNew(bytes, name: "plan.json", directory: directory)
                try Self.syncDirectory(directory); try Self.syncDirectory(generations)
                return StoredSystemGeneration(id: plan.id, digest: systemAccessDigest(bytes))
            } catch {
                // Preserve uncertain durable state; never recursively remove or replace a generation.
                poisoned = true; throw error
            }
        }
    }

    /// Descriptor-validated existing receipt for checkpoint restore; never recreates or replaces a generation.
    public func storedGeneration(id: UUID) throws -> StoredSystemGeneration {
        let existing = try readGeneration(id)
        return StoredSystemGeneration(id: id, digest: existing.digest)
    }
    func readGeneration(_ id: UUID) throws -> (plan: SystemGenerationPlan, digest: Data) {
        try lock.withLock {
            try healthy()
            let directory = openat(generations, id.uuidString.lowercased(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard directory >= 0 else {
                if errno == ENOENT { throw SystemAccessError.generationUnavailable }
                throw SystemAccessError.unsafeFilesystem
            }
            defer { Darwin.close(directory) }
            try Self.checkDirectory(directory, privateMode: true)
            guard let bytes = try Self.readFile("plan.json", directory: directory, maximum: SystemAccessLimits.maximumPlanBytes),
                  let plan = try? JSONDecoder().decode(SystemGenerationPlan.self, from: bytes), plan.id == id else {
                throw SystemAccessError.generationUnavailable
            }
            try plan.validate()
            return (plan, systemAccessDigest(bytes))
        }
    }

    func readJournal() throws -> SystemAccessJournal? {
        try lock.withLock {
            try healthy()
            guard let bytes = try Self.readFile("journal.json", directory: root, maximum: SystemAccessLimits.maximumJournalBytes) else {
                // Existing lock + missing journal is an interrupted initialization or tampering, never a fresh idle machine.
                guard createdMachineLock else { throw SystemAccessError.recoveryRequired }
                return nil
            }
            guard let journal = try? JSONDecoder().decode(SystemAccessJournal.self, from: bytes) else { throw SystemAccessError.journalCorrupt }
            try journal.validate(); return journal
        }
    }
    func saveJournal(_ journal: SystemAccessJournal) throws {
        try lock.withLock {
            try healthy()
            do {
                try journal.validate()
                let bytes = try Self.encode(journal)
                guard bytes.count <= SystemAccessLimits.maximumJournalBytes else { throw SystemAccessError.messageTooLarge }
                // Validate an existing destination before replacement. Never overwrite a symlink/special/hard-linked file.
                _ = try Self.readFile("journal.json", directory: root, maximum: SystemAccessLimits.maximumJournalBytes)
                let temporary = "journal-\(UUID().uuidString.lowercased()).tmp"
                try Self.writeNew(bytes, name: temporary, directory: root)
                guard renameat(root, temporary, root, "journal.json") == 0 else { throw SystemAccessError.filesystemFailure }
                try Self.syncDirectory(root)
            } catch {
                // Lock fd remains held. Nothing else may be admitted after uncertain persistence, even read-modify-write retries.
                poisoned = true; throw error
            }
        }
    }
    /// The guarded ROOT backend supplies digests of canonical baseline and freshly observed restored
    /// machine state (including owned firewall/route/DNS/process restoration), not client data/booleans.
    /// This writes an immutable root record before a proof capable of clearing journal intent exists.
    public func recordVerifiedRestoration(for operation: AuthorizedSystemLeaseOperation, baselineDigest: Data, observedDigest: Data) throws -> SystemNetworkRestorationProof {
        try lock.withLock {
            try healthy()
            guard geteuid() == 0, case .unlockNetwork = operation.operation,
                  let grant = operation.administratorGrant, grant.matches(operation), baselineDigest.count == 32,
                  systemAccessConstantTimeEqual(baselineDigest, observedDigest) else { throw SystemAccessError.invalidOperationProof }
            let record = SystemRestorationRecord(operationID: operation.id, serviceInstanceID: operation.serviceInstanceID,
                leaseID: operation.leaseID, administratorGrantID: grant.id, protectionID: operation.protectionID,
                generationID: operation.targetGenerationID, journalSequence: nil, rootPID: getpid(),
                baselineDigest: baselineDigest, observedDigest: observedDigest)
            let bytes = try persistRestorationRecord(record)
            return SystemNetworkRestorationProof(operationID: operation.id, protectionID: operation.protectionID,
                administratorGrantID: grant.id, storeAuthorityID: authorityID, recordDigest: systemAccessDigest(bytes))
        }
    }
    public func recordVerifiedAdministrativeRecovery(context: SystemAdministrativeRecoveryContext, baselineDigest: Data, observedDigest: Data) throws -> SystemAdministrativeRecoveryProof {
        try lock.withLock {
            try healthy()
            guard geteuid() == 0, context.rootPID == getpid(), context.storeAuthorityID == authorityID,
                  baselineDigest.count == 32, systemAccessConstantTimeEqual(baselineDigest, observedDigest) else { throw SystemAccessError.invalidOperationProof }
            let record = SystemRestorationRecord(operationID: context.id, serviceInstanceID: context.serviceInstanceID,
                leaseID: nil, administratorGrantID: nil, protectionID: context.protectionID,
                generationID: context.generationID, journalSequence: context.journalSequence, rootPID: getpid(),
                baselineDigest: baselineDigest, observedDigest: observedDigest)
            return SystemAdministrativeRecoveryProof(context: context, recordDigest: systemAccessDigest(try persistRestorationRecord(record)))
        }
    }
    func validateRestorationProof(_ proof: SystemNetworkRestorationProof, operation: AuthorizedSystemLeaseOperation) throws {
        try lock.withLock {
            try healthy()
            guard geteuid() == 0, let grant = operation.administratorGrant, grant.matches(operation),
                  proof.storeAuthorityID == authorityID, proof.operationID == operation.id,
                  proof.protectionID == operation.protectionID, proof.administratorGrantID == grant.id else { throw SystemAccessError.invalidOperationProof }
            try validateRestorationRecord(id: operation.id, digest: proof.recordDigest)
        }
    }
    func validateAdministrativeRecoveryProof(_ proof: SystemAdministrativeRecoveryProof) throws {
        try lock.withLock {
            try healthy()
            guard geteuid() == 0, proof.context.rootPID == getpid(), proof.context.storeAuthorityID == authorityID else { throw SystemAccessError.invalidOperationProof }
            try validateRestorationRecord(id: proof.context.id, digest: proof.recordDigest)
        }
    }
    private func persistRestorationRecord(_ record: SystemRestorationRecord) throws -> Data {
        do {
            let bytes = try Self.encode(record)
            guard bytes.count <= 4_096 else { throw SystemAccessError.messageTooLarge }
            try Self.writeNew(bytes, name: "restoration-\(record.operationID.uuidString.lowercased()).json", directory: root)
            try Self.syncDirectory(root)
            return bytes
        } catch { poisoned = true; throw error }
    }
    private func validateRestorationRecord(id: UUID, digest: Data) throws {
        guard let bytes = try Self.readFile("restoration-\(id.uuidString.lowercased()).json", directory: root, maximum: 4_096),
              systemAccessConstantTimeEqual(systemAccessDigest(bytes), digest),
              let record = try? JSONDecoder().decode(SystemRestorationRecord.self, from: bytes), record.rootPID == getpid(),
              record.operationID == id, record.baselineDigest.count == 32,
              systemAccessConstantTimeEqual(record.baselineDigest, record.observedDigest) else { throw SystemAccessError.invalidOperationProof }
    }
    func assertHealthy() throws { try lock.withLock { try healthy() } }
    func claimCoordinator() throws {
        try lock.withLock {
            try healthy()
            guard !coordinatorClaimed else { throw SystemAccessError.machineBusy }
            // Not released after failed initialization: uncertain state requires a fresh process/store + recovery.
            coordinatorClaimed = true
        }
    }

    private func healthy() throws {
        guard !poisoned else { throw SystemAccessError.recoveryRequired }
        do {
            try Self.checkDirectory(root, privateMode: true)
            try Self.checkDirectory(generations, privateMode: true)
            try Self.checkFile(machineLock, maximum: 0)
            var pinned = stat(); var named = stat()
            guard fstat(machineLock, &pinned) == 0,
                  fstatat(root, "machine.lock", &named, AT_SYMLINK_NOFOLLOW) == 0,
                  pinned.st_dev == named.st_dev, pinned.st_ino == named.st_ino,
                  fstatat(root, "generations", &named, AT_SYMLINK_NOFOLLOW) == 0,
                  fstat(generations, &pinned) == 0, pinned.st_dev == named.st_dev, pinned.st_ino == named.st_ino else {
                throw SystemAccessError.unsafeFilesystem
            }
        } catch { poisoned = true; throw error }
    }
    private static func openRoot(_ url: URL, create: Bool) throws -> Int32 {
        guard url.isFileURL, url.host == nil || url.host == "" || url.host == "localhost",
              !url.path.utf8.contains(0), url.path.utf8.count <= 1_024 else { throw SystemAccessError.unsafeFilesystem }
        let components = url.path.split(separator: "/", omittingEmptySubsequences: false)
        guard components.first == "", components.count >= 3, !components.dropFirst().contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
            throw SystemAccessError.unsafeFilesystem
        }
        var current = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard current >= 0 else { throw SystemAccessError.unsafeFilesystem }
        do {
            try checkDirectory(current, privateMode: false)
            for (offset, component) in components.dropFirst().enumerated() {
                let final = offset == components.count - 2
                var next = openat(current, String(component), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                if next < 0, errno == ENOENT, final, create {
                    guard mkdirat(current, String(component), 0o700) == 0 else { throw SystemAccessError.filesystemFailure }
                    try syncDirectory(current)
                    next = openat(current, String(component), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                }
                guard next >= 0 else { throw SystemAccessError.unsafeFilesystem }
                Darwin.close(current); current = next
                try checkDirectory(current, privateMode: final)
            }
            return current
        } catch { Darwin.close(current); throw error }
    }
    private static func checkDirectory(_ descriptor: Int32, privateMode: Bool) throws {
        var info = stat(); var filesystem = statfs()
        guard fstat(descriptor, &info) == 0, fstatfs(descriptor, &filesystem) == 0,
              info.st_mode & S_IFMT == S_IFDIR, info.st_uid == 0, info.st_nlink > 0,
              info.st_mode & 0o7000 == 0, info.st_mode & 0o022 == 0,
              !privateMode || info.st_mode & 0o777 == 0o700,
              filesystem.f_flags & UInt32(MNT_LOCAL) != 0,
              filesystem.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) == 0 else { throw SystemAccessError.unsafeFilesystem }
        try noExtendedACL(descriptor)
    }
    private static func checkFile(_ descriptor: Int32, maximum: Int) throws {
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == 0, info.st_mode & 0o7777 == 0o600, info.st_nlink == 1,
              info.st_size >= 0, info.st_size <= maximum else { throw SystemAccessError.unsafeFilesystem }
        try noExtendedACL(descriptor)
    }
    private static func noExtendedACL(_ descriptor: Int32) throws {
        guard let acl = acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED) else {
            if errno == ENOENT { return }
            throw SystemAccessError.unsafeFilesystem
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        errno = 0
        let result = acl_get_entry(acl, Int32(ACL_FIRST_ENTRY.rawValue), &entry)
        // Darwin returns -1/EINVAL for an empty ACL. Unknown ACL failures are not silently accepted.
        guard result == -1, errno == EINVAL else { throw SystemAccessError.unsafeFilesystem }
    }
    private static func readFile(_ name: String, directory: Int32, maximum: Int) throws -> Data? {
        let file = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard file >= 0 else {
            if errno == ENOENT { return nil }
            throw SystemAccessError.unsafeFilesystem
        }
        defer { Darwin.close(file) }
        try checkFile(file, maximum: maximum)
        var bytes = Data(); var buffer = [UInt8](repeating: 0, count: min(4_096, maximum + 1))
        while true {
            let count = Darwin.read(file, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw SystemAccessError.filesystemFailure }
            if count == 0 { break }
            guard bytes.count <= maximum - count else { throw SystemAccessError.messageTooLarge }
            bytes.append(contentsOf: buffer.prefix(count))
        }
        try checkFile(file, maximum: maximum)
        return bytes
    }
    private static func writeNew(_ bytes: Data, name: String, directory: Int32) throws {
        let file = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard file >= 0 else { throw SystemAccessError.filesystemFailure }
        defer { Darwin.close(file) }
        try checkFile(file, maximum: bytes.count)
        try bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.write(file, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { throw SystemAccessError.filesystemFailure }
                offset += count
            }
        }
        try checkFile(file, maximum: bytes.count)
        try syncFile(file)
    }
    private static func syncFile(_ file: Int32) throws {
        guard fsync(file) == 0, fcntl(file, F_FULLFSYNC) == 0 else { throw SystemAccessError.filesystemFailure }
    }
    private static func syncDirectory(_ directory: Int32) throws {
        guard fsync(directory) == 0 else { throw SystemAccessError.filesystemFailure }
    }
    private static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(value)
    }
}
