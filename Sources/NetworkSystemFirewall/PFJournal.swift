import Foundation
import Darwin

public enum PFJournalPhase: String, Codable, Sendable {
    case preparingHook, hookPrepared, arming, policyLoaded, acquiringReference
    case armed, retaining, retainedLocked, failedRetained, retentionBlockedByStates
    case unlocking, anchorCleared, releasingReference, referenceReleased
    case removingHook, unlockedPreservingPF, unlocked
}

/// Write-ahead ownership record, not a claim that the kernel is enforcing it.
/// A crashed/partially completed intent is never automatically treated as armed.
public struct PFJournalRecord: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let ownershipID: UUID
    public let anchor: String
    public var phase: PFJournalPhase
    public var rootHookOwned: Bool
    public var bootSessionID: UUID?
    public var protectionRequested: Bool = false
    public var policy: PFPolicy?
    public var requestedPolicy: PFPolicy?
    public var dedicatedEngineUID: PFEngineUID?
    public var rulesClaimedByKernelOwner: Bool = false
    public var installedRuleDigest: String?
    public var enableToken: PFEnableToken?
    public var initiallyEnabled: Bool?
    public var unlockExpectedPFEnabled: Bool?
    public var foreignEnableReferencesAtUnlock: [UInt64]?
    public var releasedEnableToken: PFEnableToken?
    public var lastFailure: String?

    public init(ownershipID: UUID = UUID()) {
        schemaVersion = 1; self.ownershipID = ownershipID; anchor = PFOwnership.anchor
        phase = .preparingHook; rootHookOwned = false
    }

    internal func validate() throws {
        guard schemaVersion == 1, anchor == PFOwnership.anchor else {
            throw PFError.ownershipConflict("journal schema/anchor does not identify this backend")
        }
        if let token = enableToken, token.rawValue == 0 {
            throw PFError.ownershipConflict("journal contains an invalid enable reference")
        }
        if let digest = installedRuleDigest,
           digest.count != 64 || !digest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) {
            throw PFError.ownershipConflict("journal rule receipt is malformed")
        }
    }
}

public protocol PFJournalStore: Sendable {
    func load() throws -> PFJournalRecord?
    func save(_ record: PFJournalRecord) throws
}

/// Fixed root-owned system journal. A nonblocking lifetime flock prevents two
/// cooperating helper processes from claiming the same anchor. No caller path.
/// Destruction closes only file descriptors; it NEVER unlocks/disables PF.
internal final class SystemPFJournalStore: PFJournalStore, @unchecked Sendable {
    private let mutex = NSLock()
    private var directoryFD: Int32 = -1
    private var leaseFD: Int32 = -1
    private let maximumSize = 65_536
    public init() {}
    deinit {
        if leaseFD >= 0 { close(leaseFD) }
        if directoryFD >= 0 { close(directoryFD) }
    }

    public func load() throws -> PFJournalRecord? {
        mutex.lock(); defer { mutex.unlock() }
        try openStore()
        let fd = openat(directoryFD, "firewall-journal.json", O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw PFError.journalFailure("cannot open fixed ownership journal")
        }
        defer { close(fd) }
        try PFSystemAuthority.validate(fd, directory: false, exactMode: 0o600, maximumSize: maximumSize)
        let data = try PFSystemAuthority.readBounded(fd: fd, maximumSize: maximumSize)
        do {
            let record = try JSONDecoder().decode(PFJournalRecord.self, from: data)
            try record.validate(); return record
        } catch { throw PFError.journalFailure("ownership journal is corrupt or has an unsupported schema") }
    }

    public func save(_ record: PFJournalRecord) throws {
        mutex.lock(); defer { mutex.unlock() }
        try record.validate(); try openStore()
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(record)
        guard data.count <= maximumSize else { throw PFError.journalFailure("ownership journal is oversized") }
        let temporary = ".firewall-journal-\(UUID().uuidString)"
        let fd = openat(directoryFD, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else { throw PFError.journalFailure("cannot create atomic journal transaction") }
        var renamed = false
        defer {
            close(fd)
            if !renamed { _ = unlinkat(directoryFD, temporary, 0) }
        }
        try PFSystemAuthority.validate(fd, directory: false, exactMode: 0o600)
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                guard let address = raw.baseAddress else { break }
                let count = Darwin.write(fd, address.advanced(by: offset), raw.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw PFError.journalFailure("journal write failed") }
                offset += count
            }
        }
        guard fsync(fd) == 0,
              renameat(directoryFD, temporary, directoryFD, "firewall-journal.json") == 0 else {
            throw PFError.journalFailure("atomic ownership journal commit failed")
        }
        renamed = true
        guard fsync(directoryFD) == 0 else { throw PFError.journalFailure("ownership journal directory sync failed") }
    }

    private func openStore() throws {
        try PFSystemAuthority.authorize()
        if directoryFD >= 0 {
            try PFSystemAuthority.validate(directoryFD, directory: true, exactMode: 0o700)
            return
        }
        // The marker authority directory is also the fixed journal parent.
        // Open the exact same protected ancestry without following symlinks.
        var parent = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw PFError.journalFailure("cannot open journal ancestry") }
        defer { close(parent) }
        try PFSystemAuthority.validate(parent, directory: true)
        for part in ["Library", "Application Support", "VeyraSystemLab"] {
            let child = openat(parent, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard child >= 0 else { throw PFError.journalFailure("fixed journal parent is absent") }
            do { try PFSystemAuthority.validate(child, directory: true) }
            catch { close(child); throw error }
            close(parent); parent = child
        }
        if mkdirat(parent, "Firewall", mode_t(0o700)) != 0 && errno != EEXIST {
            throw PFError.journalFailure("cannot create fixed protected journal directory")
        }
        let directory = openat(parent, "Firewall", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw PFError.journalFailure("cannot open protected journal directory") }
        do { try PFSystemAuthority.validate(directory, directory: true, exactMode: 0o700) }
        catch { close(directory); throw error }
        let lease = openat(directory, "firewall.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard lease >= 0 else { close(directory); throw PFError.journalFailure("cannot open ownership lease") }
        do { try PFSystemAuthority.validate(lease, directory: false, exactMode: 0o600) }
        catch { close(lease); close(directory); throw error }
        guard flock(lease, LOCK_EX | LOCK_NB) == 0 else {
            close(lease); close(directory)
            throw PFError.ownershipConflict("another firewall controller holds the ownership journal lease")
        }
        directoryFD = directory; leaseFD = lease
    }
}
