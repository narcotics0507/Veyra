import Foundation
import Darwin
import CPhysicalHostAuthority
import os

/// The independent watchdog owns physical capture grants and offline recovery.
/// Administrator trials expire. Normal owner-initiated sessions use short
/// grants renewed only while the installed service proves its network state.
enum PhysicalHostTrial {
    static let jobLabel = "org.networkclient.system.physical-host-trial"
    static let jobPlistPath = "/Library/LaunchDaemons/" + jobLabel + ".plist"
    static let watchdogVerb = "physical-host-trial-watchdog"
    static let recoveryVerb = "offline-recover-if-needed"
    static let durations: ClosedRange<UInt32> = 15...120

    private static let intentName = "physical-host-trial-intent.json"
    private static let temporaryName = ".physical-host-trial-next"
    private static let lockName = "physical-host-trial.lock"
    private static let pulseName = "physical-host-health.json"
    private static let renewalSeconds: UInt32 = 40
    private static let renewalInterval: UInt32 = 8
    private static let maximumPulseAge: UInt32 = 26
    private static let grantWindow: UInt32 = 20
    private static let maximumIntentBytes = 4096
    private static let launchDirectory = "/Library/LaunchDaemons"
    private static let serviceTarget = "system/" + ServicePaths.label

    static func jobPlistData() throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: jobConfiguration, format: .xml, options: 0)
    }

    private static var jobConfiguration: [String: Any] {
        ["Label": jobLabel, "ProgramArguments": [ServicePaths.daemon, watchdogVerb],
         "UserName": "root", "GroupName": "wheel", "Umask": 63,
         "RunAtLoad": true, "StartInterval": 5, "ThrottleInterval": 5,
         "ProcessType": "Background", "ExitTimeOut": 10]
    }

    enum MonitorState: String, Codable { case capturing, retainedProtection, released }
    private enum Step: Equatable { case grant, discardUnissued, recover }
    private enum Phase: String, Codable { case requested, committed, acknowledged }

    private struct Requester: Codable, Equatable {
        let pid: pid_t
        // A recycled PID must not inherit even a still-unissued request.
        let startSeconds: Int64
        let startMicroseconds: Int64

        var valid: Bool { pid > 1 && startSeconds > 0 && (0..<1_000_000).contains(startMicroseconds) }
    }

    private struct Intent: Codable, Equatable {
        let schemaVersion: Int
        let id: UUID
        let machine: String
        let boot: UUID
        let seconds: UInt32
        let requestDeadline: UInt64
        // Omitted in the historical administrator/daemon-absent request.
        let requester: Requester?
        /// A durable commit *before* attempting the C grant. Once committed,
        /// even a failed grant or a cold boot requires positive offline recovery.
        var phase: Phase
        var grantDeadline: UInt64?
        // Nil decodes a bounded intent written before continuous mode existed.
        var continuous: Bool? = nil

        func step(on machine: String, boot: UUID, now: UInt64) throws -> Step {
            guard schemaVersion == 1, self.machine == machine,
                  durations.contains(seconds), requestDeadline > 0, requester?.valid != false,
                  continuous != true || requester != nil else {
                throw ServiceFailure.recoveryRequired
            }
            switch phase {
            case .committed, .acknowledged:
                guard let grantDeadline, grantDeadline > 0 else { throw ServiceFailure.recoveryRequired }
                return .recover // another invocation must never issue/extend this grant
            case .requested:
                guard grantDeadline == nil else { throw ServiceFailure.recoveryRequired }
                guard self.boot == boot, now < requestDeadline else { return .discardUnissued }
                guard requestDeadline - now <= nanoseconds(grantWindow) else { throw ServiceFailure.recoveryRequired }
                return .grant
            }
        }

        func acknowledges(_ request: Intent, now: UInt64) -> Bool {
            guard let grantDeadline else { return false }
            return phase == .acknowledged && schemaVersion == request.schemaVersion && id == request.id &&
                machine == request.machine && boot == request.boot && seconds == request.seconds &&
                requestDeadline == request.requestDeadline && requester == request.requester && continuous == request.continuous &&
                now < requestDeadline && now < grantDeadline
        }
    }

    private struct HealthPulse: Codable {
        let intentID: UUID
        let boot: UUID
        let requester: Requester
        let observedAt: UInt64
        let state: MonitorState

        func matches(_ intent: Intent, now: UInt64) -> Bool {
            intentID == intent.id && boot == intent.boot && requester == intent.requester &&
                observedAt <= now && now - observedAt <= nanoseconds(maximumPulseAge)
        }
    }

    /// Called inside the installed service after fresh kernel/engine readback.
    /// A pulse has no authority on its own and cannot revive another session.
    static func reportHealth(_ state: MonitorState, session: UUID) throws {
        let directory = try openIntentDirectory(); defer { close(directory) }
        guard let intent = try loadIntent(directory), intent.id == session,
              intent.continuous == true, intent.phase == .acknowledged,
              let requester = intent.requester, requester == (try requesterIdentity(getpid())),
              intent.boot == (try GuestAuthority.bootSessionID()) else { return }
        try RootFiles.replace(HealthPulse(intentID: intent.id, boot: intent.boot, requester: requester,
                                         observedAt: now(), state: state), directory: directory, name: pulseName)
    }

    static func currentMonitoringSession() throws -> UUID? {
        let directory = try openIntentDirectory(); defer { close(directory) }
        guard let intent = try loadIntent(directory), intent.phase == .acknowledged,
              intent.boot == (try GuestAuthority.bootSessionID()) else { throw ServiceFailure.recoveryRequired }
        if intent.continuous == true {
            guard intent.requester == (try requesterIdentity(getpid())) else { throw ServiceFailure.recoveryRequired }
            return intent.id
        }
        return nil
    }

    private static func loadHealth(_ directory: Int32) throws -> HealthPulse? {
        guard let bytes = try RootFiles.readOptional(directory, pulseName, maximum: 2048) else { return nil }
        return try StrictJSON.decode(bytes)
    }

    /// The service should be bootstrapped separately after this succeeds. Only
    /// observing the independent watchdog's committed and currently live grant
    /// is acknowledgment; existence of a plist or a successful launchctl isn't.
    static func arm(seconds: UInt32) throws {
        guard durations.contains(seconds) else { throw ServiceFailure.invalidInput }
        try requireHost()
        _ = try InstalledManifest.verify()
        try verifyPlists()
        try submit(seconds: seconds, requester: nil, continuous: false)
    }

    /// Internal entry for an already authenticated and preflighted Apply. No
    /// IPC-supplied PID, executable, command or grant capability is accepted.
    static func armFromEnrolledDaemon(seconds: UInt32) throws {
        guard durations.contains(seconds) else { throw ServiceFailure.invalidInput }
        try requireHost()
        guard getppid() == 1, Array(CommandLine.arguments.dropFirst()) == ["serve"] else {
            throw ServiceFailure.installRequired
        }
        _ = try InstalledManifest.verify()
        try verifyPlists()
        try submit(seconds: seconds, requester: requesterIdentity(getpid()), continuous: true)
    }

    private static func submit(seconds: UInt32, requester: Requester?, continuous: Bool) throws {
        let (machine, boot) = try binding()
        let directory = try openIntentDirectory(); defer { close(directory) }
        let id = UUID()
        let intent = try withIntentLock(directory) {
            guard try loadIntent(directory) == nil, veyra_host_can_activate() == ENOENT else {
                throw ServiceFailure.recoveryRequired
            }
            return try withVerifiedGrantRequester(requester) {
                let request = Intent(schemaVersion: 1, id: id, machine: machine, boot: boot, seconds: seconds,
                                     requestDeadline: try deadline(after: grantWindow), requester: requester,
                                     phase: .requested, grantDeadline: nil, continuous: continuous)
                try persist(request, directory: directory)
                return request
            }
        }
        let requestDeadline = intent.requestDeadline
        // No kill/restart of the watchdog and no reliance on the admin process
        // surviving. launchd's RunAtLoad / StartInterval drives the rendezvous.
        while now() < requestDeadline {
            guard let observed = try loadIntent(directory), observed.id == id else {
                throw ServiceFailure.recoveryRequired
            }
            if observed.acknowledges(intent, now: now()), veyra_host_can_activate() == 0 { return }
            usleep(100_000)
        }
        // No late grant: the watchdog rejects an unissued request at this deadline.
        // A committed one remains independent and must recover, even if no caller saw it.
        throw ServiceFailure.recoveryRequired
    }

    static func hasPendingRecovery() throws -> Bool {
        try requireHost()
        let directory = try openIntentDirectory(); defer { close(directory) }
        return try loadIntent(directory) != nil
    }

    static func runWatchdog() throws {
        try requireHost()
        guard getppid() == 1 else { throw ServiceFailure.installRequired }
        let directory = try openIntentDirectory(); defer { close(directory) }
        var completed = false
        defer {
            if !completed {
                Logger(subsystem: "org.networkclient.system", category: "physical-host-trial")
                    .error("Physical host watchdog did not complete; do not assume networking was restored. Inspect or use administrator offline recovery.")
            }
        }
        guard try loadIntent(directory) != nil else { completed = true; return }
        _ = try InstalledManifest.verify()
        try verifyPlists()
        let (machine, boot) = try binding()
        let granted: Intent? = try withIntentLock(directory) {
            guard var intent = try loadIntent(directory) else { return nil }
            switch try intent.step(on: machine, boot: boot, now: now()) {
            case .discardUnissued:
                // No C write was possible before a durable commit. Discard ONLY
                // the sidecar request; never touch Access, PF or data-plane journals here.
                try removeIntent(directory)
                return nil
            case .recover:
                try recover(directory)
                return nil
            case .grant:
                return try withVerifiedGrantRequester(intent.requester) {
                    guard now() < intent.requestDeadline else { return nil }
                    guard veyra_host_can_activate() == ENOENT else { throw ServiceFailure.recoveryRequired }
                    let grantDeadline = try deadline(after: intent.seconds)
                    intent.phase = .committed
                    intent.grantDeadline = grantDeadline
                    try persist(intent, directory: directory)
                    // Recheck the exact job after fsync, as close to issuance as
                    // possible. Any failure from here leaves the durable commit
                    // for independent recovery, never another grant attempt.
                    try verifyGrantRequester(intent.requester)
                    guard now() < min(intent.requestDeadline, grantDeadline),
                          veyra_host_can_activate() == ENOENT,
                          veyra_host_write_trial_permit(intent.seconds) == 0,
                          veyra_host_can_activate() == 0,
                          now() < min(intent.requestDeadline, grantDeadline) else {
                        throw ServiceFailure.recoveryRequired
                    }
                    intent.phase = .acknowledged
                    try persist(intent, directory: directory)
                    return intent
                }
            }
        }
        guard let granted else { completed = true; return }
        guard let grantDeadline = granted.grantDeadline else { throw ServiceFailure.recoveryRequired }
        let released: Bool
        if granted.continuous == true, let requester = granted.requester {
            released = monitorContinuous(granted, requester: requester, directory: directory)
        } else {
            while now() < grantDeadline, veyra_host_can_activate() == 0 { usleep(250_000) }
            released = false
        }
        try withIntentLock(directory) {
            guard try loadIntent(directory) == granted else { throw ServiceFailure.recoveryRequired }
            if released {
                guard veyra_host_clear_trial_permit() == 0 else { throw ServiceFailure.recoveryRequired }
                try removeIntent(directory)
            } else {
                try recover(directory)
            }
        }
        completed = true
    }

    private static func monitorContinuous(_ intent: Intent, requester: Requester, directory: Int32) -> Bool {
        var lastGood: UInt64?
        var nextRenewal = now()
        while veyra_host_can_activate() == 0 {
            let sampledAt = now()
            guard (try? requesterIdentity(requester.pid)) == requester else { break }
            if let pulse = try? loadHealth(directory), pulse.matches(intent, now: sampledAt) {
                if pulse.state == .released { return true }
                lastGood = pulse.observedAt
                if sampledAt >= nextRenewal {
                    guard (try? verifyGrantRequester(requester)) != nil,
                          veyra_host_refresh_trial_permit(renewalSeconds) == 0 else { break }
                    nextRenewal = sampledAt + nanoseconds(renewalInterval)
                }
            }
            if let lastGood, sampledAt - lastGood > nanoseconds(maximumPulseAge) { break }
            usleep(500_000)
        }
        Logger(subsystem: "org.networkclient.system", category: "physical-host-trial")
            .notice("Continuous capture health lost; starting offline recovery.")
        return false
    }

    private static func recover(_ directory: Int32) throws {
        // Never mutate state on an ambiguous launchctl readback. Once the exact
        // job or its absence is proved, refuse new captures before stopping it.
        try verifyPlists()
        let state = try daemonState()
        guard veyra_host_clear_trial_permit() == 0, veyra_host_can_activate() != 0 else {
            throw ServiceFailure.recoveryRequired
        }
        if state != .absent { _ = try run(.bootout) }
        guard try daemonState() == .absent else { throw ServiceFailure.recoveryRequired }
        try withMachineLock(timeout: 25) {} // The offline verb acquires its own flock.
        // This exact offline verb reacquires the same flock for its entire
        // verification/reconcile transaction. The probe's release is not an
        // authorization to skip that lock or regard a journal as settled.
        guard try run(.recover).exitCode == 0 else { throw ServiceFailure.recoveryRequired }
        try removeIntent(directory)
        // Verified recovery has released the machine flock and cleared the
        // trial permit. Serving idle status again does not restart capture.
        do { try GuestInstaller.fixedTool(.bootstrap) }
        catch {
            Logger(subsystem: "org.networkclient.system", category: "physical-host-trial")
                .error("Network rollback verified. Idle service restart failed.")
        }
    }

    private static func withVerifiedGrantRequester<T>(_ requester: Requester?, _ body: () throws -> T) throws -> T {
        if let requester {
            // The verified idle daemon retains the machine lock for its lifetime.
            // Do not wait for it to release the lock or ask it to relinquish it.
            try verifyGrantRequester(requester)
            return try body()
        }
        try verifyGrantRequester(nil)
        return try withMachineLock(timeout: 2) {
            try verifyGrantRequester(nil)
            return try body()
        }
    }

    private static func verifyGrantRequester(_ requester: Requester?) throws {
        try verifyPlists()
        let state = try daemonState()
        if let requester {
            guard state == .veyra(pid: requester.pid), try requesterIdentity(requester.pid) == requester else {
                throw ServiceFailure.recoveryRequired
            }
        } else {
            guard state == .absent else { throw ServiceFailure.machineBusy }
        }
    }

    private static func requesterIdentity(_ pid: pid_t) throws -> Requester {
        guard pid > 1 else { throw ServiceFailure.installRequired }
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0,
              size == MemoryLayout<kinfo_proc>.size, info.kp_proc.p_pid == pid,
              info.kp_proc.p_stat != SZOMB, info.kp_eproc.e_ppid == 1,
              info.kp_eproc.e_pcred.p_ruid == 0, info.kp_eproc.e_ucred.cr_uid == 0 else {
            throw ServiceFailure.installRequired
        }
        let start = info.kp_proc.p_un.__p_starttime
        let requester = Requester(pid: pid, startSeconds: Int64(start.tv_sec), startMicroseconds: Int64(start.tv_usec))
        guard requester.valid else { throw ServiceFailure.installRequired }
        return requester
    }

    private static func withMachineLock<T>(timeout: UInt32, _ body: () throws -> T) throws -> T {
        let directory = try RootFiles.openDirectory(ServicePaths.store); defer { close(directory) }
        try RootFiles.directory(directory, mode: 0o700, gid: 0)
        let name = "machine.lock"
        let fd = openat(directory, name, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw ServiceFailure.recoveryRequired }; defer { close(fd) }
        let pinned = try RootFiles.file(fd, maximum: 0)
        let end = try deadline(after: timeout)
        while now() < end {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                var current = stat()
                guard fstatat(directory, name, &current, AT_SYMLINK_NOFOLLOW) == 0,
                      pinned.st_dev == current.st_dev, pinned.st_ino == current.st_ino else {
                    throw ServiceFailure.unsafeFilesystem
                }
                return try body() // close releases the flock only after this transaction.
            }
            guard errno == EWOULDBLOCK || errno == EINTR else { throw ServiceFailure.ioFailure }
            usleep(100_000)
        }
        throw ServiceFailure.machineBusy
    }

    private static func requireHost() throws {
        guard getuid() == 0, geteuid() == 0 else { throw ServiceFailure.rootRequired }
        guard veyra_host_authorized() == 0 else { throw ServiceFailure.installRequired }
    }

    private static func binding() throws -> (machine: String, boot: UUID) {
        var host = [UInt8](repeating: 0, count: 16)
        var timeout = timespec(tv_sec: 1, tv_nsec: 0)
        guard gethostuuid(&host, &timeout) == 0, host.contains(where: { $0 != 0 }) else {
            throw ServiceFailure.backendProofUnavailable
        }
        return (InstalledManifest.digest(Data(host)), try GuestAuthority.bootSessionID())
    }

    private static func now() -> UInt64 { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }
    private static func nanoseconds(_ seconds: UInt32) -> UInt64 { UInt64(seconds) * 1_000_000_000 }
    private static func deadline(after seconds: UInt32) throws -> UInt64 {
        let (value, overflow) = now().addingReportingOverflow(nanoseconds(seconds))
        guard !overflow else { throw ServiceFailure.ioFailure }; return value
    }

    private static func verifyPlists() throws {
        let directory = try RootFiles.openDirectory(launchDirectory); defer { close(directory) }
        guard try RootFiles.read(directory, jobLabel + ".plist", maximum: 32_768, mode: 0o644) == jobPlistData() else {
            throw ServiceFailure.installRequired
        }
        // Canonical serve job emitted by GuestInstaller.install. An otherwise
        // matching label cannot authorize extra launch settings or environment.
        let expected: [String: Any] = [
            "Label": ServicePaths.label, "ProgramArguments": [ServicePaths.daemon, "serve"],
            "UserName": "root", "GroupName": "wheel", "RunAtLoad": true,
            "KeepAlive": ["SuccessfulExit": false], "ThrottleInterval": 10,
            "Umask": 63, "ProcessType": "Background", "ExitTimeOut": 20
        ]
        let bytes = try PropertyListSerialization.data(fromPropertyList: expected, format: .xml, options: 0)
        guard try RootFiles.read(directory, ServicePaths.label + ".plist", maximum: 32_768, mode: 0o644) == bytes else {
            throw ServiceFailure.installRequired
        }
    }

    private static func openIntentDirectory() throws -> Int32 {
        let fd = try RootFiles.openDirectory(ServicePaths.lab)
        do { try RootFiles.directory(fd, mode: 0o700, gid: 0); return fd }
        catch { close(fd); throw error }
    }

    private static func withIntentLock<T>(_ directory: Int32, _ body: () throws -> T) throws -> T {
        let flags = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
        var fd = openat(directory, lockName, flags | O_CREAT | O_EXCL, 0o600)
        let created = fd >= 0
        if !created, errno == EEXIST { fd = openat(directory, lockName, flags) }
        guard fd >= 0 else { throw ServiceFailure.unsafeFilesystem }; defer { close(fd) }
        if created {
            guard fchown(fd, 0, 0) == 0, fchmod(fd, 0o600) == 0, fsync(fd) == 0,
                  fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
        }
        _ = try RootFiles.file(fd, maximum: 0)
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw ServiceFailure.machineBusy }
        return try body()
    }

    private static func loadIntent(_ directory: Int32) throws -> Intent? {
        guard let data = try RootFiles.readOptional(directory, intentName, maximum: maximumIntentBytes) else { return nil }
        return try StrictJSON.decode(data)
    }

    private static func persist(_ intent: Intent, directory: Int32) throws {
        let encoder = JSONEncoder(); encoder.outputFormatting = .sortedKeys
        let bytes = try encoder.encode(intent)
        guard bytes.count <= maximumIntentBytes else { throw ServiceFailure.ioFailure }
        if try RootFiles.readOptional(directory, temporaryName, maximum: maximumIntentBytes) != nil {
            guard unlinkat(directory, temporaryName, 0) == 0 else { throw ServiceFailure.ioFailure }
        }
        let fd = openat(directory, temporaryName, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0o600)
        guard fd >= 0 else { throw ServiceFailure.ioFailure }; defer { close(fd) }
        guard fchown(fd, 0, 0) == 0, fchmod(fd, 0o600) == 0 else { throw ServiceFailure.ioFailure }
        _ = try RootFiles.file(fd, maximum: maximumIntentBytes)
        try bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let n = Darwin.write(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if n < 0, errno == EINTR { continue }
                guard n > 0 else { throw ServiceFailure.ioFailure }; offset += n
            }
        }
        guard fsync(fd) == 0, fcntl(fd, F_FULLFSYNC) == 0,
              renameat(directory, temporaryName, directory, intentName) == 0,
              fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
    }

    private static func removeIntent(_ directory: Int32) throws {
        guard unlinkat(directory, intentName, 0) == 0, fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
    }

    private enum DaemonState: Equatable { case absent, veyra(pid: pid_t?) }

    private static func daemonState() throws -> DaemonState { try daemonState(from: run(.inspect)) }

    private static func daemonState(from result: ChildResult) throws -> DaemonState {
        guard let code = result.exitCode, let text = String(data: result.output, encoding: .utf8) else {
            throw ServiceFailure.recoveryRequired
        }
        let raw = text.split(whereSeparator: \.isNewline).map(String.init)
        let lines = raw.map { $0.trimmingCharacters(in: .whitespaces) }
        if code != 0 {
            let absent = "Could not find service \"" + ServicePaths.label + "\" in domain for system"
            // An arbitrary nonzero exit, signal, timeout, or alternate domain is
            // not evidence of absence. Unknown launchctl formats fail closed.
            guard lines == ["Bad request.", absent] || lines == [absent] else { throw ServiceFailure.recoveryRequired }
            return .absent
        }
        guard raw.first == serviceTarget + " = {", raw.last == "}",
              let path = lines.firstIndex(of: "path = " + ServicePaths.launchPlist), path > 0 else {
            throw ServiceFailure.recoveryRequired
        }
        // Only fields at the job's own indentation count; nested readback
        // (e.g. event triggers) does not describe the service process.
        let indent = raw[path].prefix(while: \.isWhitespace)
        guard !indent.isEmpty, raw[1].prefix(while: \.isWhitespace) == indent else {
            throw ServiceFailure.recoveryRequired
        }
        let fields = raw.indices.filter { raw[$0].prefix(while: \.isWhitespace) == indent }
        func values(_ key: String) -> [String] {
            fields.map { lines[$0] }.filter { $0.hasPrefix(key + " = ") }.map { String($0.dropFirst(key.count + 3)) }
        }
        let arguments = fields.filter { lines[$0] == "arguments = {" }
        let states = values("state")
        guard values("path") == [ServicePaths.launchPlist], values("program") == [ServicePaths.daemon],
              arguments.count == 1, let start = arguments.first, lines.count - start >= 4,
              raw[start + 1].hasPrefix(indent), raw[start + 2].hasPrefix(indent),
              !fields.contains(start + 1), !fields.contains(start + 2), fields.contains(start + 3),
              Array(lines[(start + 1)...(start + 3)]) == [ServicePaths.daemon, "serve", "}"],
              states.count == 1, let state = states.first else {
            throw ServiceFailure.recoveryRequired
        }
        let pids = values("pid")
        if state == "running" {
            guard pids.count == 1, let field = pids.first, let pid = pid_t(field), pid > 1, String(pid) == field else {
                throw ServiceFailure.recoveryRequired
            }
            return .veyra(pid: pid)
        }
        guard pids.isEmpty else { throw ServiceFailure.recoveryRequired }
        return .veyra(pid: nil)
    }

    private enum Child {
        case inspect, bootout, recover

        var path: String { self == .recover ? ServicePaths.daemon : "/bin/launchctl" }
        var arguments: [String] {
            switch self {
            case .inspect: return ["print", serviceTarget]
            case .bootout: return ["bootout", serviceTarget]
            case .recover: return [recoveryVerb]
            }
        }
        var timeout: UInt32 {
            switch self {
            case .inspect: return 15
            case .bootout: return 30 // allow the Veyra daemon's launchd exit grace period
            case .recover: return 90
            }
        }
        var capturesOutput: Bool { self == .inspect }
    }

    private struct ChildResult {
        let exitCode: Int32?
        let output: Data
    }

    /// The only subprocess entry. Each child gets EOF on stdin, an explicit
    /// minimal environment, and a monotonic deadline. The one readback pipe
    /// must have EOF as well as a reaped child; diagnostics are never relayed.
    private static func run(_ tool: Child) throws -> ChildResult {
        var actions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw ServiceFailure.ioFailure }
        defer { posix_spawn_file_actions_destroy(&actions) }
        var attributes: posix_spawnattr_t?
        guard posix_spawnattr_init(&attributes) == 0 else { throw ServiceFailure.ioFailure }
        defer { posix_spawnattr_destroy(&attributes) }
        guard posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0,
              posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 else {
            throw ServiceFailure.ioFailure
        }
        var input: Int32 = -1, output: Int32 = -1
        defer { if input >= 0 { close(input) }; if output >= 0 { close(output) } }
        if tool.capturesOutput {
            var fds: [Int32] = [-1, -1]
            guard pipe(&fds) == 0 else { throw ServiceFailure.ioFailure }
            input = fds[0]; output = fds[1]
            guard input > STDERR_FILENO, output > STDERR_FILENO,
                  fcntl(input, F_SETFD, FD_CLOEXEC) == 0, fcntl(output, F_SETFD, FD_CLOEXEC) == 0,
                  fcntl(input, F_SETFL, O_NONBLOCK) == 0,
                  posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) == 0,
                  posix_spawn_file_actions_adddup2(&actions, output, STDERR_FILENO) == 0,
                  posix_spawn_file_actions_addclose(&actions, output) == 0 else { throw ServiceFailure.ioFailure }
        } else {
            guard posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0,
                  posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 else {
                throw ServiceFailure.ioFailure
            }
        }
        var argv = ([tool.path] + tool.arguments).map { strdup($0) }
        let cleanEnvironment: [String] = ["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C"]
        var environment = cleanEnvironment.map { $0.withCString { Darwin.strdup($0) } }
        defer { argv.forEach { free($0) }; environment.forEach { free($0) } }
        guard argv.allSatisfy({ $0 != nil }), environment.allSatisfy({ $0 != nil }) else { throw ServiceFailure.ioFailure }
        argv.append(nil); environment.append(nil)
        let end = try deadline(after: tool.timeout)
        var child: pid_t = 0
        let spawnResult = argv.withUnsafeMutableBufferPointer { args in
            environment.withUnsafeMutableBufferPointer { env in
                posix_spawn(&child, tool.path, &actions, &attributes, args.baseAddress!, env.baseAddress!)
            }
        }
        guard spawnResult == 0, child > 0 else { throw ServiceFailure.ioFailure }
        if output >= 0 { close(output); output = -1 }
        var owned = true
        defer { if owned { terminateAndReap(child) } }
        var status: Int32 = 0
        var bytes = Data(), eof = input < 0
        var buffer = [UInt8](repeating: 0, count: 2048)
        while now() < end {
            if owned {
                let result = waitpid(child, &status, WNOHANG)
                if result == child { owned = false }
                else if result == -1, errno != EINTR {
                    // Never signal a PID whose still-unreaped ownership cannot be proved.
                    owned = false; throw ServiceFailure.ioFailure
                }
            }
            if !eof {
                let count = buffer.withUnsafeMutableBytes { Darwin.read(input, $0.baseAddress!, $0.count) }
                if count > 0 {
                    guard bytes.count + count <= 32_768 else { throw ServiceFailure.ioFailure }
                    bytes.append(contentsOf: buffer.prefix(count))
                    continue
                }
                if count == 0 { eof = true }
                else if errno != EAGAIN, errno != EINTR { throw ServiceFailure.ioFailure }
            }
            if !owned, eof {
                let exitCode = status & 0x7f == 0 ? (status >> 8) & 0xff : nil
                return ChildResult(exitCode: exitCode, output: bytes)
            }
            usleep(10_000)
        }
        throw ServiceFailure.ioFailure
    }

    private static func terminateAndReap(_ child: pid_t) {
        // The parent exclusively owns this unreaped direct child, never a PID
        // from a journal or command output. A timed-out command is not proof.
        _ = kill(child, SIGKILL)
        guard let end = try? deadline(after: 2) else { return }
        var status: Int32 = 0
        while now() < end {
            let result = waitpid(child, &status, WNOHANG)
            if result == child || (result < 0 && errno != EINTR) { return }
            usleep(10_000)
        }
    }

    /// Pure checks of the actual request validator and fixed launchctl readback.
    static func selfCheck() throws {
        let decodedJob = try PropertyListSerialization.propertyList(from: jobPlistData(), format: nil) as? [String: Any]
        guard let decodedJob, decodedJob["Label"] as? String == jobLabel, jobLabel != ServicePaths.label,
              decodedJob["ProgramArguments"] as? [String] == [ServicePaths.daemon, watchdogVerb],
              decodedJob["RunAtLoad"] as? Bool == true, decodedJob["StartInterval"] as? Int == 5,
              decodedJob["UserName"] as? String == "root", decodedJob["Program"] == nil else {
            throw ServiceFailure.invalidInput
        }
        let boot = UUID(), otherBoot = UUID(), token = UUID()
        let current: UInt64 = 10_000_000_000
        let requester = Requester(pid: 54, startSeconds: 123, startMicroseconds: 456)
        let replacement = Requester(pid: 54, startSeconds: 123, startMicroseconds: 457)
        let invalid = Requester(pid: 1, startSeconds: 123, startMicroseconds: 456)
        let end = current + nanoseconds(grantWindow)
        func request(_ requester: Requester?, seconds: UInt32 = 15, machine: String = "mine",
                     phase: Phase = .requested, grantDeadline: UInt64? = nil) -> Intent {
            Intent(schemaVersion: 1, id: token, machine: machine, boot: boot, seconds: seconds, requestDeadline: end,
                   requester: requester, phase: phase, grantDeadline: grantDeadline)
        }
        for candidate in [request(nil), request(requester)] {
            let decoded: Intent = try StrictJSON.decode(JSONEncoder().encode(candidate))
            guard decoded == candidate, try candidate.step(on: "mine", boot: boot, now: current) == .grant,
                  try candidate.step(on: "mine", boot: boot, now: end) == .discardUnissued,
                  try candidate.step(on: "mine", boot: otherBoot, now: current) == .discardUnissued else {
                throw ServiceFailure.invalidInput
            }
        }
        let expiry = current + nanoseconds(15)
        let pulse = HealthPulse(intentID: token, boot: boot, requester: requester, observedAt: current, state: .capturing)
        guard pulse.matches(request(requester), now: current + nanoseconds(maximumPulseAge)),
              !pulse.matches(request(requester), now: current + nanoseconds(maximumPulseAge) + 1),
              !pulse.matches(request(requester), now: current - 1),
              !pulse.matches(request(replacement), now: current),
              !pulse.matches(request(nil), now: current) else { throw ServiceFailure.invalidInput }
        let committed = request(requester, phase: .committed, grantDeadline: expiry)
        let acknowledged = request(requester, phase: .acknowledged, grantDeadline: expiry)
        guard !committed.acknowledges(request(requester), now: current),
              acknowledged.acknowledges(request(requester), now: current),
              !acknowledged.acknowledges(request(nil), now: current),
              !acknowledged.acknowledges(request(replacement), now: current),
              !acknowledged.acknowledges(request(requester), now: expiry),
              try committed.step(on: "mine", boot: boot, now: current) == .recover,
              try committed.step(on: "mine", boot: otherBoot, now: 1) == .recover,
              try acknowledged.step(on: "mine", boot: boot, now: end) == .recover else {
            throw ServiceFailure.invalidInput
        }
        for bad in [request(nil, seconds: 14), request(nil, seconds: 121), request(invalid),
                    request(nil, phase: .acknowledged),
                    request(nil, machine: "another", phase: .committed, grantDeadline: expiry)] {
            do { _ = try bad.step(on: "mine", boot: boot, now: current); throw ServiceFailure.invalidInput }
            catch ServiceFailure.recoveryRequired { /* expected */ }
        }
        let missing = "Bad request.\nCould not find service \"" + ServicePaths.label + "\" in domain for system\n"
        let loaded = "\(serviceTarget) = {\n\tpath = \(ServicePaths.launchPlist)\n\tprogram = \(ServicePaths.daemon)\n\targuments = {\n\t\t\(ServicePaths.daemon)\n\t\tserve\n\t}\n"
        let running = loaded + "\tstate = running\n\tpid = 54\n\tevent triggers = {\n\t\tpid = 89\n\t}\n}\n"
        guard try daemonState(from: .init(exitCode: 113, output: Data(missing.utf8))) == .absent,
              try daemonState(from: .init(exitCode: 0, output: Data((loaded + "\tstate = not running\n}\n").utf8))) == .veyra(pid: nil),
              try daemonState(from: .init(exitCode: 0, output: Data(running.utf8))) == .veyra(pid: requester.pid),
              Child.bootout.arguments == ["bootout", "system/" + ServicePaths.label],
              Child.recover.arguments == ["offline-recover-if-needed"], Child.recover.path == ServicePaths.daemon else {
            throw ServiceFailure.invalidInput
        }
        let uncertain = [running.replacingOccurrences(of: "\t\tserve\n", with: "\t\tinspect\n"),
                         running.replacingOccurrences(of: "\tpid = 54\n", with: ""),
                         running.replacingOccurrences(of: "\tpid = 54\n", with: "\tpid = 54\n\tpid = 89\n"),
                         running.replacingOccurrences(of: "\tpid = 54\n", with: "\tpid = 1\n"),
                         running.replacingOccurrences(of: "state = running", with: "state = not running")]
        for result in [ChildResult(exitCode: 5, output: Data()), ChildResult(exitCode: nil, output: Data(missing.utf8))] +
            uncertain.map({ ChildResult(exitCode: 0, output: Data($0.utf8)) }) {
            do { _ = try daemonState(from: result); throw ServiceFailure.invalidInput }
            catch ServiceFailure.recoveryRequired { /* expected */ }
        }
    }
}
