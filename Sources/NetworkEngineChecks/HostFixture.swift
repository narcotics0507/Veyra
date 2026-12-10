import Foundation
import Darwin
import NetworkPolicy
import NetworkRuntime

/// A bounded client for the shipped host protocol, used to test actual EOF semantics and
/// engine-side validation that ManagedEngineDriver intentionally does not expose for injection.
final class HostFixture {
    private let process: Process
    private let input: FileHandle
    private let output: FileHandle
    private let ownedCleanup: OwnedProcessCleanup
    private var inputClosed = false
    private var pending = Data()
    private(set) var frames: [Data] = []

    init(locations: EngineLocations, root: URL) throws {
        ownedCleanup = OwnedProcessCleanup(locations: locations, root: root)
        process = Process()
        let stdin = Pipe()
        let stdout = Pipe()
        input = stdin.fileHandleForWriting
        output = stdout.fileHandleForReading
        _ = fcntl(input.fileDescriptor, F_SETFD, FD_CLOEXEC)
        process.executableURL = locations.hostURL
        process.arguments = ["--runtime-root", root.path, "--mihomo", locations.mihomoURL.path, "--coredns", locations.coreDNSURL.path]
        process.currentDirectoryURL = root
        process.environment = EngineHostProtocol.sanitizedEnvironment
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = FileHandle.nullDevice
        try process.run()
        ownedCleanup.capture(pid: process.processIdentifier)
        try? stdin.fileHandleForReading.close()
        try? stdout.fileHandleForWriting.close()
    }

    var pid: Int32 { process.processIdentifier }
    var isRunning: Bool { process.isRunning }

    func request(_ request: EngineHostRequest, seconds: Double = 20) throws -> EngineHostResponse {
        var encoded = try JSONEncoder().encode(request)
        guard encoded.count <= EngineHostProtocol.maximumMessageBytes else { throw CheckFailure("Oversized harness IPC request") }
        encoded.append(10)
        try input.write(contentsOf: encoded)
        let deadline = ContinuousClock.now + .seconds(seconds)
        while ContinuousClock.now < deadline {
            if let end = pending.firstIndex(of: 10) {
                let frame = Data(pending[..<end])
                pending.removeSubrange(...end)
                guard frame.count <= EngineHostProtocol.maximumMessageBytes else { throw CheckFailure("Oversized host response") }
                let response = try JSONDecoder().decode(EngineHostResponse.self, from: frame)
                guard response.id == request.id else { throw CheckFailure("Host response request ID mismatch") }
                frames.append(frame)
                ownedCleanup.capture(status: response.status)
                return response
            }
            var descriptor = pollfd(fd: output.fileDescriptor, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 100) > 0 else { continue }
            var bytes = [UInt8](repeating: 0, count: 4096)
            let count = Darwin.read(output.fileDescriptor, &bytes, bytes.count)
            guard count > 0 else { throw CheckFailure("Host EOF before response") }
            pending.append(contentsOf: bytes.prefix(count))
            guard pending.count <= EngineHostProtocol.maximumMessageBytes + 1 else { throw CheckFailure("Unbounded host response") }
        }
        throw CheckFailure("Host request deadline exceeded")
    }

    func closeInput() {
        guard !inputClosed else { return }
        inputClosed = true
        try? input.close()
    }

    @discardableResult func cleanup() -> Bool {
        closeInput()
        // Do not use Foundation waitUntilExit here: abnormal exits have demonstrated an
        // unbounded NSConcreteTask wait even after the OS reports no remaining children.
        let deadline = ContinuousClock.now + .seconds(5)
        while process.isRunning, ContinuousClock.now < deadline { usleep(25_000) }
        let cleaned = ownedCleanup.cleanup()
        try? output.close()
        return cleaned
    }
}

func processArgumentData(_ pid: Int32) throws -> Data {
    guard pid > 1 else { throw CheckFailure("Invalid owned process ID") }
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, (1...262_144).contains(size) else {
        throw CheckFailure("Cannot read owned process argument size")
    }
    var bytes = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, u_int(mib.count), &bytes, &size, nil, 0) == 0 else {
        throw CheckFailure("Cannot read owned process arguments")
    }
    return Data(bytes.prefix(size))
}

/// Observe only a PID returned by this harness's private host session. The parent is
/// diagnostic metadata; checks never signal it or discover unrelated system processes.
func ownedProcessParentPID(_ pid: Int32) -> Int32? {
    guard pid > 1 else { return nil }
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.size
    guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0,
          size == MemoryLayout<kinfo_proc>.size else { return nil }
    return info.kp_eproc.e_ppid
}

/// Emergency cleanup is independent of the IPC driver's state. Every signal revalidates
/// PID birth time, executable and the exact unique root-bearing argument vector.
final class OwnedProcessCleanup {
    private struct Identity: Equatable {
        let pid: Int32
        let seconds: Int64
        let microseconds: Int64
        let executable: String
        let arguments: [String]
    }
    private let locations: EngineLocations
    private let root: URL
    private var identities: [Int32: Identity] = [:]

    init(locations: EngineLocations, root: URL) {
        self.locations = locations
        self.root = root
    }

    var verifiedIdentityCount: Int { identities.count }

    func capture(status: EngineRuntimeStatus) {
        for pid in [status.mihomoPID, status.coreDNSPID].compactMap({ $0 }) {
            capture(pid: pid)
            if let parent = ownedProcessParentPID(pid) { capture(pid: parent) }
        }
    }

    func capture(pid: Int32) {
        if let identity = validatedIdentity(pid) { identities[pid] = identity }
    }

    func diagnostic(pid: Int32) -> String {
        guard let data = try? processArgumentData(pid), data.count > 4 else { return "argumentsUnavailable" }
        let argc = data.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        let values = data.dropFirst(4).split(separator: 0, omittingEmptySubsequences: true)
        guard argc > 0, values.count >= Int(argc) + 1 else { return "invalidArgumentFrame argc=\(argc)" }
        let exe = String(decoding: values[0], as: UTF8.self)
        let args = values[2..<(Int(argc) + 1)].map { String(decoding: $0, as: UTF8.self) }
        return "argc=\(argc) hostExe=\(exe == locations.hostURL.path) mihomoExe=\(exe == locations.mihomoURL.path) coreExe=\(exe == locations.coreDNSURL.path) exactRoot=\(args.contains(root.path)) rootPathCount=\(args.filter { withinRoot($0) }.count)"
    }

    func signalOwnedPID(_ pid: Int32, signal: Int32) -> Bool {
        guard let identity = identities[pid], matches(identity) else { return false }
        return Darwin.kill(pid, signal) == 0
    }

    @discardableResult func cleanup() -> Bool {
        // Also recover a host/child launched immediately before IPC failed, whose PID the
        // driver never returned. Enumerating metadata never confers ownership: exact helper
        // executable + unique private root arguments + process birth identity are mandatory.
        for pid in currentUserPIDs() { capture(pid: pid) }
        let naturalDeadline = ContinuousClock.now + .milliseconds(250)
        while !liveIdentities().isEmpty, ContinuousClock.now < naturalDeadline { usleep(25_000) }
        let term = liveIdentities()
        for identity in term where matches(identity) { _ = Darwin.kill(identity.pid, SIGTERM) }
        let grace = ContinuousClock.now + .seconds(2)
        while !liveIdentities().isEmpty, ContinuousClock.now < grace { usleep(25_000) }
        let forced = liveIdentities()
        for identity in forced where matches(identity) { _ = Darwin.kill(identity.pid, SIGKILL) }
        let deadline = ContinuousClock.now + .seconds(2)
        while !liveIdentities().isEmpty, ContinuousClock.now < deadline { usleep(25_000) }
        let remaining = liveIdentities().count
        if !term.isEmpty || !forced.isEmpty || remaining > 0 {
            print("EMERGENCY OWNED CLEANUP term=\(term.count) kill=\(forced.count) remaining=\(remaining)")
        }
        return remaining == 0
    }

    private func liveIdentities() -> [Identity] { identities.values.filter { matches($0) } }
    private func matches(_ identity: Identity) -> Bool { validatedIdentity(identity.pid) == identity }

    private func validatedIdentity(_ pid: Int32) -> Identity? {
        guard pid > 1 else { return nil }
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0,
              size == MemoryLayout<kinfo_proc>.size,
              info.kp_eproc.e_ucred.cr_uid == getuid(),
              let data = try? processArgumentData(pid), data.count > MemoryLayout<Int32>.size else { return nil }
        let argc = data.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        guard (1...32).contains(argc) else { return nil }
        let strings = data.dropFirst(MemoryLayout<Int32>.size).split(separator: 0, omittingEmptySubsequences: true)
        guard strings.count >= Int(argc) + 1,
              let executable = String(bytes: strings[0], encoding: .utf8) else { return nil }
        let arguments = strings[1..<(Int(argc) + 1)].compactMap { String(bytes: $0, encoding: .utf8) }
        guard arguments.count == Int(argc) else { return nil }
        let args = Array(arguments.dropFirst())
        let owned: Bool
        switch executable {
        case locations.hostURL.path:
            owned = args == ["--runtime-root", root.path, "--mihomo", locations.mihomoURL.path, "--coredns", locations.coreDNSURL.path]
        case locations.mihomoURL.path:
            owned = args.count == 4 && args[0] == "-d" && args[2] == "-f" && withinRoot(args[1]) && withinRoot(args[3])
        case locations.coreDNSURL.path:
            owned = args.count == 2 && args[0] == "-conf" && withinRoot(args[1])
        default: owned = false
        }
        guard owned else { return nil }
        let start = info.kp_proc.p_un.__p_starttime
        return Identity(pid: pid, seconds: Int64(start.tv_sec), microseconds: Int64(start.tv_usec), executable: executable, arguments: arguments)
    }

    private func withinRoot(_ path: String) -> Bool {
        // Foundation standardizedFileURL rewrites existing /private/var paths to /var,
        // which would reject the builder's correct physical spelling. Compare the exact
        // unique physical root prefix and reject traversal components without aliasing.
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        return path.hasPrefix(root.path + "/") && !path.utf8.contains(0)
            && !components.contains(".") && !components.contains("..")
    }

    private func currentUserPIDs() -> [Int32] {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_UID, Int32(getuid())]
        var bytes = 0
        guard sysctl(&mib, u_int(mib.count), nil, &bytes, nil, 0) == 0,
              bytes > 0, bytes <= 16 * 1_024 * 1_024 else { return [] }
        let count = bytes / MemoryLayout<kinfo_proc>.stride + 64
        var records = [kinfo_proc](repeating: kinfo_proc(), count: count)
        bytes = records.count * MemoryLayout<kinfo_proc>.stride
        guard sysctl(&mib, u_int(mib.count), &records, &bytes, nil, 0) == 0 else { return [] }
        return records.prefix(bytes / MemoryLayout<kinfo_proc>.stride).map { $0.kp_proc.p_pid }
    }
}
