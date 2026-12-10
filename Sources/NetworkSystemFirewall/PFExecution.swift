import Foundation
import Darwin
import CPhysicalHostAuthority

public struct PFEnableToken: Codable, Equatable, Sendable {
    public let rawValue: UInt64
    internal init(rawValue: UInt64) { self.rawValue = rawValue }
}

/// A closed command vocabulary. There is no shell, executable-path, environment,
/// arbitrary argument or external-configuration API.
public enum PFCommand: Sendable, Equatable {
    case status, interfaces, states, references, ownedRules, ownedChildren
    case physicalRootRules, physicalRecursiveRules, physicalRecursiveAnchors, physicalOwnedTranslation
    case validate(PFRenderedPolicy), replace(PFRenderedPolicy)
    case acquireEnableReference, releaseEnableReference(PFEnableToken), clearOwnedRules
    case resetConnectionsForAuthorizedPhysicalTrial

    public var arguments: [String] {
        switch self {
        case .status: return ["-s", "info"]
        case .interfaces: return ["-s", "Interfaces", "-v"]
        case .states: return ["-s", "states", "-vv"]
        case .references: return ["-s", "References"]
        case .ownedRules: return ["-a", PFOwnership.anchor, "-s", "rules"]
        case .ownedChildren: return ["-a", PFOwnership.anchor, "-s", "Anchors"]
        case .physicalRootRules: return ["-s", "rules"]
        case .physicalRecursiveRules: return ["-a", "*", "-s", "rules"]
        case .physicalRecursiveAnchors: return ["-a", "*", "-s", "Anchors"]
        case .physicalOwnedTranslation: return ["-a", PFOwnership.anchor, "-s", "nat"]
        case .validate: return ["-n", "-a", PFOwnership.anchor, "-R", "-o", "none", "-f", "-"]
        case .replace: return ["-a", PFOwnership.anchor, "-R", "-o", "none", "-f", "-"]
        case .acquireEnableReference: return ["-E"]
        case .releaseEnableReference(let token): return ["-X", String(token.rawValue)]
        case .clearOwnedRules: return ["-a", PFOwnership.anchor, "-F", "rules"]
        case .resetConnectionsForAuthorizedPhysicalTrial: return ["-F", "states"]
        }
    }
    public var standardInput: Data? {
        switch self {
        case .validate(let policy), .replace(let policy): return Data(policy.text.utf8)
        default: return nil
        }
    }
    public var operation: String {
        switch self {
        case .status: return "status"
        case .interfaces: return "interfaces"
        case .states: return "states"
        case .references: return "enable-references"
        case .ownedRules: return "owned-rules"
        case .ownedChildren: return "owned-children"
        case .physicalRootRules: return "read-physical-root-rules"
        case .physicalRecursiveRules: return "read-physical-recursive-rules"
        case .physicalRecursiveAnchors: return "read-physical-recursive-anchors"
        case .physicalOwnedTranslation: return "read-physical-owned-translation"
        case .validate: return "validate-owned-policy"
        case .replace: return "replace-owned-policy"
        case .acquireEnableReference: return "acquire-enable-reference"
        case .releaseEnableReference: return "release-owned-enable-reference"
        case .clearOwnedRules: return "clear-owned-filter-rules"
        case .resetConnectionsForAuthorizedPhysicalTrial: return "consume-single-approved-connection-reset"
        }
    }
}

public struct PFCommandResult: Sendable, Equatable {
    public let standardOutput: String
    public let standardError: String
    public let exitStatus: Int32
    public let outputWasTruncated: Bool
    public init(standardOutput: String = "", standardError: String = "", exitStatus: Int32 = 0,
                outputWasTruncated: Bool = false) {
        self.standardOutput = standardOutput; self.standardError = standardError
        self.exitStatus = exitStatus; self.outputWasTruncated = outputWasTruncated
    }
}

/// Injection is for pure checks. The live executor cannot be configured to skip
/// authority validation, and an injected fake is never evidence of enforcement.
public protocol PFExecuting: Sendable {
    func execute(_ command: PFCommand) async throws -> PFCommandResult
}

internal enum PFSystemAuthority {
    static func authorize() throws {
        guard getuid() == 0, geteuid() == 0 else {
            throw PFError.authorityDenied("real and effective root are required")
        }
        var model = [CChar](repeating: 0, count: 256)
        var length = model.count
        guard sysctlbyname("hw.model", &model, &length, nil, 0) == 0,
              length > 1, length <= model.count else {
            throw PFError.authorityDenied("cannot establish hw.model")
        }
        if !String(decoding: model.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self).hasPrefix("VirtualMac") {
            // Enrollment outlasts the boot-scoped activation permit for offline recovery.
            guard veyra_host_authorized() == 0 else {
                throw PFError.authorityDenied("physical host is not enrolled")
            }
            return
        }
        // Guest marker failures never fall back to physical host enrollment.
        // Walk from a trusted root fd using openat + NOFOLLOW. Merely checking a
        // marker's final owner is insufficient (writable/symlink ancestors matter).
        let fd = try openProtectedFile(components: ["Library", "Application Support", "VeyraSystemLab", "guest-authority.json"],
                                       maximumSize: 1024)
        defer { close(fd) }
        let data = try readBounded(fd: fd, maximumSize: 1024)
        let exactMarker = "{\"schemaVersion\":1,\"guestOnly\":true,\"labID\":\"\(PFOwnership.authorityLabID)\"}"
        guard data == Data(exactMarker.utf8) || data == Data((exactMarker + "\n").utf8) else {
            throw PFError.authorityDenied("fixed VM marker does not contain the exact authorized lab identity")
        }
    }

    static func validate(_ fd: Int32, directory: Bool, exactMode: mode_t? = nil, maximumSize: Int? = nil) throws {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == 0,
              info.st_mode & (S_IWGRP | S_IWOTH) == 0,
              info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG),
              directory || info.st_nlink == 1 else {
            throw PFError.authorityDenied("system authority path is not a protected root-owned regular object")
        }
        if let exactMode, info.st_mode & 0o7777 != exactMode {
            throw PFError.authorityDenied("system authority object has unexpected permissions")
        }
        if let maximumSize, info.st_size < 0 || info.st_size > maximumSize {
            throw PFError.authorityDenied("system authority object is oversized")
        }
    }

    static func openProtectedFile(components: [String], maximumSize: Int, fileMode: mode_t? = 0o600) throws -> Int32 {
        var parent = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw PFError.authorityDenied("cannot open system authority root") }
        do {
            try validate(parent, directory: true)
            for (index, part) in components.enumerated() {
                let last = index == components.count - 1
                let child = openat(parent, part, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (last ? 0 : O_DIRECTORY))
                guard child >= 0 else { throw PFError.authorityDenied("fixed system authority marker is absent or inaccessible") }
                do { try validate(child, directory: !last, exactMode: last ? fileMode : nil, maximumSize: last ? maximumSize : nil) }
                catch { close(child); throw error }
                close(parent); parent = child
            }
            return parent
        } catch { close(parent); throw error }
    }

    static func readBounded(fd: Int32, maximumSize: Int) throws -> Data {
        var data = Data()
        var bytes = [UInt8](repeating: 0, count: min(4096, maximumSize + 1))
        while true {
            let count = Darwin.read(fd, &bytes, bytes.count)
            if count == 0 { return data }
            if count < 0 { if errno == EINTR { continue }; throw PFError.journalFailure("bounded file read failed") }
            guard data.count + count <= maximumSize else { throw PFError.outputLimitExceeded }
            data.append(contentsOf: bytes.prefix(count))
        }
    }
}

/// The only live process executor. Even read-only pfctl commands open /dev/pf,
/// so both guest and enrolled host use require system authority.
internal struct SystemPFExecutor: PFExecuting {
    init() {}
    func execute(_ command: PFCommand) async throws -> PFCommandResult {
        try await Task.detached(priority: .userInitiated) { try PFBoundedProcess.run(.pfctl(command)) }.value
    }
}

internal enum PFBoundedProcess {
    static func run(_ invocation: PFInvocation) throws -> PFCommandResult {
        // System authority AND protected installation digest pins are checked
        // before EVERY spawn, including read-only operations.
        try PFExecutableIntegrity.validate(invocation.executable)
        guard (invocation.standardInput?.count ?? 0) <= 65_536 else { throw PFError.invalidPolicy("rendered policy exceeds fixed input limit") }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: invocation.executable.rawValue)
        process.arguments = invocation.arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C"]
        process.currentDirectoryURL = URL(fileURLWithPath: "/", isDirectory: true)
        let output = Pipe(), error = Pipe(), input = Pipe()
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        process.standardOutput = output; process.standardError = error; process.standardInput = input
        let out = PFBoundedCapture(), err = PFBoundedCapture()
        let done = DispatchSemaphore(value: 0), readers = DispatchGroup()
        process.terminationHandler = { _ in done.signal() }
        if case .pfctl(.resetConnectionsForAuthorizedPhysicalTrial) = invocation {
            guard veyra_host_consume_reconnect() == 0 else {
                throw PFError.authorityDenied("this physical trial has no unused explicit connection-reset approval")
            }
        }
        do { try process.run() }
        catch { throw PFError.commandFailed(invocation.operation, -1, "cannot launch fixed protected executable") }
        for (handle, sink) in [(output.fileHandleForReading, out), (error.fileHandleForReading, err)] {
            readers.enter()
            DispatchQueue.global(qos: .utility).async {
                defer { readers.leave() }
                var buffer = [UInt8](repeating: 0, count: 4096)
                while true {
                    let count = Darwin.read(handle.fileDescriptor, &buffer, buffer.count)
                    if count == 0 { break }
                    if count < 0 { if errno == EINTR { continue }; sink.markReadFailure(); break }
                    sink.append(buffer.prefix(count))
                }
            }
        }
        // Input writing is concurrent too: a stalled parser cannot block the
        // deadline while a bounded (up to 64 KiB) typed policy fills its pipe.
        let inputDone = DispatchGroup(), inputFailure = PFBoundedCapture()
        let inputBytes = invocation.standardInput
        inputDone.enter()
        DispatchQueue.global(qos: .utility).async {
            defer { try? input.fileHandleForWriting.close(); inputDone.leave() }
            if let inputBytes {
                do { try input.fileHandleForWriting.write(contentsOf: inputBytes) }
                catch { inputFailure.markReadFailure() }
            }
        }
        var timedOut = false
        if done.wait(timeout: .now() + 5) == .timedOut {
            timedOut = true; process.terminate()
            if done.wait(timeout: .now() + 0.25) == .timedOut {
                _ = kill(process.processIdentifier, SIGKILL)
                _ = done.wait(timeout: .now() + 2)
            }
        }
        let drained = readers.wait(timeout: .now() + 2) == .success
        try? output.fileHandleForReading.close(); try? error.fileHandleForReading.close()
        if timedOut { throw PFError.processTimedOut }
        guard drained, inputDone.wait(timeout: .now() + 2) == .success else { throw PFError.outputLimitExceeded }
        guard !inputFailure.snapshot().1 else { throw PFError.commandFailed(invocation.operation, -1, "bounded standard input could not be delivered") }
        let stdout = out.snapshot(), stderr = err.snapshot()
        return PFCommandResult(standardOutput: stdout.0, standardError: stderr.0,
                               exitStatus: process.terminationStatus,
                               outputWasTruncated: stdout.1 || stderr.1)
    }
}

private final class PFBoundedCapture: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private var truncated = false
    private let limit = 65_536
    func append(_ bytes: ArraySlice<UInt8>) {
        lock.lock(); defer { lock.unlock() }
        let remaining = limit - data.count
        data.append(contentsOf: bytes.prefix(remaining))
        if bytes.count > remaining { truncated = true }
    }
    func markReadFailure() { lock.lock(); truncated = true; lock.unlock() }
    func snapshot() -> (String, Bool) {
        lock.lock(); defer { lock.unlock() }
        return (String(decoding: data, as: UTF8.self), truncated)
    }
}
