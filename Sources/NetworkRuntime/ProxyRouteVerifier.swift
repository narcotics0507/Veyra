import Foundation
import Darwin

public struct ProxyRouteVerification: Sendable, Equatable {
    public let latencyMilliseconds: Int
    public let verifiedAt: Date

    public init(latencyMilliseconds: Int, verifiedAt: Date) {
        self.latencyMilliseconds = latencyMilliseconds
        self.verifiedAt = verifiedAt
    }
}

/// Deliberately closed and redacted: neither a destination nor a transport error escapes.
public enum ProxyRouteVerificationError: Error, LocalizedError, Sendable, Equatable {
    case invalidTarget
    case connectionFailed
    case unexpectedResponse
    case timedOut

    public var errorDescription: String? {
        switch self {
        case .invalidTarget: "The route verification target is invalid."
        case .connectionFailed: "The local proxy could not verify the route."
        case .unexpectedResponse: "The route verification response was unexpected."
        case .timedOut: "The route verification timed out."
        }
    }
}

public enum ProxyRouteVerifier {
    /// One explicit request through the managed mixed HTTP proxy, never its controller.
    /// Public targets require HTTPS; numeric loopback HTTP exists only for local fixtures.
    public static func verify(port: Int, url: URL = URL(string: "https://www.google.com/generate_204")!) async throws -> ProxyRouteVerification {
        try Task.checkCancellation()
        guard (1024...65535).contains(port),
              let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil,
              parts.query == nil, parts.fragment == nil,
              parts.port.map({ (1...65535).contains($0) }) ?? true,
              url.absoluteString.utf8.count <= 4096,
              parts.scheme?.lowercased() == "https" ||
                (parts.scheme?.lowercased() == "http" && ["127.0.0.1", "::1", "[::1]"].contains(host))
        else { throw ProxyRouteVerificationError.invalidTarget }
        let operation = CurlRouteProbe()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                operation.start(port: port, url: url, continuation: continuation)
            }
        } onCancel: {
            operation.cancel()
        }
    }
}

/// Native CFNetwork was tested with both-scheme connectionProxyDictionary and macOS 14
/// ProxyConfiguration.allowFailover=false. It still bypassed the proxy for numeric loopback
/// (proxy accepts=0, origin accepts=1). A 204 or post-hoc metrics check is not fail-closed.
/// Use only the preinstalled absolute-path curl with explicit no-bypass proxy semantics.
/// The isolated process has no cookies, authentication/cache history, user config or inherited
/// proxy/CA/DYLD environment. Its default certificate/hostname validation is never weakened.
private final class CurlRouteProbe: @unchecked Sendable {
    private static let maximumOutputBytes = 512
    private let lock = NSLock()
    private let process = Process()
    private let output = Pipe()
    private var continuation: CheckedContinuation<ProxyRouteVerification, any Error>?
    private var pendingError: (any Error)?
    private var collected = Data()
    private var launchCompleted = false
    private var exited = false
    private var outputEnded = false
    private var finished = false
    private var exitStatus: Int32 = -1
    private var deadline: DispatchWorkItem?
    private var forceStop: DispatchWorkItem?
    private let started = ContinuousClock.now

    func start(port: Int, url: URL, continuation: CheckedContinuation<ProxyRouteVerification, any Error>) {
        lock.withLock { self.continuation = continuation }
        if lock.withLock({ pendingError != nil }) {
            lock.withLock { launchCompleted = true; exited = true; outputEnded = true }
            completeIfReady()
            return
        }
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/var/empty", "CURL_HOME": "/var/empty", "LC_ALL": "C"]
        process.currentDirectoryURL = URL(fileURLWithPath: "/var/empty", isDirectory: true)
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.standardOutput = output
        process.arguments = [
            "--disable", // MUST be first: never read any .curlrc.
            "--silent", "--proxy", "http://127.0.0.1:\(port)", "--noproxy", "",
            "--proto", "=http,https", "--proto-redir", "=https",
            "--no-location", "--max-redirs", "0", "--retry", "0",
            "--connect-timeout", "5", "--max-time", "11", "--max-filesize", "32768",
            "--tlsv1.2", "--no-ssl-auto-client-cert", "--no-sessionid", "--http1.1",
            "--header", "Cache-Control: no-store", "--header", "Connection: close",
            "--output", "/dev/null",
            // Capture only bounded status/body-framing metadata, never response content.
            "--write-out", "%{http_code}\n%{size_download}\n%header{content-length}\n%header{transfer-encoding}\n",
            "--url", url.absoluteString
        ]
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in self?.readOutput(handle) }
        process.terminationHandler = { [self] child in
            lock.withLock { exited = true; exitStatus = child.terminationStatus }
            completeIfReady()
        }
        let timeout = DispatchWorkItem { [weak self] in self?.stop(with: ProxyRouteVerificationError.timedOut) }
        lock.withLock { deadline = timeout }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 12, execute: timeout)
        do {
            try process.run()
            lock.withLock { launchCompleted = true }
            if lock.withLock({ pendingError != nil }) { terminateOwnedProcess() }
            completeIfReady()
        } catch {
            output.fileHandleForReading.readabilityHandler = nil
            try? output.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            lock.withLock {
                if pendingError == nil { pendingError = ProxyRouteVerificationError.connectionFailed }
                launchCompleted = true; exited = true; outputEnded = true
            }
            completeIfReady()
        }
    }

    func cancel() { stop(with: CancellationError()) }

    private func stop(with error: any Error) {
        let needsStop = lock.withLock {
            guard !finished else { return false }
            if pendingError == nil || error is CancellationError { pendingError = error }
            return launchCompleted && !exited
        }
        if needsStop { terminateOwnedProcess() }
        completeIfReady()
    }

    private func terminateOwnedProcess() {
        guard process.isRunning else { return }
        process.terminate()
        let forceStop = DispatchWorkItem { [weak self] in
            guard let self, self.process.isRunning else { return }
            // Signal only this still-owned Process, never a process name or discovered PID.
            let pid = self.process.processIdentifier
            if pid > 0 && self.process.isRunning { _ = Darwin.kill(pid, SIGKILL) }
        }
        let schedule = lock.withLock {
            guard self.forceStop == nil, !exited else { return false }
            self.forceStop = forceStop
            return true
        }
        if schedule { DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(250), execute: forceStop) }
    }

    private func readOutput(_ handle: FileHandle) {
        do {
            let data = try handle.read(upToCount: Self.maximumOutputBytes + 1) ?? Data()
            if data.isEmpty {
                handle.readabilityHandler = nil
                lock.withLock { outputEnded = true }
                completeIfReady()
                return
            }
            let overflow = lock.withLock {
                guard collected.count + data.count <= Self.maximumOutputBytes else { return true }
                collected.append(data)
                return false
            }
            if overflow { stop(with: ProxyRouteVerificationError.unexpectedResponse) }
        } catch {
            handle.readabilityHandler = nil
            lock.withLock { outputEnded = true }
            stop(with: ProxyRouteVerificationError.connectionFailed)
        }
    }

    /// Resume only after Foundation has observed/reaped our child and stdout has reached EOF.
    /// No blocking waitUntilExit, polling waitpid, unowned PID signal, or orphaned request task.
    private func completeIfReady() {
        let state = lock.withLock { () -> (CheckedContinuation<ProxyRouteVerification, any Error>, (any Error)?, Int32, Data, DispatchWorkItem?, DispatchWorkItem?)? in
            guard !finished, launchCompleted, exited, outputEnded, let continuation else { return nil }
            finished = true
            self.continuation = nil
            return (continuation, pendingError, exitStatus, collected, deadline, forceStop)
        }
        guard let (continuation, error, status, data, deadline, forceStop) = state else { return }
        deadline?.cancel(); forceStop?.cancel()
        process.terminationHandler = nil
        output.fileHandleForReading.readabilityHandler = nil
        try? output.fileHandleForReading.close()
        try? output.fileHandleForWriting.close()
        if let error { continuation.resume(throwing: error); return }
        if status == 28 { continuation.resume(throwing: ProxyRouteVerificationError.timedOut); return }
        if status == 63 { continuation.resume(throwing: ProxyRouteVerificationError.unexpectedResponse); return }
        guard status == 0 else { continuation.resume(throwing: ProxyRouteVerificationError.connectionFailed); return }
        let fields = String(decoding: data, as: UTF8.self).components(separatedBy: "\n")
        guard fields.count == 5, fields[4].isEmpty, let code = Int(fields[0]) else {
            continuation.resume(throwing: ProxyRouteVerificationError.unexpectedResponse); return
        }
        if code == 407 { continuation.resume(throwing: ProxyRouteVerificationError.connectionFailed); return }
        guard code == 204, Double(fields[1]) == 0,
              fields[2].isEmpty || fields[2].trimmingCharacters(in: .whitespaces) == "0",
              fields[3].isEmpty else {
            continuation.resume(throwing: ProxyRouteVerificationError.unexpectedResponse); return
        }
        let elapsed = started.duration(to: .now).components
        let milliseconds = max(0, Int(elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))
        continuation.resume(returning: ProxyRouteVerification(latencyMilliseconds: milliseconds, verifiedAt: Date()))
    }
}
