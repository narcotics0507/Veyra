import Darwin
import Foundation

public enum SystemOrdinaryTrafficVerifier {
    /// A direct policy can have working Internet without direct Google access.
    public static func verifyDirect() async throws -> SystemOrdinaryTrafficVerification {
        try await verify(url: URL(string: "https://cp.cloudflare.com/generate_204")!)
    }

    /// This has no proxy address or port. Routing is exclusively the operating system's routing.
    /// A successful response alone is NOT proof of TUN ownership or packet-filter enforcement.
    public static func verify(url: URL = URL(string: "https://www.google.com/generate_204")!) async throws -> SystemOrdinaryTrafficVerification {
        try Task.checkCancellation()
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil, components.query == nil, components.fragment == nil,
              components.port.map({ (1...65535).contains($0) }) ?? true,
              url.absoluteString.utf8.count <= 4096,
              components.scheme == "https" || (components.scheme == "http" && ["127.0.0.1", "::1", "[::1]"].contains(host)) else {
            throw ProxyRouteVerificationError.invalidTarget
        }
        let operation = OrdinaryRouteRequest()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { operation.start(url: url, continuation: $0) }
        } onCancel: { operation.cancel() }
    }
}

private final class OrdinaryRouteRequest: @unchecked Sendable {
    private let lock = NSLock()
    private let process = Process()
    private let output = Pipe()
    private var continuation: CheckedContinuation<SystemOrdinaryTrafficVerification, any Error>?
    private var error: (any Error)?
    private var bytes = Data()
    private var launched = false
    private var exited = false
    private var outputEnded = false
    private var finished = false
    private var exitStatus: Int32 = -1
    private var deadline: DispatchWorkItem?
    private var forceStop: DispatchWorkItem?
    private let started = ContinuousClock.now

    func start(url: URL, continuation: CheckedContinuation<SystemOrdinaryTrafficVerification, any Error>) {
        lock.withLock { self.continuation = continuation }
        if lock.withLock({ error != nil }) {
            lock.withLock { launched = true; exited = true; outputEnded = true }
            complete()
            return
        }
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/var/empty", "CURL_HOME": "/var/empty", "LC_ALL": "C"]
        process.currentDirectoryURL = URL(fileURLWithPath: "/var/empty", isDirectory: true)
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.standardOutput = output
        process.arguments = [
            "--disable", "--silent", "--proxy", "", "--noproxy", "*",
            "--proto", "=http,https", "--proto-redir", "=https", "--no-location", "--max-redirs", "0", "--retry", "0",
            "--connect-timeout", "5", "--max-time", "11", "--max-filesize", "32768",
            "--tlsv1.2", "--no-ssl-auto-client-cert", "--no-sessionid", "--http1.1",
            "--header", "Cache-Control: no-store", "--header", "Connection: close", "--output", "/dev/null",
            "--write-out", "%{http_code}\n%{size_download}\n%header{content-length}\n%header{transfer-encoding}\n",
            "--url", url.absoluteString
        ]
        output.fileHandleForReading.readabilityHandler = { [weak self] in self?.read($0) }
        process.terminationHandler = { [self] child in
            lock.withLock { exited = true; exitStatus = child.terminationStatus }
            complete()
        }
        let deadline = DispatchWorkItem { [weak self] in self?.stop(ProxyRouteVerificationError.timedOut) }
        lock.withLock { self.deadline = deadline }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 12, execute: deadline)
        do {
            try process.run()
            lock.withLock { launched = true }
            if lock.withLock({ error != nil }) { terminateOwnedProcess() }
            complete()
        } catch {
            output.fileHandleForReading.readabilityHandler = nil
            try? output.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            lock.withLock {
                if self.error == nil { self.error = ProxyRouteVerificationError.connectionFailed }
                launched = true; exited = true; outputEnded = true
            }
            complete()
        }
    }

    func cancel() { stop(CancellationError()) }

    private func stop(_ error: any Error) {
        let needsStop = lock.withLock {
            guard !finished else { return false }
            if self.error == nil || error is CancellationError { self.error = error }
            return launched && !exited
        }
        if needsStop { terminateOwnedProcess() }
        complete()
    }

    private func terminateOwnedProcess() {
        guard process.isRunning else { return }
        process.terminate()
        let escalation = DispatchWorkItem { [weak self] in
            guard let self, self.process.isRunning else { return }
            let pid = self.process.processIdentifier
            if pid > 0, self.process.isRunning { _ = Darwin.kill(pid, SIGKILL) }
        }
        let schedule = lock.withLock {
            guard forceStop == nil, !exited else { return false }
            forceStop = escalation
            return true
        }
        if schedule { DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(250), execute: escalation) }
    }

    private func read(_ handle: FileHandle) {
        do {
            let next = try handle.read(upToCount: 513) ?? Data()
            if next.isEmpty {
                handle.readabilityHandler = nil
                lock.withLock { outputEnded = true }
                complete()
                return
            }
            let overflow = lock.withLock {
                guard bytes.count + next.count <= 512 else { return true }
                bytes.append(next)
                return false
            }
            if overflow { stop(ProxyRouteVerificationError.unexpectedResponse) }
        } catch {
            handle.readabilityHandler = nil
            lock.withLock { outputEnded = true }
            stop(ProxyRouteVerificationError.connectionFailed)
        }
    }

    /// Cancellation joins the observed child exit and stdout EOF before releasing the caller.
    private func complete() {
        let state = lock.withLock { () -> (CheckedContinuation<SystemOrdinaryTrafficVerification, any Error>, (any Error)?, Int32, Data, DispatchWorkItem?, DispatchWorkItem?)? in
            guard !finished, launched, exited, outputEnded, let continuation else { return nil }
            finished = true
            self.continuation = nil
            return (continuation, error, exitStatus, bytes, deadline, forceStop)
        }
        guard let (continuation, error, status, bytes, deadline, escalation) = state else { return }
        deadline?.cancel(); escalation?.cancel()
        process.terminationHandler = nil
        output.fileHandleForReading.readabilityHandler = nil
        try? output.fileHandleForReading.close()
        try? output.fileHandleForWriting.close()
        if let error { continuation.resume(throwing: error); return }
        if status == 28 { continuation.resume(throwing: ProxyRouteVerificationError.timedOut); return }
        if status == 63 { continuation.resume(throwing: ProxyRouteVerificationError.unexpectedResponse); return }
        guard status == 0 else { continuation.resume(throwing: ProxyRouteVerificationError.connectionFailed); return }
        let fields = String(decoding: bytes, as: UTF8.self).components(separatedBy: "\n")
        guard fields.count == 5, fields[4].isEmpty, fields[0] == "204", Double(fields[1]) == 0,
              fields[2].isEmpty || fields[2].trimmingCharacters(in: .whitespaces) == "0", fields[3].isEmpty else {
            continuation.resume(throwing: ProxyRouteVerificationError.unexpectedResponse)
            return
        }
        let elapsed = started.duration(to: .now).components
        let latency = max(1, Int(elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))
        continuation.resume(returning: SystemOrdinaryTrafficVerification(latencyMilliseconds: latency, verifiedAt: Date()))
    }
}
