import Foundation
import Darwin
import NetworkRuntime

struct ModernCheckFailure: Error, CustomStringConvertible, Sendable {
    let description: String
    init(_ description: String) { self.description = description }
}

/// Owns only its own Process. No PID search, synchronous waitUntilExit, or inherited user configuration.
final class OwnedFixtureProcess: @unchecked Sendable {
    private let process = Process()
    private let logURL: URL
    let label: String
    var isRunning: Bool { process.isRunning }

    init(executable: URL, arguments: [String], directory: URL, label: String, trustedCA: URL? = nil) throws {
        self.label = label
        logURL = directory.appendingPathComponent(label + ".log")
        try Self.privateFile(Data(), at: logURL)
        let output = try FileHandle(forWritingTo: logURL)
        defer { try? output.close() }
        process.executableURL = executable; process.arguments = arguments
        process.currentDirectoryURL = directory
        var environment = EngineHostProtocol.sanitizedEnvironment
        // Only this isolated test Process sees the temporary CA path. Production environment is unchanged.
        if let trustedCA { environment["SSL_CERT_FILE"] = trustedCA.path }
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output; process.standardError = output
        do { try process.run() }
        catch { throw ModernCheckFailure("\(label): could not launch the explicitly owned fixture process.") }
    }

    func waitForExit(timeout: Duration = .seconds(8)) async throws -> Int32 {
        let deadline = ContinuousClock.now + timeout
        while process.isRunning, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        guard !process.isRunning else {
            _ = await stop()
            throw ModernCheckFailure("\(label): fixture process exceeded its bounded deadline.")
        }
        return process.terminationStatus
    }

    @discardableResult func stop() async -> Bool {
        if process.isRunning { process.terminate() }
        let deadline = ContinuousClock.now + .seconds(1.5)
        while process.isRunning, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(20)) }
        if process.isRunning { _ = Darwin.kill(process.processIdentifier, SIGKILL) }
        let killDeadline = ContinuousClock.now + .seconds(1.5)
        while process.isRunning, ContinuousClock.now < killDeadline { try? await Task.sleep(for: .milliseconds(20)) }
        return !process.isRunning
    }

    func boundedLog() -> String {
        guard let handle = try? FileHandle(forReadingFrom: logURL) else { return "" }
        defer { try? handle.close() }
        let data = (try? handle.read(upToCount: 65_536)) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }

    static func privateFile(_ data: Data, at url: URL) throws {
        guard FileManager.default.createFile(atPath: url.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw ModernCheckFailure("Cannot create an owner-only fixture file.")
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    static func privateDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }
}
