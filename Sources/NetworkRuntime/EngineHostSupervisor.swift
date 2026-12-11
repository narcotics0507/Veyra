import Foundation
import Darwin
import NetworkPolicy

/// Used only by NetworkEngineHost. Owns Process objects, never discovers or kills PIDs by name.
public actor EngineHostSupervisor {
    public let sessionID = UUID()
    private let root: URL
    private let mihomoURL: URL
    private let coreDNSURL: URL
    private static let geoDataNames = ["geoip.dat", "geosite.dat"]
    private var mihomo: Process?
    private var coreDNS: Process?
    private var auxiliary: Process?
    private var current: PreparedGeneration?
    private var launchedGenerationID: UUID?
    private struct FrozenGeneration { let generation: PreparedGeneration; let files: [String: Data] }
    private var generations: [UUID: FrozenGeneration] = [:]
    private var reloadHistory: [UUID] = []
    private var runtime = EngineRuntimeStatus()
    private var busy = false
    private var shuttingDown = false
    private var cleanupTask: Task<Bool, Never>?
    /// Unexpected-exit cleanup is a joinable state transition, not a competing client mutation.
    private var failureTransition: Task<Void, Never>?

    public init(runtimeRoot: URL, mihomoURL: URL, coreDNSURL: URL) throws {
        self.root = runtimeRoot
        self.mihomoURL = mihomoURL; self.coreDNSURL = coreDNSURL
        try Self.validateRoot(runtimeRoot)
        guard [mihomoURL, coreDNSURL].allSatisfy({ $0.isFileURL && FileManager.default.isExecutableFile(atPath: $0.path) }) else { throw EngineRuntimeError.enginesUnavailable }
    }

    public func handle(_ request: EngineHostRequest) async -> EngineHostResponse {
        do {
            if request.operation == "status" {
                await monitor()
            } else {
                // A monitor-triggered peer shutdown belongs to the failed generation.
                // Join its complete transition before health/restore can inspect or replace it.
                if let failureTransition { await failureTransition.value }
                guard !shuttingDown else { throw EngineRuntimeError.hostLost }
                guard !busy else { throw EngineRuntimeError.busy }
                busy = true
                defer { busy = false }
                switch request.operation {
                case "apply":
                    guard let generation = request.generation else { throw EngineRuntimeError.invalidRequest }
                    let frozen = try freeze(generation)
                    // Retain exact bytes independently of mutable credentials/configuration stores.
                    guard generations.count < 64 || generations[generation.id] != nil else { throw EngineRuntimeError.invalidRequest }
                    generations[generation.id] = frozen
                    try await activate(frozen)
                case "reload":
                    guard let generation = request.generation else { throw EngineRuntimeError.invalidRequest }
                    try await reload(try freeze(generation))
                case "restore":
                    guard let token = request.token, token.hostSessionID == sessionID, let frozen = generations[token.generationID] else { throw EngineRuntimeError.snapshotUnavailable }
                    try await activate(frozen)
                case "health":
                    do { try await checkReadiness() }
                    catch {
                        try await stopChildren()
                        guard !shuttingDown else { throw EngineRuntimeError.hostLost }
                        runtime.profileID = nil
                        setState(.failed, "Engine readiness failed; owned peers stopped.")
                        throw EngineRuntimeError.readinessFailed
                    }
                case "stop":
                    setState(.stopping, "Stopping owned engine processes.")
                    try await stopChildren(); current = nil
                    runtime.profileID = nil; runtime.generationID = nil
                    let removed = cleanupGenerations()
                    setState(.stopped, removed ? "Engines stopped; private generations removed." : "Engines stopped; private generation cleanup was refused.")
                    if !removed { throw EngineRuntimeError.unsafePath }
                default: throw EngineRuntimeError.invalidRequest
                }
            }
            return EngineHostResponse(id: request.id, sessionID: sessionID, status: runtime)
        } catch {
            return EngineHostResponse(id: request.id, sessionID: sessionID, status: runtime, error: (error as? EngineRuntimeError) ?? .launchFailed)
        }
    }

    private func reload(_ replacement: FrozenGeneration) async throws {
        let target = replacement.generation
        guard runtime.state == .running, let current, let previous = generations[current.id],
              current.profileID == target.profileID, current.listeners == target.listeners,
              current.probeName == target.probeName, current.probeValue == target.probeValue,
              previous.files["Corefile"] == replacement.files["Corefile"],
              let control = previous.files["control.json"], control == replacement.files["control.json"],
              let payload = replacement.files["mihomo.yaml"], let original = previous.files["mihomo.yaml"],
              generations.count < 64 || generations[target.id] != nil else {
            throw EngineRuntimeError.invalidRequest
        }
        let client = LocalControlClient(access: try LocalControlAccess.load(generation: current, root: root))
        if target.requiresGeoData == true {
            guard let launchedGenerationID, let launched = generations[launchedGenerationID] else {
                throw EngineRuntimeError.invalidRequest
            }
            try prepareGeoData(for: launched.generation)
        }
        do {
            try await client.reload(payload)
            try await checkReadiness()
        } catch {
            guard !shuttingDown else { throw EngineRuntimeError.hostLost }
            do {
                try await client.reload(original)
                try await checkReadiness()
            } catch {
                runtime.profileID = nil
                setState(.failed, "无法确认热更新回退后的连接状态。")
                throw EngineRuntimeError.readinessFailed
            }
            throw error
        }
        guard !shuttingDown else { throw EngineRuntimeError.hostLost }
        generations[target.id] = replacement
        self.current = target
        runtime.profileID = target.profileID
        runtime.generationID = target.id
        reloadHistory.append(target.id)
        if reloadHistory.count > 16,
           let index = reloadHistory.firstIndex(where: { $0 != target.id && $0 != launchedGenerationID }),
           let obsolete = generations[reloadHistory[index]],
           (try? PrivateRuntimePaths.removeGeneration(obsolete.generation, root: root)) != nil {
            generations.removeValue(forKey: reloadHistory.remove(at: index))
        }
        setState(.running, "配置已热更新。")
    }

    public func monitor() async {
        guard failureTransition == nil, !busy, !shuttingDown, runtime.state == .running else { return }
        if mihomo?.isRunning != true || coreDNS?.isRunning != true {
            // Publish loss of readiness before yielding. Status remains truthful during cleanup.
            runtime.profileID = nil
            setState(.failed, "An owned engine exited; stopping its peer.")
            failureTransition = Task { await finishUnexpectedExit() }
        }
    }

    private func finishUnexpectedExit() async {
        defer { failureTransition = nil }
        do {
            try await stopChildren()
            guard !shuttingDown else { return }
            setState(.failed, "An owned engine exited; its peer was stopped.")
        } catch {
            // stopChildren retains ownership and publishes unknown if termination is unconfirmed.
        }
    }

    @discardableResult public func shutdown() async -> Bool {
        shuttingDown = true
        do { try await stopChildren() }
        catch { return false }
        if let failureTransition { await failureTransition.value }
        current = nil
        runtime.profileID = nil; runtime.generationID = nil
        _ = cleanupGenerations()
        setState(.stopped, "Engine host closed; owned processes stopped.")
        return true
    }

    private func activate(_ frozen: FrozenGeneration) async throws {
        setState(.starting, "Preparing isolated engine generation.")
        try await stopChildren()
        guard !shuttingDown else { throw EngineRuntimeError.hostLost }
        let generation = frozen.generation
        current = generation
        launchedGenerationID = generation.id
        runtime.profileID = nil; runtime.generationID = generation.id; runtime.listeners = generation.listeners
        do {
            try restoreFiles(frozen)
            if generation.requiresGeoData == true { try prepareGeoData(for: generation) }
            try EngineProbe.preflight(listeners: generation.listeners)
            if runtime.versions["mihomo"] != "1.19.34" {
                try await verifyVersion(url: mihomoURL, arguments: ["-v"], expected: "1.19.34", name: "mihomo")
            }
            if runtime.versions["coredns"] != "1.15.0" {
                try await verifyVersion(url: coreDNSURL, arguments: ["-version"], expected: "1.15.0", name: "coredns")
            }
            guard !shuttingDown else { throw EngineRuntimeError.hostLost }
            let validation = makeProcess(url: mihomoURL, arguments: ["-t", "-d", generation.directoryPath, "-f", generation.mihomoConfigPath], directory: generation.directoryPath)
            try validation.run()
            auxiliary = validation
            try await waitForExit(validation, timeout: 5)
            auxiliary = nil
            guard validation.terminationStatus == 0 else { throw EngineRuntimeError.validationFailed }
            guard !shuttingDown else { throw EngineRuntimeError.hostLost }
            let dns = makeProcess(url: coreDNSURL, arguments: ["-conf", generation.coreDNSConfigPath], directory: generation.directoryPath)
            try dns.run(); coreDNS = dns; runtime.coreDNSPID = dns.processIdentifier
            let proxy = makeProcess(url: mihomoURL, arguments: ["-d", generation.directoryPath, "-f", generation.mihomoConfigPath], directory: generation.directoryPath)
            try proxy.run(); mihomo = proxy; runtime.mihomoPID = proxy.processIdentifier
            let deadline = ContinuousClock.now + .seconds(8)
            var ready = false
            while ContinuousClock.now < deadline, !shuttingDown {
                guard proxy.isRunning, dns.isRunning else { throw EngineRuntimeError.readinessFailed }
                do { try await checkReadiness(); ready = true; break }
                catch { try await Task.sleep(for: .milliseconds(100)) }
            }
            guard ready, !shuttingDown else { throw EngineRuntimeError.readinessFailed }
            runtime.profileID = generation.profileID
            setState(.running, "Pinned engines running; local canary and SOCKS readiness verified.")
        } catch {
            try await stopChildren()
            guard !shuttingDown else { throw EngineRuntimeError.hostLost }
            runtime.profileID = nil
            setState(.failed, "Engine generation failed; owned processes stopped.")
            throw (error as? EngineRuntimeError) ?? EngineRuntimeError.launchFailed
        }
    }

    private func checkReadiness() async throws {
        guard let generation = current, mihomo?.isRunning == true, coreDNS?.isRunning == true else { throw EngineRuntimeError.readinessFailed }
        let direct = try await EngineProbe.queryTXT(name: generation.probeName, port: generation.listeners.coreDNSPort, timeout: 0.25)
        let forwarded = try await EngineProbe.queryTXT(name: generation.probeName, port: generation.listeners.mihomoDNSPort, timeout: 0.25)
        guard direct == generation.probeValue, forwarded == generation.probeValue else { throw EngineRuntimeError.readinessFailed }
        try await EngineProbe.tcpReadiness(port: generation.listeners.coreDNSPort, timeout: 0.25)
        try await EngineProbe.tcpReadiness(port: generation.listeners.mihomoDNSPort, timeout: 0.25)
        try await EngineProbe.socksGreeting(port: generation.listeners.mixedPort, timeout: 0.25)
        if let port = generation.listeners.socksPort { try await EngineProbe.socksGreeting(port: port, timeout: 0.25) }
        for port in generation.listeners.applicationPorts?.values.sorted() ?? [] {
            try await EngineProbe.socksGreeting(port: port, timeout: 0.25)
        }
        if let port = generation.listeners.httpPort { try await EngineProbe.tcpReadiness(port: port, timeout: 0.25) }
        if generation.listeners.controllerPort != nil {
            let access = try LocalControlAccess.load(generation: generation, root: root)
            _ = try await LocalControlClient(access: access).connections()
        }
        guard mihomo?.isRunning == true, coreDNS?.isRunning == true else { throw EngineRuntimeError.readinessFailed }
    }

    private func verifyVersion(url: URL, arguments: [String], expected: String, name: String) async throws {
        guard !shuttingDown else { throw EngineRuntimeError.hostLost }
        let process = makeProcess(url: url, arguments: arguments, directory: root.path)
        let pipe = Pipe(); let capture = BoundedEngineOutput()
        process.standardOutput = pipe; process.standardError = pipe
        pipe.fileHandleForReading.readabilityHandler = { handle in capture.append(handle.availableData) }
        defer { pipe.fileHandleForReading.readabilityHandler = nil; auxiliary = nil }
        try process.run()
        auxiliary = process
        try await waitForExit(process, timeout: 3)
        // Drain the final bytes after process exit without ever logging raw output.
        pipe.fileHandleForWriting.closeFile()
        pipe.fileHandleForReading.readabilityHandler = nil
        capture.append(pipe.fileHandleForReading.readDataToEndOfFile())
        let text = capture.text
        let escaped = NSRegularExpression.escapedPattern(for: expected)
        guard process.terminationStatus == 0, text.range(of: "(?<![0-9.])" + escaped + "(?![0-9.])", options: .regularExpression) != nil else { throw EngineRuntimeError.enginesUnavailable }
        runtime.versions[name] = expected
    }

    private func makeProcess(url: URL, arguments: [String], directory: String) -> Process {
        let process = Process(); process.executableURL = url; process.arguments = arguments
        process.currentDirectoryURL = URL(fileURLWithPath: directory, isDirectory: true)
        process.environment = EngineHostProtocol.sanitizedEnvironment
        process.standardInput = FileHandle.nullDevice
        // Production engine output is intentionally discarded: configs/credentials cannot leak to IPC or UI.
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        return process
    }

    private func waitForExit(_ process: Process, timeout: Double) async throws {
        let deadline = ContinuousClock.now + .seconds(timeout)
        while process.isRunning {
            guard ContinuousClock.now < deadline, !shuttingDown else {
                try await stopChildren(); throw EngineRuntimeError.deadlineExceeded
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        // Foundation observes and reaps its own Process children. Its synchronous
        // waitUntilExit can block a cooperative executor even after the child is gone.
    }

    private func stopChildren() async throws {
        if let cleanupTask {
            guard await cleanupTask.value else { throw cleanupUnconfirmed() }
            return
        }
        let processes = [auxiliary, mihomo, coreDNS].compactMap { $0 }
        let cleanup = Task { await Self.terminate(processes) }
        cleanupTask = cleanup
        // Reentrant EOF/signal shutdown joins the same bounded termination observation.
        let confirmed = await cleanup.value
        cleanupTask = nil
        guard confirmed else { throw cleanupUnconfirmed() }
        auxiliary = nil; mihomo = nil; coreDNS = nil
        runtime.mihomoPID = nil; runtime.coreDNSPID = nil
    }
    private func cleanupUnconfirmed() -> EngineRuntimeError {
        runtime.profileID = nil
        setState(.unknown, "Owned process termination was not confirmed; process ownership was retained.")
        return .cleanupUnconfirmed
    }
    private nonisolated static func terminate(_ processes: [Process]) async -> Bool {
        for process in processes where process.isRunning { process.terminate() }
        let deadline = ContinuousClock.now + .seconds(1.5)
        while processes.contains(where: { $0.isRunning }), ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(25))
        }
        for process in processes where process.isRunning { _ = Darwin.kill(process.processIdentifier, SIGKILL) }
        let killDeadline = ContinuousClock.now + .seconds(1.5)
        while processes.contains(where: { $0.isRunning }), ContinuousClock.now < killDeadline {
            try? await Task.sleep(for: .milliseconds(25))
        }
        // Do not race Foundation with waitpid, or trust a PID that could be reused.
        return processes.allSatisfy { !$0.isRunning }
    }
    private func cleanupGenerations() -> Bool {
        var removed = true
        for frozen in generations.values {
            do { try PrivateRuntimePaths.removeGeneration(frozen.generation, root: root) }
            catch { removed = false }
        }
        generations.removeAll()
        launchedGenerationID = nil
        reloadHistory.removeAll()
        return removed
    }

    private func setState(_ state: EngineRuntimeState, _ message: String) {
        runtime.state = state; runtime.message = message
        runtime.recentEvents.append(message)
        runtime.recentEvents = Array(runtime.recentEvents.suffix(32))
    }

    private static func validateRoot(_ root: URL) throws {
        try PrivateRuntimePaths.validate(root)
    }
    private func freeze(_ generation: PreparedGeneration) throws -> FrozenGeneration {
        let directory = URL(fileURLWithPath: generation.directoryPath, isDirectory: true)
        guard directory.deletingLastPathComponent().path == root.path, directory.lastPathComponent == generation.id.uuidString || directory.lastPathComponent == generation.id.uuidString.lowercased() else { throw EngineRuntimeError.unsafePath }
        try Self.validateRoot(directory)
        do { try generation.listeners.validate() } catch { throw EngineRuntimeError.invalidRequest }
        guard (generation.listeners.controllerPort == nil) == (generation.controlAccessPath == nil) else { throw EngineRuntimeError.invalidRequest }
        if generation.listeners.controllerPort != nil { _ = try LocalControlAccess.load(generation: generation, root: root) }
        guard [generation.mihomoConfigPath, generation.coreDNSConfigPath].allSatisfy({ URL(fileURLWithPath: $0).deletingLastPathComponent().path == directory.path }) else { throw EngineRuntimeError.unsafePath }
        guard generation.probeName.utf8.count <= 253, generation.probeValue.utf8.count <= 255 else { throw EngineRuntimeError.invalidRequest }
        var files: [String: Data] = [:]; var size = 0
        for file in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) {
            let attrs = try FileManager.default.attributesOfItem(atPath: file.path)
            guard PrivateRuntimePaths.isPrivateRegularFile(file) else { throw EngineRuntimeError.unsafePath }
            if Self.geoDataNames.contains(file.lastPathComponent) { continue } // Always supplied by the host.
            size += (attrs[.size] as? NSNumber)?.intValue ?? 0
            guard size <= 4_194_304, files.count < 32 else { throw EngineRuntimeError.invalidRequest }
            files[file.lastPathComponent] = try Data(contentsOf: file)
        }
        guard files[URL(fileURLWithPath: generation.mihomoConfigPath).lastPathComponent] != nil, files[URL(fileURLWithPath: generation.coreDNSConfigPath).lastPathComponent] != nil else { throw EngineRuntimeError.unsafePath }
        return FrozenGeneration(generation: generation, files: files)
    }

    private func prepareGeoData(for generation: PreparedGeneration) throws {
        let directory = URL(fileURLWithPath: generation.directoryPath, isDirectory: true)
        try Self.validateRoot(directory)
        let sourceDirectory = mihomoURL.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources/GeoData", isDirectory: true)
        for name in Self.geoDataNames {
            let source = sourceDirectory.appendingPathComponent(name)
            let destination = directory.appendingPathComponent(name)
            let metadata = try? source.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey])
            guard metadata?.isRegularFile == true, metadata?.isSymbolicLink == false,
                  let size = metadata?.fileSize, (1...32 * 1_024 * 1_024).contains(size) else {
                throw EngineRuntimeError.geoDataUnavailable
            }
            if FileManager.default.fileExists(atPath: destination.path), !PrivateRuntimePaths.isPrivateRegularFile(destination) {
                throw EngineRuntimeError.unsafePath
            }
            let data = try Data(contentsOf: source, options: .mappedIfSafe)
            guard data.count == size else { throw EngineRuntimeError.geoDataUnavailable }
            try data.write(to: destination, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        }
    }
    private func restoreFiles(_ frozen: FrozenGeneration) throws {
        let directory = URL(fileURLWithPath: frozen.generation.directoryPath, isDirectory: true)
        try Self.validateRoot(root); try Self.validateRoot(directory)
        for (name, data) in frozen.files {
            let file = directory.appendingPathComponent(name)
            if FileManager.default.fileExists(atPath: file.path) {
                guard PrivateRuntimePaths.isPrivateRegularFile(file) else { throw EngineRuntimeError.unsafePath }
            }
            try data.write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        }
    }
}

private final class BoundedEngineOutput: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func append(_ value: Data) { lock.lock(); defer { lock.unlock() }; data.append(value.prefix(max(0, 16_384 - data.count))) }
    var text: String { lock.lock(); defer { lock.unlock() }; return String(decoding: data, as: UTF8.self) }
}
