import Foundation
import Darwin
import NetworkPolicy

public actor ManagedEngineDriver: EngineDriver {
    private let locations: EngineLocations
    private let runtimeRoot: URL
    private let credentialProvider: any EngineCredentialProvider
    private let listeners: EngineListenSettings
    private let preparesApplicationPorts: Bool
    private var connection: EngineHostConnection?
    private var sessionID: UUID?
    private var lastStatus: EngineRuntimeStatus
    private var busy = false
    private struct GenerationMetadata {
        let generation: PreparedGeneration
        let proxyIDs: Set<UUID>
    }
    private var generations: [UUID: GenerationMetadata] = [:]
    private var trafficSampler = RuntimeTrafficSampler()
    private var trafficInFlight = false

    public init(locations: EngineLocations, runtimeRoot: URL, credentialProvider: any EngineCredentialProvider = NoEngineCredentials(),
                listeners: EngineListenSettings = .isolated, preparesApplicationPorts: Bool = false) {
        self.locations = locations; self.runtimeRoot = runtimeRoot
        self.credentialProvider = credentialProvider; self.listeners = listeners
        self.preparesApplicationPorts = preparesApplicationPorts
        self.lastStatus = EngineRuntimeStatus(listeners: listeners)
    }

    public func status() async -> EngineRuntimeStatus {
        // The host serializes mutations. Do not queue a short-deadline poll behind apply.
        guard !busy else { return lastStatus }
        guard let connection else { return lastStatus }
        do { _ = try await request(EngineHostRequest(operation: "status"), using: connection, timeout: 3) }
        catch { markUnknown() }
        return lastStatus
    }

    public func snapshot() async throws -> EngineSnapshot {
        guard !busy else { throw EngineRuntimeError.busy }
        try Task.checkCancellation()
        guard let connection else {
            guard lastStatus.state != .unknown else { throw EngineRuntimeError.hostLost }
            return .inactive
        }
        let response = try await request(EngineHostRequest(operation: "status"), using: connection)
        if response.status.state == .running, let generationID = response.status.generationID {
            return .managed(ManagedEngineToken(hostSessionID: response.sessionID, generationID: generationID))
        }
        guard response.status.state == .stopped else { throw EngineRuntimeError.snapshotUnavailable }
        return .inactive
    }

    /// The legacy API deliberately refuses to silently discard proxy inventory.
    public func apply(profile: NetworkProfile, configuration: CompiledConfiguration) async throws {
        throw EngineRuntimeError.proxyInventoryRequired
    }

    public func apply(profile: NetworkProfile, proxies: [ProxyEndpoint], configuration: CompiledConfiguration) async throws {
        guard !busy else { throw EngineRuntimeError.busy }
        busy = true; defer { busy = false }
        try Task.checkCancellation()
        try prepareRoot()
        var effectiveListeners = listeners
        if preparesApplicationPorts {
            let ids = Set(profile.rules.filter { $0.enabled && $0.captureAllAppTraffic == true }.compactMap(\.proxyID))
            if !ids.isEmpty { effectiveListeners.applicationPorts = try LoopbackListenerAvailability.applicationPorts(for: ids, excluding: listeners) }
        }
        let generation = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: proxies, listeners: effectiveListeners, runtimeRoot: runtimeRoot, credentialProvider: credentialProvider)
        var submitted = false
        defer {
            if !submitted { removeUnsubmittedGeneration(generation) }
        }
        try Task.checkCancellation()
        let connection = try ensureConnection()
        lastStatus.state = .starting; lastStatus.profileID = nil
        lastStatus.generationID = generation.id
        lastStatus.message = "Starting isolated engine generation."
        submitted = true
        var referenced = Set(profile.rules.filter { $0.enabled && $0.action == .proxy }.compactMap(\.proxyID))
        if profile.defaultAction == .proxy, let id = profile.defaultProxyID { referenced.insert(id) }
        generations[generation.id] = GenerationMetadata(generation: generation, proxyIDs: referenced.intersection(Set(proxies.map(\.id))))
        trafficSampler.reset()
        _ = try await request(EngineHostRequest(operation: "apply", generation: generation), using: connection)
        try Task.checkCancellation()
    }

    public func healthCheck() async throws { try await revalidate() }

    public func reload(profile: NetworkProfile, proxies: [ProxyEndpoint]) async throws {
        guard !busy, let connection, lastStatus.state == .running,
              let id = lastStatus.generationID, let previous = generations[id] else { throw EngineRuntimeError.notLoaded }
        busy = true; defer { busy = false }
        try Task.checkCancellation()
        let generation = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: proxies,
            listeners: previous.generation.listeners, runtimeRoot: runtimeRoot, credentialProvider: credentialProvider,
            preserving: previous.generation)
        do {
            try Task.checkCancellation()
            let reply = try await request(EngineHostRequest(operation: "reload", generation: generation), using: connection, timeout: 16)
            guard reply.status.state == .running, reply.status.generationID == generation.id else {
                throw EngineRuntimeError.readinessFailed
            }
            var referenced = Set(profile.rules.filter { $0.enabled && $0.action == .proxy }.compactMap(\.proxyID))
            if profile.defaultAction == .proxy {
                if let id = profile.defaultProxyID { referenced.insert(id) }
                if let group = profile.defaultProxyGroup { referenced.formUnion(group.members) }
            }
            generations[generation.id] = GenerationMetadata(generation: generation, proxyIDs: referenced)
        } catch {
            if lastStatus.generationID != generation.id, lastStatus.state != .unknown {
                removeUnsubmittedGeneration(generation)
            }
            throw error
        }
    }

    public func revalidate() async throws {
        guard !busy else { throw EngineRuntimeError.busy }
        busy = true; defer { busy = false }
        try Task.checkCancellation()
        guard let connection else { throw EngineRuntimeError.hostLost }
        _ = try await request(EngineHostRequest(operation: "health"), using: connection, timeout: 5)
    }

    public func restore(snapshot: EngineSnapshot) async throws {
        guard !busy else { throw EngineRuntimeError.busy }
        busy = true; defer { busy = false }
        trafficSampler.reset()
        switch snapshot {
        case .inactive:
            if let connection { _ = try await request(EngineHostRequest(operation: "stop"), using: connection, timeout: 5) }
            else if lastStatus.state == .unknown { throw EngineRuntimeError.hostLost }
        case .managed(let token):
            guard let connection, sessionID == token.hostSessionID else { throw EngineRuntimeError.snapshotUnavailable }
            _ = try await request(EngineHostRequest(operation: "restore", token: token), using: connection)
        case .applied:
            throw EngineRuntimeError.snapshotUnavailable
        }
    }

    public func stop() async throws {
        guard !busy else { throw EngineRuntimeError.busy }
        busy = true; defer { busy = false }
        guard let connection else {
            guard lastStatus.state != .unknown else { throw EngineRuntimeError.hostLost }
            lastStatus = EngineRuntimeStatus(listeners: listeners); return
        }
        lastStatus.state = .stopping; lastStatus.profileID = nil
        lastStatus.message = "Stopping owned engine processes."
        _ = try await request(EngineHostRequest(operation: "stop"), using: connection, timeout: 5)
        connection.close()
        self.connection = nil; sessionID = nil
        lastStatus = EngineRuntimeStatus(listeners: listeners, versions: lastStatus.versions, recentEvents: lastStatus.recentEvents)
    }

    /// Reads a real, bounded snapshot from the authenticated generation-local controller.
    public func trafficSnapshot() async throws -> RuntimeTrafficSnapshot {
        guard !busy, !trafficInFlight else { throw EngineRuntimeError.busy }
        trafficInFlight = true; defer { trafficInFlight = false }
        let metadata = try await runningMetadata()
        let expectedSession = sessionID
        let client = LocalControlClient(access: try LocalControlAccess.load(generation: metadata.generation, root: runtimeRoot))
        do {
            let payload = try await client.connections()
            try confirmCurrent(metadata.generation.id, session: expectedSession)
            return trafficSampler.sample(payload, generationID: metadata.generation.id)
        } catch {
            await refreshAfterControlFailure()
            throw error
        }
    }

    /// Only the user-supplied URL is tested, and only through an already loaded proxy.
    public func testProxy(id: UUID, url: URL, expectedStatus: Int? = nil) async throws -> Int {
        guard !busy else { throw EngineRuntimeError.busy }
        guard lastStatus.state == .running, let generationID = lastStatus.generationID,
              generations[generationID]?.proxyIDs.contains(id) == true else { throw EngineRuntimeError.notLoaded }
        let metadata = try await runningMetadata()
        guard metadata.proxyIDs.contains(id) else { throw EngineRuntimeError.notLoaded }
        let expectedSession = sessionID
        let client = LocalControlClient(access: try LocalControlAccess.load(generation: metadata.generation, root: runtimeRoot))
        do {
            let delay = try await client.delay(proxyID: id, url: url, expectedStatus: expectedStatus)
            try confirmCurrent(metadata.generation.id, session: expectedSession)
            return delay
        } catch {
            await refreshAfterControlFailure()
            throw error
        }
    }

    private func runningMetadata() async throws -> GenerationMetadata {
        guard !busy else { throw EngineRuntimeError.busy }
        guard let connection else {
            if lastStatus.state == .unknown { throw EngineRuntimeError.hostLost }
            throw EngineRuntimeError.controlUnavailable
        }
        guard connection.isAlive else { markUnknown(); throw EngineRuntimeError.hostLost }
        _ = try await request(EngineHostRequest(operation: "status"), using: connection, timeout: 3)
        guard !busy, lastStatus.state == .running, let id = lastStatus.generationID,
              let metadata = generations[id] else { throw EngineRuntimeError.controlUnavailable }
        return metadata
    }

    private func confirmCurrent(_ generationID: UUID, session: UUID?) throws {
        guard connection?.isAlive == true else { markUnknown(); throw EngineRuntimeError.hostLost }
        guard !busy, session == sessionID, lastStatus.state == .running,
              lastStatus.generationID == generationID else { throw EngineRuntimeError.controlUnavailable }
    }

    private func refreshAfterControlFailure() async {
        guard !busy, let connection else { return }
        if !connection.isAlive { markUnknown(); return }
        _ = try? await request(EngineHostRequest(operation: "status"), using: connection, timeout: 3)
    }

    private func removeUnsubmittedGeneration(_ generation: PreparedGeneration) {
        try? PrivateRuntimePaths.removeGeneration(generation, root: runtimeRoot)
    }

    private func prepareRoot() throws {
        try PrivateRuntimePaths.validate(runtimeRoot, create: true)
    }
    private func ensureConnection() throws -> EngineHostConnection {
        if let connection {
            guard connection.isAlive else { markUnknown(); throw EngineRuntimeError.hostLost }
            return connection
        }
        guard lastStatus.state != .unknown else { throw EngineRuntimeError.hostLost }
        let connection = try EngineHostConnection(locations: locations, root: runtimeRoot)
        self.connection = connection
        return connection
    }
    private func request(_ request: EngineHostRequest, using connection: EngineHostConnection, timeout: TimeInterval = 20) async throws -> EngineHostResponse {
        do {
            let response = try await connection.request(request, timeout: timeout)
            guard sessionID == nil || sessionID == response.sessionID else { throw EngineRuntimeError.hostLost }
            if lastStatus.generationID != response.status.generationID || response.status.state != .running { trafficSampler.reset() }
            sessionID = response.sessionID; lastStatus = response.status
            if response.status.state == .stopped { generations.removeAll() }
            if let error = response.error { throw error }
            return response
        } catch {
            if let value = error as? EngineRuntimeError, value == .hostLost || value == .deadlineExceeded { markUnknown() }
            throw (error as? EngineRuntimeError) ?? EngineRuntimeError.hostLost
        }
    }
    private func markUnknown() {
        generations.removeAll(); trafficSampler.reset()
        lastStatus.state = .unknown; lastStatus.profileID = nil
        lastStatus.mihomoPID = nil; lastStatus.coreDNSPID = nil
        lastStatus.message = EngineRuntimeError.hostLost.localizedDescription
        lastStatus.recentEvents = Array((lastStatus.recentEvents + [lastStatus.message]).suffix(32))
    }
}

private final class EngineHostConnection: @unchecked Sendable {
    private let process: Process
    private let input: FileHandle
    private let lock = NSLock()
    private var pending: [UUID: CheckedContinuation<EngineHostResponse, any Error>] = [:]
    private var closed = false

    init(locations: EngineLocations, root: URL) throws {
        _ = signal(SIGPIPE, SIG_IGN)
        process = Process(); let stdin = Pipe(); let stdout = Pipe()
        input = stdin.fileHandleForWriting
        // No write-end inheritance into host engines: EOF must follow app death.
        _ = fcntl(input.fileDescriptor, F_SETFD, FD_CLOEXEC)
        process.executableURL = locations.hostURL
        process.arguments = ["--runtime-root", root.path, "--mihomo", locations.mihomoURL.path, "--coredns", locations.coreDNSURL.path]
        process.currentDirectoryURL = root; process.environment = EngineHostProtocol.sanitizedEnvironment
        process.standardInput = stdin; process.standardOutput = stdout; process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] _ in self?.failAll(.hostLost) }
        do { try process.run() } catch { throw EngineRuntimeError.launchFailed }
        // Close the parent's unused endpoints explicitly.
        stdin.fileHandleForReading.closeFile(); stdout.fileHandleForWriting.closeFile()
        let reader = stdout.fileHandleForReading
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var buffer = Data()
            defer { reader.closeFile(); self?.failAll(.hostLost) }
            while true {
                var bytes = [UInt8](repeating: 0, count: 4096)
                let count = Darwin.read(reader.fileDescriptor, &bytes, bytes.count)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { return }
                buffer.append(contentsOf: bytes.prefix(count))
                while let end = buffer.firstIndex(of: 10) {
                    let line = Data(buffer[..<end]); buffer.removeSubrange(...end)
                    guard line.count <= EngineHostProtocol.maximumMessageBytes, let response = try? JSONDecoder().decode(EngineHostResponse.self, from: line) else { return }
                    self?.resolve(response)
                }
                guard buffer.count <= EngineHostProtocol.maximumMessageBytes else { return }
            }
        }
    }
    deinit { try? input.close() }
    var isAlive: Bool { process.isRunning }
    func request(_ request: EngineHostRequest, timeout: TimeInterval) async throws -> EngineHostResponse {
        var data = try JSONEncoder().encode(request)
        guard data.count <= EngineHostProtocol.maximumMessageBytes else { throw EngineRuntimeError.messageTooLarge }
        data.append(10)
        let encoded = data
        return try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            guard !closed, process.isRunning else { lock.unlock(); continuation.resume(throwing: EngineRuntimeError.hostLost); return }
            pending[request.id] = continuation
            do { try input.write(contentsOf: encoded); lock.unlock() }
            catch {
                let value = pending.removeValue(forKey: request.id); lock.unlock()
                value?.resume(throwing: EngineRuntimeError.hostLost)
                failAll(.hostLost)
            }
            Task { [weak self] in
                try? await Task.sleep(for: .seconds(timeout))
                self?.timeout(request.id)
            }
        }
    }
    func close() { failAll(.hostLost) }
    private func timeout(_ id: UUID) {
        lock.lock(); let continuation = pending.removeValue(forKey: id); lock.unlock()
        if let continuation { continuation.resume(throwing: EngineRuntimeError.deadlineExceeded); close() }
    }
    private func resolve(_ response: EngineHostResponse) {
        lock.lock(); let continuation = pending.removeValue(forKey: response.id); lock.unlock()
        continuation?.resume(returning: response)
    }
    private func failAll(_ error: EngineRuntimeError) {
        lock.lock()
        // Every disconnection path closes the sole app-side stdin writer exactly once.
        if !closed { closed = true; try? input.close() }
        let values = Array(pending.values); pending.removeAll(); lock.unlock()
        values.forEach { $0.resume(throwing: error) }
    }
}
