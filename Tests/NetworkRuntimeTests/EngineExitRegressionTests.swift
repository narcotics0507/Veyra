import Foundation
import Darwin
import NetworkPolicy
import NetworkRuntime

/// Also compiled by the local CLT regression runner, where XCTest is unavailable.
/// No fixtures or external traffic: only private canaries and explicitly owned engine PIDs.
enum EngineExitRegression {
    struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    static func run(locations: EngineLocations, buildRoot: URL) async throws -> Int {
        let root = buildRoot.appendingPathComponent("engine-exit-regression-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let supervisor = try EngineHostSupervisor(runtimeRoot: root, mihomoURL: locations.mihomoURL, coreDNSURL: locations.coreDNSURL)
        do {
            let listeners = try unusedListeners()
            let profile = NetworkProfile(name: "owned-exit-regression", context: .office, defaultAction: .direct)
            let generation = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: [], listeners: listeners, runtimeRoot: root, credentialProvider: NoEngineCredentials())
            let applied = await supervisor.handle(EngineHostRequest(operation: "apply", generation: generation))
            try require(applied.error == nil && applied.status.state == .running, "Initial owned generation was not ready.")
            let token = ManagedEngineToken(hostSessionID: applied.sessionID, generationID: generation.id)

            // Fixed matrix, never retry-until-pass. Hold the peer in SIGSTOP so monitor cleanup
            // remains in flight while health or restore enters; alternate which engine exits.
            for cycle in 0..<4 {
                let running = await supervisor.handle(EngineHostRequest(operation: "status"))
                guard let mihomo = running.status.mihomoPID, let dns = running.status.coreDNSPID else {
                    throw Failure(description: "Owned child PID missing before exit regression.")
                }
                let victim = cycle.isMultiple(of: 2) ? mihomo : dns
                let peer = cycle.isMultiple(of: 2) ? dns : mihomo
                try require(Darwin.kill(peer, SIGSTOP) == 0, "Could not suspend the owned peer.")
                try require(Darwin.kill(victim, SIGTERM) == 0, "Could not terminate the owned engine.")
                let deathDeadline = ContinuousClock.now + .seconds(3)
                while Darwin.kill(victim, 0) == 0, ContinuousClock.now < deathDeadline {
                    try await Task.sleep(for: .milliseconds(10))
                }
                try require(Darwin.kill(victim, 0) != 0 && errno == ESRCH, "Foundation did not reap the owned exited engine.")
                await supervisor.monitor()
                let transition = await supervisor.handle(EngineHostRequest(operation: "status"))
                try require(transition.status.state == .failed && transition.status.profileID == nil, "Monitor did not publish readiness loss before cleanup.")
                try require(Darwin.kill(peer, 0) == 0, "Regression did not enter the held peer-cleanup window.")

                // First two cycles release the suspended peer; last two force the host's
                // TERM deadline -> SIGKILL path. Both client operations must join cleanup.
                let release: Task<Void, Never>? = cycle < 2 ? Task {
                    try? await Task.sleep(for: .milliseconds(100))
                    _ = Darwin.kill(peer, SIGCONT)
                } : nil
                let start = ContinuousClock.now
                if cycle.isMultiple(of: 2) {
                    let health = await supervisor.handle(EngineHostRequest(operation: "health"))
                    await release?.value
                    try require(health.error == .readinessFailed, "Health raced monitor cleanup instead of returning readinessFailed.")
                    try require(health.status.state == .failed && health.status.profileID == nil, "Failed health still claimed an active profile.")
                    let restored = await supervisor.handle(EngineHostRequest(operation: "restore", token: token))
                    try require(restored.error == nil && restored.status.state == .running, "Exact snapshot could not restore after exit cleanup.")
                } else {
                    let restored = await supervisor.handle(EngineHostRequest(operation: "restore", token: token))
                    await release?.value
                    try require(restored.error == nil && restored.status.state == .running, "Restore raced monitor cleanup or lost its host state.")
                }
                try require(ContinuousClock.now - start < .seconds(5), "Owned exit cleanup exceeded its bounded deadline.")
                try require(Darwin.kill(peer, 0) != 0 && errno == ESRCH, "Owned peer was not reaped after cleanup.")
                let healthy = await supervisor.handle(EngineHostRequest(operation: "health"))
                try require(healthy.error == nil && healthy.status.generationID == generation.id && healthy.status.state == .running, "A stale monitor continuation overwrote the restored generation.")
            }
            let last = await supervisor.handle(EngineHostRequest(operation: "status"))
            try require(await supervisor.shutdown(), "Final owned process cleanup was not confirmed.")
            for pid in [last.status.mihomoPID, last.status.coreDNSPID].compactMap({ $0 }) {
                try require(Darwin.kill(pid, 0) != 0 && errno == ESRCH, "An owned engine remained after shutdown.")
            }
            try require(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty, "Private generation files remained after confirmed shutdown.")
            try FileManager.default.removeItem(at: root)
            return 4
        } catch {
            if await supervisor.shutdown() { try? FileManager.default.removeItem(at: root) }
            throw error
        }
    }

    private static func require(_ condition: Bool, _ message: String) throws {
        if !condition { throw Failure(description: message) }
    }

    private static func unusedListeners() throws -> EngineListenSettings {
        var sockets: [Int32] = []
        var ports: [Int] = []
        defer { sockets.forEach { Darwin.close($0) } }
        for _ in 0..<3 {
            let descriptor = socket(AF_INET, SOCK_STREAM, 0)
            guard descriptor >= 0 else { throw Failure(description: "Cannot reserve a private regression port.") }
            sockets.append(descriptor)
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            guard bound == 0 else { throw Failure(description: "Cannot bind a private regression port.") }
            var size = socklen_t(MemoryLayout<sockaddr_in>.size)
            let inspected = withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &size) } }
            guard inspected == 0 else { throw Failure(description: "Cannot inspect a private regression port.") }
            ports.append(Int(UInt16(bigEndian: address.sin_port)))
        }
        return EngineListenSettings(mixedPort: ports[0], mihomoDNSPort: ports[1], coreDNSPort: ports[2])
    }
}

#if canImport(XCTest)
import XCTest

@MainActor
final class EngineExitRegressionTests: XCTestCase {
    func testMonitorHealthAndRestoreJoinBothRealOwnedEngineExitPaths() async throws {
        let package = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let buildRoot = package.appendingPathComponent(".build", isDirectory: true)
        guard let locations = try? EngineLocations.discover(developmentBuildRoot: buildRoot) else {
            throw XCTSkip("Explicitly provisioned pinned engines and host are required.")
        }
        let cycles = try await EngineExitRegression.run(locations: locations, buildRoot: buildRoot)
        XCTAssertEqual(cycles, 4)
    }
}
#endif
