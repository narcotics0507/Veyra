import Darwin
import Foundation
import NetworkPolicy
import NetworkRuntime
import NetworkStorage

struct NodeLatencyMeasurement {
    let milliseconds: Int
    let target: URL
}

@MainActor
enum NodeProbeService {
    // Retain ownership if a temporary host's explicit stop was not acknowledged.
    private static var pendingCleanup: [UUID: ManagedEngineDriver] = [:]
    static var hasPendingCleanup: Bool { !pendingCleanup.isEmpty }

    static func cleanupPending() async throws {
        for (id, driver) in pendingCleanup {
            try await Task.detached { try await driver.stop() }.value
            pendingCleanup[id] = nil
        }
    }

    static func run(proxy: ProxyEndpoint, rootDNS: DNSPolicy, vault: any CredentialVault, root: URL, target: URL) async throws -> Int {
        try await run(proxy: proxy, rootDNS: rootDNS, vault: vault, root: root, targets: [target], expectedStatus: nil).milliseconds
    }

    static func measure(using driver: ManagedEngineDriver, proxyID: UUID, targets: [URL],
                        expectedStatus: Int?) async throws -> NodeLatencyMeasurement {
        var timedOut = true
        for target in targets {
            try Task.checkCancellation()
            do {
                let delay = try await driver.testProxy(id: proxyID, url: target, expectedStatus: expectedStatus)
                guard delay > 0 else { throw EngineRuntimeError.proxyProbeUnsuccessful }
                return NodeLatencyMeasurement(milliseconds: delay, target: target)
            } catch EngineRuntimeError.proxyProbeTimedOut {
                continue
            } catch EngineRuntimeError.proxyProbeUnsuccessful {
                timedOut = false
            }
        }
        if timedOut { throw EngineRuntimeError.proxyProbeTimedOut }
        throw EngineRuntimeError.proxyProbeUnsuccessful
    }

    static func run(proxy: ProxyEndpoint, rootDNS: DNSPolicy, vault: any CredentialVault, root: URL,
                    targets: [URL], expectedStatus: Int?) async throws -> NodeLatencyMeasurement {
        let locations = try EngineLocations.discover()
        let settings = try allocateListeners()
        let workspace = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        var dns = rootDNS
        dns.domains = ["."]
        let profile = NetworkProfile(name: "出口连接验证", defaultAction: .proxy, defaultProxyID: proxy.id, dnsPolicies: [dns], defaultProxyTCPOnly: proxy.kind == .http || proxy.kind == .https)
        let configuration = try ConfigurationCompiler.compile(profile: profile, proxies: [proxy], listeners: settings)
        let driver = ManagedEngineDriver(locations: locations, runtimeRoot: workspace, credentialProvider: AppKeychainCredentials(vault: vault), listeners: settings)
        let ownership = UUID()
        pendingCleanup[ownership] = driver
        do {
            try Task.checkCancellation()
            try await driver.apply(profile: profile, proxies: [proxy], configuration: configuration)
            try Task.checkCancellation()
            let result = try await measure(using: driver, proxyID: proxy.id, targets: targets, expectedStatus: expectedStatus)
            try await Task.detached { try await driver.stop() }.value
            pendingCleanup[ownership] = nil
            removeEmptyWorkspace(workspace)
            try Task.checkCancellation()
            return result
        } catch {
            // Cleanup must run even if the UI's test task has been cancelled.
            do {
                try await Task.detached { try await driver.stop() }.value
                pendingCleanup[ownership] = nil
                removeEmptyWorkspace(workspace)
            } catch {
                throw WorkspaceOperationError("临时节点验证服务尚未确认停止；已保留进程所有权，请重试停止或退出清理。")
            }
            throw error
        }
    }

    private static func allocateListeners() throws -> EngineListenSettings {
        var descriptors: [Int32] = []
        var ports: [Int] = []
        defer { descriptors.forEach { Darwin.close($0) } }
        for _ in 0..<4 {
            let descriptor = socket(AF_INET, SOCK_STREAM, 0)
            guard descriptor >= 0 else { throw WorkspaceOperationError("无法分配本地测试端口。") }
            descriptors.append(descriptor)
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bound = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bound == 0 else { throw WorkspaceOperationError("无法分配本地测试端口。") }
            var size = socklen_t(MemoryLayout<sockaddr_in>.size)
            let inspected = withUnsafeMutablePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &size) }
            }
            guard inspected == 0 else { throw WorkspaceOperationError("无法读取本地测试端口。") }
            ports.append(Int(UInt16(bigEndian: address.sin_port)))
        }
        return EngineListenSettings(mixedPort: ports[0], mihomoDNSPort: ports[1], coreDNSPort: ports[2], controllerPort: ports[3])
    }

    private static func removeEmptyWorkspace(_ url: URL) {
        guard let contents = try? FileManager.default.contentsOfDirectory(atPath: url.path), contents.isEmpty else { return }
        try? FileManager.default.removeItem(at: url)
    }
}
