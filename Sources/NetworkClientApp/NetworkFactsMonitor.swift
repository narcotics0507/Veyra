import Foundation
import Network
import CoreLocation
import CoreWLAN
import NetworkPolicy

enum WiFiNamePermission: String, Codable, Sendable {
    case notRequested, allowed, denied, restricted
}

struct WiFiObservation: Equatable, Sendable {
    var permission: WiFiNamePermission = .notRequested
    var name: String?
}

/// Observation only. The store owns opt-in, matching, and any profile application.
@MainActor
final class NetworkFactsMonitor: NSObject, CLLocationManagerDelegate {
    var onChange: ((NetworkFacts) -> Void)?
    var onWiFiChange: ((WiFiObservation) -> Void)?
    private var pathMonitor: NWPathMonitor?
    private var locationManager: CLLocationManager?
    private var requestedWiFiPermission = false
    private var probeTask: Task<Void, Never>?
    private var ssidTask: Task<Void, Never>?
    private var lastSSID: String?
    private var interface: NetworkInterfaceKind?
    private var probeResults: [String: ConditionTruth] = [:]
    private var needsSSID = false
    private var running = false
    private var version: UInt64 = 0
    private var pathRevision: UInt64 = 0

    override init() { super.init() }

    /// Calling this method is the automation-observation opt-in boundary.
    func start(rules: [AutomationRule]) {
        stop()
        running = true; version &+= 1
        let expectedVersion = version
        let enabled = rules.filter { $0.enabled && !$0.requiresReview && $0.conditions != nil }
        needsSSID = enabled.contains { rule in
            rule.conditions?.conditions.contains { $0.wifiName != nil } == true
        }
        if needsSSID { prepareLocationManager() }
        var probes: [FactsProbeTarget] = []
        var keys = Set<String>()
        for rule in enabled {
            for condition in rule.conditions?.conditions ?? [] {
                guard case .reachable(let host, let port) = condition,
                      (1...65535).contains(port), !host.isEmpty, host.utf8.count <= 253,
                      !host.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.union(.controlCharacters).contains($0) }),
                      probes.count < 32 else { continue }
                let key = NetworkFacts.probeKey(host: host, port: port)
                guard keys.insert(key).inserted else { continue }
                probes.append(FactsProbeTarget(host: host, port: UInt16(port), key: key))
                probeResults[key] = .unknown
            }
        }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let kind = Self.interfaceKind(path)
            Task { @MainActor [weak self] in
                guard let self, self.running, self.version == expectedVersion else { return }
                if self.interface != nil {
                    self.pathRevision &+= 1
                    // Reachability from an earlier network must not authorize automation on a new path.
                    self.probeResults = self.probeResults.mapValues { _ in .unknown }
                }
                self.interface = kind
                self.publish()
            }
        }
        pathMonitor = monitor
        monitor.start(queue: DispatchQueue(label: "Veyra.NetworkFacts.Path", qos: .utility))
        if needsSSID {
            ssidTask = Task { [weak self] in
                while !Task.isCancelled {
                    do { try await Task.sleep(for: .seconds(5)) } catch { return }
                    guard let self, self.running, self.version == expectedVersion else { return }
                    // A Wi-Fi association may change without an IP-path update.
                    self.publish()
                }
            }
        }
        publish()
        guard !probes.isEmpty else { return }
        let targets = probes
        probeTask = Task { [weak self] in
            while !Task.isCancelled {
                let expectedPathRevision = self?.pathRevision
                let results = await Self.probe(targets)
                guard !Task.isCancelled, let self, self.running, self.version == expectedVersion else { return }
                if self.pathRevision == expectedPathRevision {
                    self.probeResults = results
                    self.publish()
                }
                // Explicit targets only, at most four simultaneous attempts and one round per 30 seconds.
                do { try await Task.sleep(for: .seconds(30)) } catch { return }
            }
        }
    }

    func stop() {
        running = false; version &+= 1
        pathMonitor?.cancel(); pathMonitor = nil
        probeTask?.cancel(); probeTask = nil
        ssidTask?.cancel(); ssidTask = nil; lastSSID = nil
        interface = nil; probeResults = [:]; needsSSID = false
    }

    /// Called from Wi-Fi rule setup or its explicit permission button.
    func requestWiFiPermission(automatically: Bool = false) {
        prepareLocationManager()
        if locationManager?.authorizationStatus == .notDetermined,
           !automatically || !requestedWiFiPermission {
            requestedWiFiPermission = true
            locationManager?.requestWhenInUseAuthorization()
        }
        refreshIfInitialized()
    }

    @discardableResult
    func readWiFiForEditor() -> WiFiObservation {
        prepareLocationManager()
        return readWiFi()
    }

    func refreshIfInitialized() {
        guard locationManager != nil else { return }
        if running && needsSSID { publish() }
        else { _ = readWiFi() }
    }

    private func prepareLocationManager() {
        guard locationManager == nil else { return }
        let manager = CLLocationManager()
        manager.delegate = self
        locationManager = manager
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor [weak self] in self?.refreshIfInitialized() }
    }

    private func readWiFi() -> WiFiObservation {
        let permission: WiFiNamePermission
        switch locationManager?.authorizationStatus {
        case .authorizedAlways: permission = .allowed
        case .denied: permission = .denied
        case .restricted: permission = .restricted
        default: permission = .notRequested
        }
        // CoreWLAN is queried only after system authorization.
        let name = permission == .allowed ? CWWiFiClient.shared().interface()?.ssid() : nil
        let result = WiFiObservation(permission: permission, name: name)
        onWiFiChange?(result)
        return result
    }

    private func publish() {
        guard running else { return }
        guard needsSSID else {
            onChange?(NetworkFacts(interface: interface, probeResults: probeResults, observedAt: Date()))
            return
        }
        let wifi = readWiFi()
        let ssid = interface == nil || interface == .offline ? nil : wifi.name
        if ssid != lastSSID {
            pathRevision &+= 1
            probeResults = probeResults.mapValues { _ in .unknown }
            lastSSID = ssid
        }
        let permission: String?
        if wifi.permission == .allowed { permission = ssid == nil ? "当前无法读取 Wi-Fi 名称。" : nil }
        else if wifi.permission == .notRequested { permission = "读取 Wi-Fi 名称需要定位权限。" }
        else { permission = "Wi-Fi 名称权限已被拒绝或限制，相关条件保持未知。" }
        onChange?(NetworkFacts(interface: interface, ssid: ssid, probeResults: probeResults, observedAt: Date(), permissionDescription: permission))
    }

    private nonisolated static func interfaceKind(_ path: NWPath) -> NetworkInterfaceKind {
        guard path.status == .satisfied else { return .offline }
        if path.usesInterfaceType(.wifi) { return .wifi }
        if path.usesInterfaceType(.wiredEthernet) { return .wired }
        if path.usesInterfaceType(.cellular) { return .cellular }
        return .other
    }

    private nonisolated static func probe(_ targets: [FactsProbeTarget]) async -> [String: ConditionTruth] {
        await withTaskGroup(of: (String, ConditionTruth).self) { group in
            var iterator = targets.makeIterator()
            for _ in 0..<min(4, targets.count) {
                if let target = iterator.next() { group.addTask { (target.key, await FactsProbeAttempt(target).run()) } }
            }
            var results: [String: ConditionTruth] = [:]
            while let (key, truth) = await group.next() {
                results[key] = truth
                if !Task.isCancelled, let target = iterator.next() {
                    group.addTask { (target.key, await FactsProbeAttempt(target).run()) }
                }
            }
            return results
        }
    }
}

private struct FactsProbeTarget: Sendable {
    let host: String
    let port: UInt16
    let key: String
}

/// A bounded TCP connect to exactly one explicitly configured target. No payload or discovery traffic.
private final class FactsProbeAttempt: @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "Veyra.NetworkFacts.Probe", qos: .utility)
    private let lock = NSLock()
    private var continuation: CheckedContinuation<ConditionTruth, Never>?
    private var finished = false

    init(_ target: FactsProbeTarget) {
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = false
        connection = NWConnection(host: NWEndpoint.Host(target.host), port: NWEndpoint.Port(rawValue: target.port)!, using: parameters)
    }

    func run() async -> ConditionTruth {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let cancelled = lock.withLock {
                    if finished { return true }
                    self.continuation = continuation
                    return false
                }
                guard !cancelled else { continuation.resume(returning: .unknown); return }
                connection.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .ready: self?.finish(.matched)
                    case .failed: self?.finish(.notMatched)
                    case .cancelled: self?.finish(.unknown)
                    default: break
                    }
                }
                connection.start(queue: queue)
                queue.asyncAfter(deadline: .now() + 1.5) { [weak self] in self?.finish(.notMatched) }
            }
        } onCancel: { self.finish(.unknown) }
    }

    private func finish(_ truth: ConditionTruth) {
        let result = lock.withLock { () -> (Bool, CheckedContinuation<ConditionTruth, Never>?) in
            guard !finished else { return (false, nil) }
            finished = true
            let value = continuation; continuation = nil
            return (true, value)
        }
        guard result.0 else { return }
        connection.cancel()
        result.1?.resume(returning: truth)
    }
}
