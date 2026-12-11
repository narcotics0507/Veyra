import Foundation
import Darwin

public struct EngineListenSettings: Codable, Equatable, Sendable {
    public var mixedPort: Int
    public var mihomoDNSPort: Int
    public var coreDNSPort: Int
    public var controllerPort: Int?
    public var httpPort: Int?
    public var socksPort: Int?
    public var applicationPorts: [UUID: Int]?

    public init(mixedPort: Int, mihomoDNSPort: Int, coreDNSPort: Int, controllerPort: Int? = nil,
                httpPort: Int? = nil, socksPort: Int? = nil) {
        self.mixedPort = mixedPort
        self.mihomoDNSPort = mihomoDNSPort
        self.coreDNSPort = coreDNSPort
        self.controllerPort = controllerPort
        self.httpPort = httpPort
        self.socksPort = socksPort
    }

    public static let preview = EngineListenSettings(mixedPort: 17890, mihomoDNSPort: 11053, coreDNSPort: 15353)
    public static let isolated = EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353)
    public static let clashCompatibleLocal = EngineListenSettings(mixedPort: 7890, mihomoDNSPort: 21053, coreDNSPort: 25353,
                                                                 httpPort: 7892, socksPort: 7891)
    public static let systemTunnel = EngineListenSettings(mixedPort: 7890, mihomoDNSPort: 17891, coreDNSPort: 17892,
                                                         httpPort: 7892, socksPort: 7891)

    public var proxyPorts: [Int] { [mixedPort] + [httpPort, socksPort].compactMap { $0 } }
    public var allPorts: [Int] {
        proxyPorts + [mihomoDNSPort, coreDNSPort] + [controllerPort].compactMap { $0 } +
            (applicationPorts?.values.sorted() ?? [])
    }

    /// Every listener is bound to 127.0.0.1; only distinct, nonprivileged ports are accepted.
    public func validate() throws {
        let ports = allPorts
        guard (applicationPorts?.count ?? 0) <= 100,
              ports.allSatisfy({ (1024...65535).contains($0) }), Set(ports).count == ports.count else {
            throw CompilerError.unsupported("监听端口必须互不相同，且在 1024～65535 之间。")
        }
    }
}

/// Probe the same loopback binds that the engine will use without changing
/// any existing listener. Close every socket before launching the engine.
public enum LoopbackListenerAvailability {
    public static func check(_ listeners: EngineListenSettings, requireFreshProxySockets: Bool = false) throws {
        try listeners.validate()
        var sockets: [Int32] = []
        defer { sockets.forEach { close($0) } }
        for (port, allowsUDP) in bindings(for: listeners) {
            guard let port else { continue }
            let reuseTCP = !(requireFreshProxySockets && listeners.proxyPorts.contains(port))
            _ = try reserve(port, allowsUDP: allowsUDP, reuseTCP: reuseTCP, sockets: &sockets)
        }
    }

    /// Reports the configured ports whose actual loopback bind is occupied.
    public static func occupiedPorts(_ listeners: EngineListenSettings) throws -> [Int] {
        try listeners.validate()
        var sockets: [Int32] = [], occupied: [Int] = []
        defer { sockets.forEach { close($0) } }
        for (port, allowsUDP) in bindings(for: listeners) {
            guard let port else { continue }
            do { _ = try reserve(port, allowsUDP: allowsUDP, reuseTCP: true, sockets: &sockets) }
            catch let error as POSIXError where error.code == .EADDRINUSE { occupied.append(port) }
        }
        return occupied.sorted()
    }

    /// Keep every available preferred port and allocate only the occupied ones.
    /// Ports are reserved together during selection, then released for the actual binds.
    public static func temporarySettings(for preferred: EngineListenSettings) throws -> EngineListenSettings {
        try preferred.validate()
        var sockets: [Int32] = []
        defer { sockets.forEach { close($0) } }
        let preferredPorts = Set(preferred.allPorts)
        func select(_ port: Int, allowsUDP: Bool) throws -> Int {
            do {
                return try reserve(port, allowsUDP: allowsUDP, reuseTCP: true, sockets: &sockets)
            } catch let error as POSIXError where error.code == .EADDRINUSE {
                for _ in 0..<8 {
                    var candidate: [Int32] = []
                    do {
                        let available = try reserve(0, allowsUDP: allowsUDP, reuseTCP: false, sockets: &candidate)
                        if preferredPorts.contains(available) {
                            candidate.forEach { close($0) }
                            continue
                        }
                        sockets += candidate
                        return available
                    } catch let error as POSIXError where error.code == .EADDRINUSE {
                        continue
                    }
                }
                throw POSIXError(.EADDRINUSE)
            }
        }
        var listeners = try EngineListenSettings(mixedPort: select(preferred.mixedPort, allowsUDP: true),
            mihomoDNSPort: select(preferred.mihomoDNSPort, allowsUDP: true),
            coreDNSPort: select(preferred.coreDNSPort, allowsUDP: true),
            controllerPort: preferred.controllerPort.map { try select($0, allowsUDP: false) },
            httpPort: preferred.httpPort.map { try select($0, allowsUDP: false) },
            socksPort: preferred.socksPort.map { try select($0, allowsUDP: true) })
        listeners.applicationPorts = try preferred.applicationPorts?.mapValues { try select($0, allowsUDP: true) }
        try listeners.validate()
        return listeners
    }

    public static func applicationPorts(for ids: Set<UUID>, excluding listeners: EngineListenSettings) throws -> [UUID: Int] {
        guard ids.count <= 100 else { throw POSIXError(.E2BIG) }
        let excluded = Set(listeners.allPorts)
        var sockets: [Int32] = [], ports: [UUID: Int] = [:]
        defer { sockets.forEach { close($0) } }
        for id in ids {
            for _ in 0..<12 {
                var candidate: [Int32] = []
                do {
                    let port = try reserve(0, allowsUDP: true, reuseTCP: false, sockets: &candidate)
                    if excluded.contains(port) {
                        candidate.forEach { close($0) }
                        continue
                    }
                    sockets += candidate
                    ports[id] = port
                    break
                } catch let error as POSIXError where error.code == .EADDRINUSE { continue }
            }
        }
        guard ports.count == ids.count else { throw POSIXError(.EADDRINUSE) }
        return ports
    }

    private static func bindings(for settings: EngineListenSettings) -> [(Int?, Bool)] {
        [(settings.mixedPort, true), (settings.mihomoDNSPort, true), (settings.coreDNSPort, true),
         (settings.controllerPort, false), (settings.httpPort, false), (settings.socksPort, true)] +
        (settings.applicationPorts?.values.sorted().map { (Optional($0), true) } ?? [])
    }

    private static func reserve(_ port: Int, allowsUDP: Bool, reuseTCP: Bool, sockets: inout [Int32]) throws -> Int {
        var held: [Int32] = []
        defer { held.forEach { close($0) } }
        var chosen = port
        for type in allowsUDP ? [SOCK_STREAM, SOCK_DGRAM] : [SOCK_STREAM] {
            let fd = socket(AF_INET, type, 0)
            guard fd >= 0 else { throw POSIXError(.ENOBUFS) }
            held.append(fd)
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw POSIXError(.EBADF) }
            if type == SOCK_STREAM, reuseTCP {
                var reuse: Int32 = 1
                guard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EINVAL)
                }
            }
            var address = sockaddr_in(sin_len: UInt8(MemoryLayout<sockaddr_in>.size), sin_family: sa_family_t(AF_INET),
                                      sin_port: UInt16(chosen).bigEndian, sin_addr: in_addr(s_addr: inet_addr("127.0.0.1")),
                                      sin_zero: (0, 0, 0, 0, 0, 0, 0, 0))
            let result = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard result == 0, type != SOCK_STREAM || Darwin.listen(fd, 1) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EADDRINUSE)
            }
            if chosen == 0 {
                var size = socklen_t(MemoryLayout<sockaddr_in>.size)
                let result = withUnsafeMutablePointer(to: &address) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &size) }
                }
                guard result == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EINVAL) }
                chosen = Int(UInt16(bigEndian: address.sin_port))
            }
        }
        sockets += held
        held.removeAll()
        return chosen
    }
}

public protocol EngineCredentialProvider: Sendable {
    func password(for reference: String) async throws -> String?
}

public struct NoEngineCredentials: EngineCredentialProvider {
    public init() {}
    public func password(for reference: String) async throws -> String? { nil }
}

/// Contains paths and non-secret readiness markers, never configuration contents or passwords.
public struct PreparedGeneration: Codable, Equatable, Sendable {
    public let id: UUID
    public let profileID: UUID
    public let directoryPath: String
    public let mihomoConfigPath: String
    public let coreDNSConfigPath: String
    public let listeners: EngineListenSettings
    public let probeName: String
    public let probeValue: String
    public let controlAccessPath: String?
    public let requiresGeoData: Bool?

    public init(id: UUID, profileID: UUID, directoryPath: String, mihomoConfigPath: String, coreDNSConfigPath: String, listeners: EngineListenSettings, probeName: String, probeValue: String, controlAccessPath: String? = nil, requiresGeoData: Bool? = nil) {
        self.id = id
        self.profileID = profileID
        self.directoryPath = directoryPath
        self.mihomoConfigPath = mihomoConfigPath
        self.coreDNSConfigPath = coreDNSConfigPath
        self.listeners = listeners
        self.probeName = probeName
        self.probeValue = probeValue
        self.controlAccessPath = controlAccessPath
        self.requiresGeoData = requiresGeoData
    }
}
