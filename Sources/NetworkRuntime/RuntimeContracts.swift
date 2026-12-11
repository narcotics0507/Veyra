import Foundation
import NetworkPolicy

public enum EngineRuntimeState: String, Codable, Sendable {
    case stopped, starting, running, stopping, failed, unknown
}

public struct EngineRuntimeStatus: Codable, Sendable {
    public var state: EngineRuntimeState
    public var profileID: UUID?
    public var generationID: UUID?
    public var listeners: EngineListenSettings
    public var mihomoPID: Int32?
    public var coreDNSPID: Int32?
    public var message: String
    public var versions: [String: String]
    public var recentEvents: [String]

    public init(state: EngineRuntimeState = .stopped, profileID: UUID? = nil, generationID: UUID? = nil, listeners: EngineListenSettings = .isolated, mihomoPID: Int32? = nil, coreDNSPID: Int32? = nil, message: String = "Engines stopped.", versions: [String: String] = [:], recentEvents: [String] = []) {
        self.state = state; self.profileID = profileID; self.generationID = generationID
        self.listeners = listeners; self.mihomoPID = mihomoPID; self.coreDNSPID = coreDNSPID
        self.message = message; self.versions = versions; self.recentEvents = recentEvents
    }
}

public struct ManagedEngineToken: Codable, Equatable, Sendable {
    public let hostSessionID: UUID
    public let generationID: UUID
    public init(hostSessionID: UUID, generationID: UUID) {
        self.hostSessionID = hostSessionID; self.generationID = generationID
    }
}

public enum EngineRuntimeError: String, Codable, Error, LocalizedError, Sendable {
    case enginesUnavailable, unsafePath, invalidRequest, messageTooLarge, hostLost, deadlineExceeded, cleanupUnconfirmed
    case portUnavailable, launchFailed, validationFailed, readinessFailed, snapshotUnavailable, proxyInventoryRequired, busy, geoDataUnavailable
    case notLoaded, controlUnavailable, controlResponseInvalid, controlResponseTooLarge
    case proxyProbeTimedOut, proxyProbeUnsuccessful
    public var errorDescription: String? {
        switch self {
        case .enginesUnavailable: "代理内核文件缺失，请从完整安装包重新安装 Veyra。"
        case .unsafePath: "无法访问 Veyra 的本地运行目录。"
        case .invalidRequest: "代理内核无法处理这项请求。"
        case .messageTooLarge: "代理内核收到的请求超过大小限制。"
        case .hostLost: "已与代理内核断开，暂时无法确认连接状态。"
        case .deadlineExceeded: "代理内核操作超时，请重试。"
        case .cleanupUnconfirmed: "暂时未能确认 Veyra 的内核已经停止。"
        case .portUnavailable: "本地端口已被占用，请重新打开系统代理查看占用详情。"
        case .launchFailed: "无法启动代理内核。"
        case .validationFailed: "代理内核无法读取当前规则、DNS 或节点配置。"
        case .geoDataUnavailable: "地理规则数据库缺失，请使用完整的 Veyra 安装包。"
        case .readinessFailed: "代理内核启动检查未通过，Veyra 已停止这次启动的进程。"
        case .snapshotUnavailable: "之前的连接状态已不可用，请重新连接。"
        case .proxyInventoryRequired: "当前配置缺少需要使用的代理节点。"
        case .busy: "代理内核正在处理另一个操作，请稍后重试。"
        case .notLoaded: "当前运行的场景未加载这个节点。"
        case .controlUnavailable: "暂时无法访问本地代理内核。"
        case .controlResponseInvalid: "本地代理内核返回了无法识别的响应。"
        case .controlResponseTooLarge: "本地代理内核的响应超过大小限制。"
        case .proxyProbeTimedOut: "节点测速超时。"
        case .proxyProbeUnsuccessful: "未收到预期的节点测速响应。"
        }
    }
}

public struct EngineLocations: Sendable {
    public let hostURL: URL
    public let mihomoURL: URL
    public let coreDNSURL: URL
    public init(hostURL: URL, mihomoURL: URL, coreDNSURL: URL) {
        self.hostURL = hostURL; self.mihomoURL = mihomoURL; self.coreDNSURL = coreDNSURL
    }
    public static func discover() throws -> EngineLocations { try discover(developmentBuildRoot: nil) }
    /// Development discovery is opt-in and confined to an explicit, non-symlink .build directory.
    public static func discover(developmentBuildRoot root: URL?) throws -> EngineLocations {
        let helpers = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let bundled = EngineLocations(hostURL: helpers.appendingPathComponent("NetworkEngineHost"), mihomoURL: helpers.appendingPathComponent("mihomo"), coreDNSURL: helpers.appendingPathComponent("coredns"))
        if bundled.available { return bundled }
        guard let root, root.isFileURL, root.lastPathComponent == ".build", root.standardizedFileURL == root.resolvingSymlinksInPath() else { throw EngineRuntimeError.enginesUnavailable }
        let locations = EngineLocations(hostURL: root.appendingPathComponent("arm64-apple-macosx/debug/NetworkEngineHost"), mihomoURL: root.appendingPathComponent("engines/darwin-arm64/mihomo"), coreDNSURL: root.appendingPathComponent("engines/darwin-arm64/coredns"))
        guard locations.available else { throw EngineRuntimeError.enginesUnavailable }
        return locations
    }
    private var available: Bool { [hostURL, mihomoURL, coreDNSURL].allSatisfy { FileManager.default.isExecutableFile(atPath: $0.path) } }
}

/// Only non-secret paths, IDs and readiness markers cross the IPC boundary.
public struct EngineHostRequest: Codable, Sendable {
    public let id: UUID
    public let operation: String
    public let generation: PreparedGeneration?
    public let token: ManagedEngineToken?
    public init(id: UUID = UUID(), operation: String, generation: PreparedGeneration? = nil, token: ManagedEngineToken? = nil) {
        self.id = id; self.operation = operation; self.generation = generation; self.token = token
    }
}

public struct EngineHostResponse: Codable, Sendable {
    public let id: UUID
    public let sessionID: UUID
    public let status: EngineRuntimeStatus
    public let error: EngineRuntimeError?
    public init(id: UUID, sessionID: UUID, status: EngineRuntimeStatus, error: EngineRuntimeError? = nil) {
        self.id = id; self.sessionID = sessionID; self.status = status; self.error = error
    }
}

public enum EngineHostProtocol {
    public static let maximumMessageBytes = 32_768
    public static let sanitizedEnvironment: [String: String] = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "HOME": "/var/empty", "TMPDIR": "/tmp"]
}
