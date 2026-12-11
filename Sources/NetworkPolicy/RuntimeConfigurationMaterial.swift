import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Deliberately carries no configuration, credential reference, provider error, or path in its payload.
public enum RuntimePreparationError: Error, LocalizedError, Equatable, Sendable {
    case invalidConfiguration
    case incompleteAuthentication
    case credentialsUnavailable
    case unsafeLocation
    case fileOperationFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .invalidConfiguration: return "运行配置未通过安全校验；请先检查脱敏预览。"
        case .incompleteAuthentication: return "代理认证不完整：此协议需要完整的私有凭据引用，不能静默使用匿名代理。"
        case .credentialsUnavailable: return "无法取得代理认证凭据；未生成运行配置。"
        case .unsafeLocation: return "运行目录不安全：拒绝符号链接、非私有目录或非当前用户所有的路径。"
        case .fileOperationFailed(let code): return "无法写入私有运行配置（系统错误 \(code)）。"
        }
    }
}

/// Internal-only authentication material. Never exposed through a public property or reflection.
struct RuntimeControlAccess: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let port: Int
    let secret: String

    init(port: Int) {
        self.port = port
        var random = SystemRandomNumberGenerator()
        self.secret = (0..<32).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &random)) }.joined()
    }

    init(port: Int, secret: String) {
        self.port = port
        self.secret = secret
    }

    var description: String { "RuntimeControlAccess(<private>)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [:]) }
    var json: String { "{\"port\":\(port),\"secret\":\(PolicySyntax.yaml(secret))}\n" }
}

/// Opaque runtime-only text. Not Codable, not a preview, and intentionally redacted even in reflection.
/// The only configuration-consuming operation writes a new private immutable generation. Retain the
/// resulting files for rollback; never rebuild a known-good generation by reading credentials again.
public struct RuntimeConfigurationMaterial: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let id: UUID
    private let profileID: UUID
    private let listeners: EngineListenSettings
    private let probeName: String
    private let probeValue: String
    private let mihomo: String
    private let coreDNS: String
    private let control: RuntimeControlAccess?
    private let requiresGeoData: Bool

    init(id: UUID, profileID: UUID, listeners: EngineListenSettings, probeName: String,
         probeValue: String, mihomo: String, coreDNS: String, control: RuntimeControlAccess? = nil, requiresGeoData: Bool = false) {
        self.id = id
        self.profileID = profileID
        self.listeners = listeners
        self.probeName = probeName
        self.probeValue = probeValue
        self.mihomo = mihomo
        self.coreDNS = coreDNS
        self.control = control
        self.requiresGeoData = requiresGeoData
    }

    public var description: String { "RuntimeConfigurationMaterial(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }

    /// Creates runtimeRoot if needed (0700), then a fresh UUID directory (0700) and files (0600).
    /// Refuses existing generation entries and symlinks in every path component. Existing generations
    /// are never overwritten or removed. A failed write unlinks only this call's partial generation.
    public func write(to runtimeRoot: URL) throws -> PreparedGeneration {
        try Task.checkCancellation()
        let maximumBytes = 4 * 1_024 * 1_024
        guard mihomo.utf8.count <= maximumBytes,
              coreDNS.utf8.count <= maximumBytes - mihomo.utf8.count - (control?.json.utf8.count ?? 0) else {
            throw RuntimePreparationError.invalidConfiguration
        }
        let root = try Self.openRoot(runtimeRoot)
        defer { close(root) }
        let generationName = id.uuidString.lowercased()
        guard mkdirat(root, generationName, mode_t(0o700)) == 0 else { throw Self.fileError() }
        var generation: Int32 = -1
        var completed = false
        defer {
            if !completed {
                if generation >= 0 {
                    unlinkat(generation, "mihomo.yaml", 0)
                    unlinkat(generation, "Corefile", 0)
                    unlinkat(generation, "control.json", 0)
                }
                unlinkat(root, generationName, AT_REMOVEDIR)
            }
            if generation >= 0 { close(generation) }
        }
        generation = openat(root, generationName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard generation >= 0 else { throw Self.fileError() }
        try Self.privateDirectory(generation)
        try Self.writeFile(mihomo, name: "mihomo.yaml", directory: generation)
        try Task.checkCancellation()
        try Self.writeFile(coreDNS, name: "Corefile", directory: generation)
        if let control { try Self.writeFile(control.json, name: "control.json", directory: generation) }
        guard fsync(generation) == 0, fsync(root) == 0 else { throw Self.fileError() }
        try Task.checkCancellation()
        let directory = runtimeRoot.appendingPathComponent(generationName, isDirectory: true)
        let prepared = PreparedGeneration(
            id: id, profileID: profileID, directoryPath: directory.path,
            mihomoConfigPath: directory.appendingPathComponent("mihomo.yaml").path,
            coreDNSConfigPath: directory.appendingPathComponent("Corefile").path,
            listeners: listeners, probeName: probeName, probeValue: probeValue,
            controlAccessPath: control == nil ? nil : directory.appendingPathComponent("control.json").path,
            requiresGeoData: requiresGeoData ? true : nil
        )
        completed = true
        return prepared
    }

    private static func openRoot(_ url: URL) throws -> Int32 {
        guard url.isFileURL, url.host == nil || url.host == "" || url.host == "localhost",
              !url.path.utf8.contains(0) else { throw RuntimePreparationError.unsafeLocation }
        let components = url.pathComponents
        guard components.first == "/", components.count >= 3,
              !components.contains("."), !components.contains("..") else {
            throw RuntimePreparationError.unsafeLocation
        }
        var current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard current >= 0 else { throw fileError() }
        do {
            for component in components.dropFirst() {
                var next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                if next < 0 && errno == ENOENT {
                    if mkdirat(current, component, mode_t(0o700)) != 0 && errno != EEXIST { throw fileError() }
                    next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                }
                guard next >= 0 else { throw fileError() }
                close(current)
                current = next
            }
            try privateDirectory(current)
            return current
        } catch {
            close(current)
            throw error
        }
    }

    private static func privateDirectory(_ descriptor: Int32) throws {
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { throw fileError() }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR), info.st_uid == getuid() else {
            throw RuntimePreparationError.unsafeLocation
        }
        guard fchmod(descriptor, mode_t(0o700)) == 0 else { throw fileError() }
    }

    private static func writeFile(_ text: String, name: String, directory: Int32) throws {
        let descriptor = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard descriptor >= 0 else { throw fileError() }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { throw fileError() }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG), info.st_uid == getuid(), info.st_nlink == 1 else {
            throw RuntimePreparationError.unsafeLocation
        }
        guard fchmod(descriptor, mode_t(0o600)) == 0 else { throw fileError() }
        try Data(text.utf8).withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                #if canImport(Darwin)
                let count = Darwin.write(descriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                #else
                let count = Glibc.write(descriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                #endif
                if count < 0 {
                    if errno == EINTR { continue }
                    throw fileError()
                }
                guard count > 0 else { throw RuntimePreparationError.fileOperationFailed(EIO) }
                offset += count
            }
        }
        guard fsync(descriptor) == 0 else { throw fileError() }
    }

    private static func fileError() -> RuntimePreparationError {
        let code = errno
        return code == ELOOP || code == ENOTDIR ? .unsafeLocation : .fileOperationFailed(code)
    }
}
