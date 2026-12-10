import Foundation
import Darwin
import NetworkPolicy

public enum ConfigurationStoreError: Error, LocalizedError, Equatable, Sendable {
    case unsupportedSchemaVersion(Int)
    case invalidData
    case invalidConfiguration([String])
    case dataTooLarge
    case tooManyEntries
    case credentialReferencesNotAllowed
    case unsafeLocation
    case fileOperationFailed(Int32)
    case configurationChanged
    case configurationIsNotCorrupt
    case invalidSecretChanges
    case secretReferenceAlreadyExists(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedSchemaVersion(let version):
            return "不支持配置版本 \(version)，当前支持版本 2 和版本 1 的安全迁移。"
        case .invalidData:
            return "配置文件已损坏或格式不正确，未修改现有配置。"
        case .invalidConfiguration(let messages):
            return "配置校验失败：" + messages.joined(separator: "；")
        case .dataTooLarge:
            return "配置文件过大，最大允许 2 MB。"
        case .tooManyEntries:
            return "配置项目数量或条件嵌套深度超出安全限制。"
        case .credentialReferencesNotAllowed:
            return "导入配置不能包含凭据或订阅 URL 引用，请先导出脱敏配置并重新设置密钥。"
        case .unsafeLocation:
            return "配置路径不安全：不允许符号链接、非普通文件或不属于当前用户的配置目录和文件。"
        case .fileOperationFailed(let code):
            return "无法读写配置文件（系统错误 \(code)）。"
        case .configurationChanged:
            return "配置文件已被其他操作修改；未覆盖现有文件，请重新载入。"
        case .configurationIsNotCorrupt:
            return "当前没有可恢复的损坏配置，请使用正常保存操作。"
        case .invalidSecretChanges:
            return "凭据变更无效：新增凭据必须使用新引用，且不能清理仍在使用或不属于原配置的引用。"
        case .secretReferenceAlreadyExists:
            return "新增凭据引用已存在；请生成新引用，不能覆盖原密码。"
        }
    }
}

/// Persists local configuration separately from credentials and subscription URLs.
public struct ConfigurationStore: Sendable {
    public let url: URL
    static let maximumBytes = 2 * 1_024 * 1_024
    // Serialize local transactions, including the repository's vault operations.
    static let transactionLock = NSRecursiveLock()

    public init(url: URL = ConfigurationStore.defaultURL) { self.url = url }

    public static var defaultURL: URL {
        let manager = FileManager.default
        let support = manager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? manager.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return support.appendingPathComponent("NetworkClient", isDirectory: true)
            .appendingPathComponent("configuration.json", isDirectory: false)
    }

    /// Returns nil only when the configuration or its containing directory does not exist.
    public func load() throws -> AppConfiguration? {
        try loadWithMetadata()?.configuration
    }

    /// Migration is pure and in-memory: loading never writes a file, backup, or secret.
    public func loadWithMetadata() throws -> ConfigurationLoadResult? {
        try Self.transactionLock.withLock {
            guard let original = try readOriginal() else { return nil }
            return try Self.decode(original.data)
        }
    }

    /// Validates and atomically replaces a configuration. Corruption is never auto-reset.
    /// The first save over a v1 document backs up its exact original bytes privately.
    public func save(_ configuration: AppConfiguration) throws {
        try Self.transactionLock.withLock {
            _ = try persist(prepare(configuration))
        }
    }

    /// Omits usernames, password references, and subscription URL references completely.
    public static func exportRedacted(_ configuration: AppConfiguration) throws -> Data {
        let data = try encode(configuration)
        do {
            let object = try JSONSerialization.jsonObject(with: data)
            let result = try JSONSerialization.data(withJSONObject: redacting(object), options: [.prettyPrinted, .sortedKeys])
            guard result.count <= maximumBytes else { throw ConfigurationStoreError.dataTooLarge }
            return result
        } catch let error as ConfigurationStoreError { throw error }
        catch { throw ConfigurationStoreError.invalidData }
    }

    /// External documents cannot refer to any local Keychain item, including URL items.
    /// This recursive boundary check runs before model decoding, even in unknown metadata.
    public static func importConfiguration(from data: Data) throws -> AppConfiguration {
        var object = try document(data)
        guard !containsSecretReference(object) else { throw ConfigurationStoreError.credentialReferencesNotAllowed }
        _ = try schemaVersion(data)
        if let proxies = object["proxies"] as? [[String: Any]] {
            object["proxies"] = proxies.map { value in
                var proxy = value
                if proxy["username"] == nil { proxy["username"] = "" }
                return proxy
            }
        }
        do {
            let normalized = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
            return try decode(normalized).configuration
        } catch let error as ConfigurationStoreError { throw error }
        catch { throw ConfigurationStoreError.invalidData }
    }

    struct Snapshot {
        var data: Data
        var device: dev_t
        var inode: ino_t
    }

    struct Prepared {
        var data: Data
        var original: Snapshot?
        var backupReason: String?
    }

    /// Entirely vault-free preflight. Ordinary saves cannot destroy an invalid/future file.
    func prepare(_ configuration: AppConfiguration, replacingCorrupt: Bool = false) throws -> Prepared {
        let data = try Self.encode(configuration)
        let original = try readOriginal()
        var reason: String?
        if let original {
            do {
                let loaded = try Self.decode(original.data)
                if replacingCorrupt { throw ConfigurationStoreError.configurationIsNotCorrupt }
                if loaded.wasMigrated { reason = "v1" }
            } catch let error as ConfigurationStoreError {
                switch error {
                case .invalidData, .invalidConfiguration, .tooManyEntries:
                    guard replacingCorrupt else { throw error }
                    reason = "corrupt"
                default: throw error
                }
            }
        } else if replacingCorrupt {
            throw ConfigurationStoreError.configurationIsNotCorrupt
        }
        return Prepared(data: data, original: original, backupReason: reason)
    }

    /// No errors are thrown after rename succeeds: the new file is then committed and its
    /// secrets must not be rolled back, even if the subsequent directory sync fails.
    @discardableResult
    func persist(_ prepared: Prepared) throws -> [String] {
        guard let directory = try openDirectory(create: true) else { throw ConfigurationStoreError.unsafeLocation }
        defer { close(directory) }
        try assertUnchanged(prepared.original, directory: directory)
        if let reason = prepared.backupReason, let original = prepared.original {
            let name = ".\(url.lastPathComponent).\(reason)-\(UUID().uuidString).backup"
            let descriptor = try Self.createPrivateFile(directory: directory, name: name)
            do {
                defer { close(descriptor) }
                try Self.write(original.data, descriptor: descriptor)
                guard fsync(descriptor) == 0, fsync(directory) == 0 else { throw Self.fileError() }
            } catch {
                unlinkat(directory, name, 0)
                throw error
            }
        }
        let temporaryName = ".configuration-\(UUID().uuidString).tmp"
        let descriptor = try Self.createPrivateFile(directory: directory, name: temporaryName)
        defer {
            close(descriptor)
            unlinkat(directory, temporaryName, 0)
        }
        try Self.write(prepared.data, descriptor: descriptor)
        guard fsync(descriptor) == 0 else { throw Self.fileError() }
        try assertUnchanged(prepared.original, directory: directory)
        // renameat replaces a directory entry, never follows a link.
        guard renameat(directory, temporaryName, directory, url.lastPathComponent) == 0 else { throw Self.fileError() }
        if fsync(directory) != 0 {
            return ["配置已提交，但目录同步未完成；请避免立即关闭系统。"]
        }
        return []
    }

    private func assertUnchanged(_ expected: Snapshot?, directory: Int32, name: String? = nil) throws {
        let actual = try Self.readFile(directory: directory, name: name ?? url.lastPathComponent)
        switch (expected, actual) {
        case (nil, nil): return
        case let (.some(lhs), .some(rhs)):
            guard lhs.device == rhs.device, lhs.inode == rhs.inode, lhs.data == rhs.data else {
                throw ConfigurationStoreError.configurationChanged
            }
        default: throw ConfigurationStoreError.configurationChanged
        }
    }

    private struct CleanupJournal: Codable {
        var version: Int = 1
        var references: [String]
    }

    private var cleanupJournalName: String { ".\(url.lastPathComponent).pending-secret-cleanup.json" }

    /// Contains references only, never passwords or URLs; uses the same no-follow I/O.
    func pendingCleanupReferences() throws -> Set<String> {
        guard let directory = try openDirectory(create: false) else { return [] }
        defer { close(directory) }
        guard let file = try Self.readFile(directory: directory, name: cleanupJournalName) else { return [] }
        guard file.data.count <= 64 * 1_024 else { throw ConfigurationStoreError.dataTooLarge }
        let journal: CleanupJournal
        do { journal = try JSONDecoder().decode(CleanupJournal.self, from: file.data) }
        catch { throw ConfigurationStoreError.invalidData }
        guard journal.version == 1, journal.references.count <= 4_096 else { throw ConfigurationStoreError.invalidData }
        for reference in journal.references { try Self.validateSecretReference(reference) }
        return Set(journal.references)
    }

    @discardableResult
    func recordPendingCleanup(_ references: Set<String>) throws -> [String] {
        guard references.count <= 4_096 else { throw ConfigurationStoreError.tooManyEntries }
        let data = try JSONEncoder().encode(CleanupJournal(references: references.sorted()))
        guard data.count <= 64 * 1_024 else { throw ConfigurationStoreError.dataTooLarge }
        guard let directory = try openDirectory(create: !references.isEmpty) else { return [] }
        defer { close(directory) }
        let name = cleanupJournalName
        let original = try Self.readFile(directory: directory, name: name)
        if references.isEmpty {
            guard original != nil else { return [] }
            try assertUnchanged(original, directory: directory, name: name)
            guard unlinkat(directory, name, 0) == 0 else { throw Self.fileError() }
        } else {
            let temporary = ".secret-cleanup-\(UUID().uuidString).tmp"
            let descriptor = try Self.createPrivateFile(directory: directory, name: temporary)
            defer {
                close(descriptor)
                unlinkat(directory, temporary, 0)
            }
            try Self.write(data, descriptor: descriptor)
            guard fsync(descriptor) == 0 else { throw Self.fileError() }
            try assertUnchanged(original, directory: directory, name: name)
            guard renameat(directory, temporary, directory, name) == 0 else { throw Self.fileError() }
        }
        return fsync(directory) == 0 ? [] : ["凭据清理记录已更新，但目录同步未完成。"]
    }

    private static func createPrivateFile(directory: Int32, name: String) throws -> Int32 {
        let descriptor = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard descriptor >= 0 else { throw fileError() }
        guard fchmod(descriptor, mode_t(0o600)) == 0 else {
            let error = fileError()
            close(descriptor)
            unlinkat(directory, name, 0)
            throw error
        }
        return descriptor
    }

    private static func write(_ data: Data, descriptor: Int32) throws {
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let count = Darwin.write(descriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if count < 0 {
                    if errno == EINTR { continue }
                    throw fileError()
                }
                guard count > 0 else { throw ConfigurationStoreError.fileOperationFailed(EIO) }
                offset += count
            }
        }
    }

    fileprivate func readOriginal() throws -> Snapshot? {
        guard let directory = try openDirectory(create: false) else { return nil }
        defer { close(directory) }
        return try Self.readFile(directory: directory, name: url.lastPathComponent)
    }

    private static func readFile(directory: Int32, name: String) throws -> Snapshot? {
        let descriptor = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if descriptor < 0 {
            if errno == ENOENT { return nil }
            throw fileError()
        }
        defer { close(descriptor) }
        let info = try regularFileInfo(descriptor)
        guard info.st_size <= maximumBytes else { throw ConfigurationStoreError.dataTooLarge }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1_024)
        while true {
            let count = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw fileError()
            }
            guard data.count <= maximumBytes - count else { throw ConfigurationStoreError.dataTooLarge }
            data.append(contentsOf: buffer.prefix(count))
        }
        let after = try regularFileInfo(descriptor)
        guard info.st_size == after.st_size, data.count == after.st_size,
              info.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              info.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec else {
            throw ConfigurationStoreError.configurationChanged
        }
        return Snapshot(data: data, device: info.st_dev, inode: info.st_ino)
    }

    static func encode(_ configuration: AppConfiguration) throws -> Data {
        try validate(configuration)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        do {
            let data = try encoder.encode(configuration)
            guard data.count <= maximumBytes else { throw ConfigurationStoreError.dataTooLarge }
            return data
        } catch let error as ConfigurationStoreError { throw error }
        catch { throw ConfigurationStoreError.invalidData }
    }

    static func decode(_ data: Data) throws -> ConfigurationLoadResult {
        var object = try document(data)
        let version = try schemaVersion(data)
        // These were required in v1; missing/null collections must not silently become an
        // empty configuration through the product models' convenience decoding defaults.
        guard object["proxies"] is [Any], object["profiles"] is [Any], object["automations"] is [Any] else {
            throw ConfigurationStoreError.invalidData
        }
        if let profiles = object["profiles"] as? [[String: Any]] {
            for profile in profiles {
                guard profile["context"] is String, profile["defaultAction"] is String,
                      profile["rules"] is [Any], profile["dnsPolicies"] is [Any] else {
                    throw ConfigurationStoreError.invalidData
                }
            }
        }
        let migrated = version == 1
        if migrated {
            // Do not translate context + SSID into SSID-only conditions: that would broaden
            // legacy office intent. Keep all legacy fields and require deliberate review.
            object["schemaVersion"] = 2
            object["subscriptions"] = []
            object["preferences"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(ProductPreferences()))
            if let profiles = object["profiles"] as? [[String: Any]] {
                object["profiles"] = profiles.map { value in
                    var profile = value
                    profile["defaultProxyTCPOnly"] = false
                    return profile
                }
            }
            if let automations = object["automations"] as? [[String: Any]] {
                for automation in automations {
                    guard let enabled = automation["enabled"], !(enabled is NSNull),
                          automation["context"] is String else { throw ConfigurationStoreError.invalidData }
                }
                object["automations"] = automations.map { value in
                    var automation = value
                    automation["conditions"] = NSNull()
                    automation["priority"] = 100
                    automation["requiresReview"] = true
                    return automation
                }
            }
        }
        let configuration: AppConfiguration
        do {
            let normalized = migrated ? try JSONSerialization.data(withJSONObject: object) : data
            configuration = try JSONDecoder().decode(AppConfiguration.self, from: normalized)
        } catch { throw ConfigurationStoreError.invalidData }
        try validate(configuration)
        var notes: [String] = []
        if migrated {
            notes.append("版本 1 配置已在内存中迁移至版本 2；首次保存前将备份原始文件。")
            if !configuration.automations.isEmpty {
                notes.append("旧自动化规则保留原网络环境、Wi-Fi 和启用意图，但必须人工复核；复核前不会自动切换。")
            }
        }
        return ConfigurationLoadResult(configuration: configuration, wasMigrated: migrated, notes: notes)
    }

    private static func document(_ data: Data) throws -> [String: Any] {
        guard data.count <= maximumBytes else { throw ConfigurationStoreError.dataTooLarge }
        // Bound nesting before Foundation builds a recursive object graph or model decoder.
        var depth = 0
        var inString = false
        var escaped = false
        for byte in data {
            if inString {
                if escaped { escaped = false }
                else if byte == 0x5c { escaped = true }
                else if byte == 0x22 { inString = false }
            } else if byte == 0x22 { inString = true }
            else if byte == 0x7b || byte == 0x5b {
                depth += 1
                guard depth <= 32 else { throw ConfigurationStoreError.tooManyEntries }
            } else if byte == 0x7d || byte == 0x5d { depth -= 1 }
        }
        do {
            guard let result = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw ConfigurationStoreError.invalidData
            }
            return result
        } catch { throw ConfigurationStoreError.invalidData }
    }

    private static func schemaVersion(_ data: Data) throws -> Int {
        struct Header: Decodable { let schemaVersion: Int }
        let header: Header
        do { header = try JSONDecoder().decode(Header.self, from: data) }
        catch { throw ConfigurationStoreError.invalidData }
        guard header.schemaVersion == 1 || header.schemaVersion == 2 else {
            throw ConfigurationStoreError.unsupportedSchemaVersion(header.schemaVersion)
        }
        return header.schemaVersion
    }

    private static func validate(_ configuration: AppConfiguration) throws {
        guard configuration.schemaVersion == 2 else {
            throw ConfigurationStoreError.unsupportedSchemaVersion(configuration.schemaVersion)
        }
        guard configuration.proxies.count <= 1_024, configuration.profiles.count <= 128,
              configuration.automations.count <= 2_048, configuration.subscriptions.count <= 1_024 else {
            throw ConfigurationStoreError.tooManyEntries
        }
        var ruleCount = 0
        var dnsCount = 0
        var conditionCount = 0
        for automation in configuration.automations {
            let count = automation.conditions?.conditions.count ?? 0
            conditionCount += count
            guard count <= 64, conditionCount <= 4_096 else { throw ConfigurationStoreError.tooManyEntries }
        }
        for profile in configuration.profiles {
            ruleCount += profile.rules.count
            dnsCount += profile.dnsPolicies.count
            guard ruleCount <= 10_000, dnsCount <= 2_048 else { throw ConfigurationStoreError.tooManyEntries }
            for policy in profile.dnsPolicies {
                guard policy.domains.count <= 1_024, policy.internalResolvers.count <= 32,
                      policy.publicResolvers.count <= 32 else { throw ConfigurationStoreError.tooManyEntries }
            }
        }
        for reference in secretReferences(in: configuration) { try validateSecretReference(reference) }
        let errors = PolicyValidator.validate(configuration: configuration).filter { $0.severity == .error }
        guard errors.isEmpty else { throw ConfigurationStoreError.invalidConfiguration(errors.map(\.message)) }
    }

    static func validateSecretReference(_ reference: String) throws {
        guard !reference.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              reference.utf8.count <= 1_024,
              !reference.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              !reference.contains("://") else {
            throw ConfigurationStoreError.invalidSecretChanges
        }
    }

    static func secretReferences(in configuration: AppConfiguration) -> Set<String> {
        Set(configuration.proxies.flatMap(\.secretReferences))
            .union(configuration.subscriptions.compactMap(\.urlReference))
    }

    private static func redacting(_ value: Any) -> Any {
        if let dictionary = value as? [String: Any] {
            return dictionary.filter { !["username", "credentialReference", "obfsPasswordReference", "urlReference"].contains($0.key) }
                .mapValues { redacting($0) }
        }
        if let array = value as? [Any] { return array.map { redacting($0) } }
        return value
    }

    private static func containsSecretReference(_ value: Any) -> Bool {
        if let dictionary = value as? [String: Any] {
            for key in ["credentialReference", "obfsPasswordReference", "urlReference"] {
                if let reference = dictionary[key], !(reference is NSNull) { return true }
            }
            return dictionary.values.contains { containsSecretReference($0) }
        }
        if let array = value as? [Any] { return array.contains { containsSecretReference($0) } }
        return false
    }

    /// Walks from root using no-follow directory descriptors. Only the final store directory
    /// is chmod'd; existing ancestors are never chmod'd or followed through symlinks.
    private func openDirectory(create: Bool) throws -> Int32? {
        guard url.isFileURL, url.host == nil || url.host == "" || url.host == "localhost",
              !url.hasDirectoryPath else { throw ConfigurationStoreError.unsafeLocation }
        let components = url.pathComponents
        guard components.first == "/", components.count >= 3,
              !components.contains("."), !components.contains(".."),
              components.last == url.lastPathComponent else { throw ConfigurationStoreError.unsafeLocation }
        var current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard current >= 0 else { throw Self.fileError() }
        do {
            for component in components.dropFirst().dropLast() {
                var next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                if next < 0 && errno == ENOENT && create {
                    if mkdirat(current, component, mode_t(0o700)) != 0 && errno != EEXIST { throw Self.fileError() }
                    next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                }
                if next < 0 {
                    if errno == ENOENT && !create {
                        close(current)
                        return nil
                    }
                    throw Self.fileError()
                }
                close(current)
                current = next
            }
            var info = stat()
            guard fstat(current, &info) == 0 else { throw Self.fileError() }
            guard info.st_uid == getuid() else { throw ConfigurationStoreError.unsafeLocation }
            if create && fchmod(current, mode_t(0o700)) != 0 { throw Self.fileError() }
            return current
        } catch {
            close(current)
            throw error
        }
    }

    private static func regularFileInfo(_ descriptor: Int32) throws -> stat {
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { throw fileError() }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG), info.st_uid == getuid(), info.st_nlink == 1 else {
            throw ConfigurationStoreError.unsafeLocation
        }
        return info
    }

    private static func fileError() -> ConfigurationStoreError {
        let code = errno
        return code == ELOOP || code == ENOTDIR ? .unsafeLocation : .fileOperationFailed(code)
    }
}

/// Stable across local rebuilds. Credentials are stored separately from exports
/// in a user-only file. Legacy items are read without requesting Keychain UI.
public struct LocalCredentialVault: CredentialVault {
    private let store: ConfigurationStore
    private let legacy = KeychainCredentialStore(allowsInteraction: false)

    public init(configurationURL: URL) {
        store = ConfigurationStore(url: configurationURL.deletingLastPathComponent().appendingPathComponent("credentials.json"))
    }

    public func password(for reference: String) throws -> String? {
        let vault = try load(store.readOriginal())
        if let value = vault[reference] { return value.isEmpty ? nil : value }
        return try legacy.password(for: reference)
    }

    public func setPassword(_ password: String, for reference: String) throws {
        try update(reference: reference, value: password)
    }

    public func removePassword(for reference: String) throws {
        try update(reference: reference, value: "")
    }

    private func load(_ snapshot: ConfigurationStore.Snapshot?) throws -> [String: String] {
        guard let snapshot else { return [:] }
        return try JSONDecoder().decode([String: String].self, from: snapshot.data)
    }

    private func update(reference: String, value: String) throws {
        guard !reference.isEmpty, reference.utf8.count <= 1024, !reference.contains("\0") else {
            throw KeychainCredentialStoreError.invalidReference
        }
        try ConfigurationStore.transactionLock.withLock {
            let existing = try store.readOriginal()
            var vault = try load(existing)
            vault[reference] = value
            let data = try JSONEncoder().encode(vault)
            guard data.count <= ConfigurationStore.maximumBytes else { throw ConfigurationStoreError.dataTooLarge }
            _ = try store.persist(.init(data: data, original: existing, backupReason: nil))
        }
    }
}
