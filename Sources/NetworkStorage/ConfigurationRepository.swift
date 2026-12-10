import Foundation
import NetworkPolicy

public struct ConfigurationLoadResult: Equatable, Sendable {
    public var configuration: AppConfiguration
    public var wasMigrated: Bool
    public var notes: [String]

    public init(configuration: AppConfiguration, wasMigrated: Bool, notes: [String] = []) {
        self.configuration = configuration
        self.wasMigrated = wasMigrated
        self.notes = notes
    }
}

public struct ConfigurationCommitResult: Equatable, Sendable {
    public var cleanupWarnings: [String]

    public init(cleanupWarnings: [String] = []) {
        self.cleanupWarnings = cleanupWarnings
    }
}

/// Coordinates an atomic configuration replacement with separately stored device-local secrets.
/// New secrets must use fresh references; existing references are never overwritten.
public struct ConfigurationRepository: Sendable {
    public var url: URL
    private let credentials: any CredentialVault

    public init(url: URL = ConfigurationStore.defaultURL,
                credentials: any CredentialVault = KeychainCredentialStore()) {
        self.url = url
        self.credentials = credentials
    }

    public func load() throws -> ConfigurationLoadResult? {
        try ConfigurationStore(url: url).loadWithMetadata()
    }

    public func commit(_ configuration: AppConfiguration,
                       newSecrets: [String: String] = [:],
                       removedSecretRefs: [String] = []) throws -> ConfigurationCommitResult {
        try ConfigurationStore.transactionLock.withLock {
            let store = ConfigurationStore(url: url)
            // Serialization, policy validation, path validation, and the existing file are all
            // checked before the first vault operation.
            let prepared = try store.prepare(configuration)
            let references = ConfigurationStore.secretReferences(in: configuration)
            let previous = try prepared.original.map { try ConfigurationStore.decode($0.data).configuration }
            let oldReferences = previous.map(ConfigurationStore.secretReferences(in:)) ?? []
            let pending = try store.pendingCleanupReferences()
            let newReferences = Set(newSecrets.keys)
            let removals = Set(removedSecretRefs)
            guard newReferences.isSubset(of: references), newReferences.isDisjoint(with: oldReferences),
                  removals.isDisjoint(with: references), removals.isSubset(of: oldReferences.union(pending)) else {
                throw ConfigurationStoreError.invalidSecretChanges
            }
            for reference in newReferences.union(removals) {
                try ConfigurationStore.validateSecretReference(reference)
            }
            // Check every reference before writing any. A rejected overwrite leaves all items intact.
            for reference in newReferences.sorted() {
                guard try credentials.password(for: reference) == nil else {
                    throw ConfigurationStoreError.secretReferenceAlreadyExists(reference)
                }
            }
            var written: [String] = []
            var warnings: [String] = []
            do {
                for reference in newReferences.sorted() {
                    try credentials.setPassword(newSecrets[reference]!, for: reference)
                    written.append(reference)
                }
                warnings += try store.persist(prepared)
            } catch {
                // Compensate only successful new writes. Never touch old secrets on a failed save.
                var abandoned = pending
                for reference in written.reversed() {
                    do { try credentials.removePassword(for: reference) }
                    catch { abandoned.insert(reference) }
                }
                if abandoned != pending { try? store.recordPendingCleanup(abandoned) }
                throw error
            }
            // Journal the cleanup intent after the config commits, before deleting old items.
            // A cleanup/journal failure is a successful save with warnings, never a rollback.
            var remaining = pending.union(removals).subtracting(references)
            if !remaining.isEmpty || !pending.isEmpty {
                do { warnings += try store.recordPendingCleanup(remaining) }
                catch { warnings.append("配置已保存，但无法记录待清理凭据；旧凭据仍可能保留。") }
                for reference in remaining.sorted() {
                    do {
                        try credentials.removePassword(for: reference)
                        remaining.remove(reference)
                    } catch {
                        warnings.append("配置已保存，但有一个旧凭据未能清理；下次保存时将重试。")
                    }
                }
                do { warnings += try store.recordPendingCleanup(remaining) }
                catch { warnings.append("配置已保存，但无法更新凭据清理记录。") }
            }
            return ConfigurationCommitResult(cleanupWarnings: warnings)
        }
    }

    /// The only operation allowed to replace a corrupt, owned, bounded regular file.
    /// Its exact original bytes are privately backed up before replacement. Future schemas
    /// and unsafe paths are never replaced, even through this explicit recovery API.
    public func replaceCorrupt(with configuration: AppConfiguration) throws -> ConfigurationCommitResult {
        try ConfigurationStore.transactionLock.withLock {
            let store = ConfigurationStore(url: url)
            let prepared = try store.prepare(configuration, replacingCorrupt: true)
            let warnings = try store.persist(prepared)
            return ConfigurationCommitResult(cleanupWarnings: warnings)
        }
    }
}
