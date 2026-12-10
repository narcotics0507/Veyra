import Foundation
import NetworkPolicy
import NetworkStorage

/// The same real-file/in-memory-vault checks can run under XCTest or directly on CLT-only
/// machines: compile this file with STORAGE_STANDALONE_CHECKS and the built target objects.
/// No check reads the user's application data or calls Security/Keychain APIs.
enum StorageRegressionChecks {
    struct Failure: Error, CustomStringConvertible {
        var description: String
    }

    final class MemoryVault: CredentialVault, @unchecked Sendable {
        private let lock = NSLock()
        var values: [String: String]
        var events: [String] = []
        var failSet: Set<String> = []
        var failRemove: Set<String> = []
        var onSet: ((String) throws -> Void)?
        var onRemove: ((String) throws -> Void)?

        init(_ values: [String: String] = [:]) { self.values = values }
        func password(for reference: String) throws -> String? {
            lock.withLock {
                events.append("read:" + reference)
                return values[reference]
            }
        }
        func setPassword(_ password: String, for reference: String) throws {
            try lock.withLock {
                events.append("set:" + reference)
                if failSet.contains(reference) { throw Failure(description: "injected set failure") }
                values[reference] = password
            }
            try onSet?(reference)
        }
        func removePassword(for reference: String) throws {
            try lock.withLock {
                events.append("remove:" + reference)
                if failRemove.contains(reference) { throw Failure(description: "injected remove failure") }
                values.removeValue(forKey: reference)
            }
            try onRemove?(reference)
        }
    }

    static func require(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
        guard try condition() else { throw Failure(description: message) }
    }

    static func expect(_ expected: ConfigurationStoreError? = nil, _ body: () throws -> Void) throws {
        do { try body() }
        catch {
            if let expected { try require(error as? ConfigurationStoreError == expected, "unexpected error: \(error)") }
            return
        }
        throw Failure(description: "expected operation to fail")
    }

    static func withStore(_ body: (ConfigurationStore, URL) throws -> Void) throws {
        guard let canonical = realpath(FileManager.default.temporaryDirectory.path, nil) else {
            throw Failure(description: "temporary directory unavailable")
        }
        defer { free(canonical) }
        let root = URL(fileURLWithPath: String(cString: canonical), isDirectory: true)
            .appendingPathComponent("StorageRegression-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let directory = root.appendingPathComponent("private", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        try body(ConfigurationStore(url: directory.appendingPathComponent("configuration.json")), root)
    }

    static func fixture() -> AppConfiguration {
        let proxy = ProxyEndpoint(name: "private proxy", host: "proxy.example.com", username: "private-user", credentialReference: "old-ref")
        let dns = DNSPolicy(name: "internal DNS", domains: ["corp.example.com"], internalResolvers: ["10.0.0.53"])
        let rules = [
            RoutingRule(name: "second in priority", priority: 30, match: RuleMatch(value: "corp.example.com"), action: .proxy, proxyID: proxy.id, dnsPolicyID: dns.id),
            RoutingRule(name: "first in priority", priority: 10, match: RuleMatch(kind: .domain, value: "public.example.com"), action: .block)
        ]
        let profile = NetworkProfile(name: "office", context: .office, rules: rules, dnsPolicies: [dns])
        let automations = [
            AutomationRule(name: "office plus SSID", context: .office, wifiSSID: "Corp", profileID: profile.id),
            AutomationRule(name: "disabled external", enabled: false, context: .external, profileID: profile.id)
        ]
        return AppConfiguration(proxies: [proxy], profiles: [profile], automations: automations, selectedProfileID: profile.id)
    }

    static func legacyBytes(_ value: AppConfiguration) throws -> Data {
        var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(value)) as! [String: Any]
        object["schemaVersion"] = 1
        object.removeValue(forKey: "subscriptions")
        object.removeValue(forKey: "preferences")
        object["profiles"] = (object["profiles"] as! [[String: Any]]).map { value in
            value.filter { !["icon", "tint", "defaultProxyTCPOnly"].contains($0.key) }
        }
        object["automations"] = (object["automations"] as! [[String: Any]]).map { value in
            value.filter { !["conditions", "priority", "requiresReview"].contains($0.key) }
        }
        // Deliberately noncanonical whitespace makes a re-encoded backup detectable.
        return Data(" \n".utf8) + (try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted])) + Data("\n \n".utf8)
    }

    static func migrationIsPureAndBacksUpExactBytes() throws {
        try withStore { store, _ in
            let original = fixture()
            let bytes = try legacyBytes(original)
            try bytes.write(to: store.url)
            let result = try store.loadWithMetadata()!
            var expected = original
            expected.automations = expected.automations.map { value in
                var rule = value
                rule.requiresReview = true
                rule.conditions = nil
                return rule
            }
            try require(result.wasMigrated && !result.notes.isEmpty, "v1 metadata not reported")
            try require(result.configuration == expected, "migration changed IDs/order/selected profile/routing/DNS/credentials/legacy intent")
            try require(result.configuration.automations[0].context == .office && result.configuration.automations[0].wifiSSID == "Corp", "office + SSID was broadened")
            try require(result.configuration.automations.allSatisfy { $0.conditions == nil && $0.requiresReview }, "legacy conditions activated")
            try require(Data(contentsOf: store.url) == bytes, "load modified original bytes")
            let directory = store.url.deletingLastPathComponent()
            try require(FileManager.default.contentsOfDirectory(atPath: directory.path) == ["configuration.json"], "load wrote a backup")
            try store.save(result.configuration)
            let backups = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).filter { $0.pathExtension == "backup" }
            try require(backups.count == 1 && Data(contentsOf: backups[0]) == bytes, "migration backup is not exact original bytes")
            try require(permissions(backups[0]) == 0o600 && permissions(directory) == 0o700, "migration backup is not private")
            try require(store.loadWithMetadata()?.wasMigrated == false, "saved v2 migrates repeatedly")
            try store.save(result.configuration)
            try require(FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).filter { $0.pathExtension == "backup" }.count == 1, "v2 save made another migration backup")
        }
    }

    static func v2RoundTripAndRedactedSubscriptionImport() throws {
        try withStore { store, _ in
            var config = fixture()
            let source = SubscriptionSource(name: "subscription", displayHost: "subscriptions.example.com", urlReference: "subscription-url-ref")
            config.subscriptions = [source]
            config.proxies[0].sourceID = source.id
            config.proxies.append(ProxyEndpoint(name: "modern transport", kind: .vless, host: "vless.example.com", port: 443, credentialReference: "vless-uuid-ref", options: ProxyOptions(tls: true, serverName: "vless.example.com", transport: .ws, wsPath: "/transport", wsHost: "vless.example.com", clientFingerprint: "chrome"), sourceID: source.id))
            config.profiles[0].icon = "building.2"
            config.profiles[0].tint = "blue"
            config.profiles[0].defaultProxyTCPOnly = true
            config.preferences.appearance = "dark"
            config.automations = [AutomationRule(name: "explicit group", profileID: config.profiles[0].id, conditions: NetworkConditionGroup(mode: .all, conditions: [.interface(.wifi), .ssid("Corp"), .reachable(host: "10.0.0.1", port: 443)]), priority: 5)]
            try store.save(config)
            try require(store.load() == config, "v2 fields did not round trip")
            let exported = try ConfigurationStore.exportRedacted(config)
            let text = String(decoding: exported, as: UTF8.self)
            for value in ["username", "credentialReference", "urlReference", "private-user", "old-ref", "subscription-url-ref", "vless-uuid-ref"] {
                try require(!text.contains(value), "redacted export leaked \(value)")
            }
            var redacted = config
            redacted.proxies[0].username = ""
            redacted.proxies[0].credentialReference = nil
            redacted.proxies[1].credentialReference = nil
            redacted.subscriptions[0].urlReference = nil
            try require(ConfigurationStore.importConfiguration(from: exported) == redacted, "redacted metadata cannot be imported")
            let vault = MemoryVault()
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            try require(repo.load()?.configuration == config && vault.events.isEmpty, "load accessed vault")
        }
    }

    static func externalReferenceBoundaryBeforeModelDecoding() throws {
        for key in ["credentialReference", "obfsPasswordReference", "urlReference"] {
            // The incomplete model proves the reference check precedes model decoding.
            let bytes = try JSONSerialization.data(withJSONObject: ["schemaVersion": 2, "unknown": ["nested": [[key: "local-or-foreign-id"]]]])
            try expect(.credentialReferencesNotAllowed) { _ = try ConfigurationStore.importConfiguration(from: bytes) }
            let empty = try JSONSerialization.data(withJSONObject: ["schemaVersion": 2, "unknown": [key: ""]])
            try expect(.credentialReferencesNotAllowed) { _ = try ConfigurationStore.importConfiguration(from: empty) }
        }
        var object = try JSONSerialization.jsonObject(with: ConfigurationStore.exportRedacted(fixture())) as! [String: Any]
        object["unknown"] = ["credentialReference": NSNull(), "obfsPasswordReference": NSNull(), "urlReference": NSNull()]
        _ = try ConfigurationStore.importConfiguration(from: JSONSerialization.data(withJSONObject: object))
    }

    static func invalidConfigurationNeverAccessesVault() throws {
        try withStore { store, _ in
            let vault = MemoryVault(["old-ref": "old-password"])
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            var invalid = fixture()
            invalid.selectedProfileID = UUID()
            try expect { _ = try repo.commit(invalid, newSecrets: ["unused": "password"]) }
            try require(vault.events.isEmpty, "validation accessed vault")
            try require(!FileManager.default.fileExists(atPath: store.url.path), "validation wrote a file")
            let excessive = Data(repeating: 0x20, count: 2 * 1_024 * 1_024 + 1)
            try excessive.write(to: store.url)
            try expect(.dataTooLarge) { _ = try repo.commit(fixture()) }
            try require(vault.events.isEmpty, "oversized original accessed vault")
        }
    }

    static func freshSecretCommitAndOverwriteRejection() throws {
        try withStore { store, _ in
            let original = fixture()
            try store.save(original)
            let vault = MemoryVault(["old-ref": "old-password", "foreign-ref": "foreign-password"])
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            try expect(.invalidSecretChanges) { _ = try repo.commit(original, newSecrets: ["old-ref": "overwritten"]) }
            try require(vault.events.isEmpty, "known old reference overwrite reached vault")
            var next = original
            next.proxies[0].credentialReference = "foreign-ref"
            try expect(.secretReferenceAlreadyExists("foreign-ref")) { _ = try repo.commit(next, newSecrets: ["foreign-ref": "overwritten"]) }
            try require(vault.values["foreign-ref"] == "foreign-password" && !vault.events.contains(where: { $0.hasPrefix("set:") }), "existing vault item overwritten")
            vault.events = []
            next.proxies[0].credentialReference = "fresh-ref"
            let committed = next
            vault.onRemove = { _ in try require(store.load() == committed, "old secret removed before config committed") }
            let result = try repo.commit(next, newSecrets: ["fresh-ref": "new-password"], removedSecretRefs: ["old-ref"])
            try require(result.cleanupWarnings.isEmpty && store.load() == next, "fresh secret commit failed")
            try require(vault.values["old-ref"] == nil && vault.values["fresh-ref"] == "new-password", "secret replacement is incorrect")
            let bytes = String(decoding: try Data(contentsOf: store.url), as: UTF8.self)
            try require(!bytes.contains("new-password") && !bytes.contains("old-password"), "password reached disk")
        }
    }

    static func partialSecretFailureCompensatesNewWritesOnly() throws {
        try withStore { store, _ in
            let original = fixture()
            try store.save(original)
            let originalBytes = try Data(contentsOf: store.url)
            let vault = MemoryVault(["old-ref": "old-password"])
            vault.failSet = ["b-new"]
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            var next = original
            next.proxies[0].credentialReference = "a-new"
            next.proxies.append(ProxyEndpoint(name: "second proxy", host: "other.example.com", credentialReference: "b-new"))
            try expect { _ = try repo.commit(next, newSecrets: ["a-new": "first", "b-new": "second"], removedSecretRefs: ["old-ref"]) }
            try require(Data(contentsOf: store.url) == originalBytes, "failed secret write changed config")
            try require(vault.values == ["old-ref": "old-password"], "compensation touched old secret or left successful new write")
            try require(vault.events.filter { $0.hasPrefix("remove:") } == ["remove:a-new"], "compensation removed anything except successful new writes")
        }
    }

    static func fileFailureCompensatesNewWritesAndPreservesOriginal() throws {
        try withStore { store, root in
            let original = fixture()
            try store.save(original)
            let bytes = try Data(contentsOf: store.url)
            let moved = store.url.deletingLastPathComponent().appendingPathComponent("original.json")
            let outside = root.appendingPathComponent("outside.json")
            let outsideBytes = Data("outside sentinel".utf8)
            try outsideBytes.write(to: outside)
            let vault = MemoryVault(["old-ref": "old-password"])
            vault.onSet = { _ in
                try FileManager.default.moveItem(at: store.url, to: moved)
                try FileManager.default.createSymbolicLink(at: store.url, withDestinationURL: outside)
            }
            var next = original
            next.proxies[0].credentialReference = "new-ref"
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            try expect(.unsafeLocation) { _ = try repo.commit(next, newSecrets: ["new-ref": "new-password"], removedSecretRefs: ["old-ref"]) }
            try require(Data(contentsOf: moved) == bytes && Data(contentsOf: outside) == outsideBytes, "file failure touched old/outside bytes")
            try require(vault.values == ["old-ref": "old-password"], "file failure touched old password or retained new write")
            try FileManager.default.removeItem(at: store.url)
            try FileManager.default.moveItem(at: moved, to: store.url)
            try require(store.load() == original, "original config not recoverable")
        }
    }

    static func cleanupFailureIsWarningAndJournalRetries() throws {
        try withStore { store, _ in
            let original = fixture()
            try store.save(original)
            let vault = MemoryVault(["old-ref": "old-password"])
            vault.failRemove = ["old-ref"]
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            var next = original
            next.proxies[0].credentialReference = nil
            let result = try repo.commit(next, removedSecretRefs: ["old-ref"])
            try require(!result.cleanupWarnings.isEmpty && store.load() == next, "postcommit cleanup was treated as save failure")
            let journal = store.url.deletingLastPathComponent().appendingPathComponent(".configuration.json.pending-secret-cleanup.json")
            try require(FileManager.default.fileExists(atPath: journal.path) && permissions(journal) == 0o600, "pending cleanup was not privately journaled")
            try require(!String(decoding: Data(contentsOf: journal), as: UTF8.self).contains("old-password"), "journal contains a password")
            vault.failRemove = []
            let retry = try repo.commit(next)
            try require(retry.cleanupWarnings.isEmpty && vault.values["old-ref"] == nil, "pending cleanup did not retry")
            try require(!FileManager.default.fileExists(atPath: journal.path), "completed journal was not cleared")
        }
    }

    static func pendingCleanupNeverDeletesReintroducedReference() throws {
        try withStore { store, _ in
            let original = fixture()
            try store.save(original)
            let vault = MemoryVault(["old-ref": "old-password"])
            vault.failRemove = ["old-ref"]
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            var next = original
            next.proxies[0].credentialReference = nil
            _ = try repo.commit(next, removedSecretRefs: ["old-ref"])
            vault.failRemove = []
            vault.events = []
            _ = try repo.commit(original)
            try require(vault.values["old-ref"] == "old-password" && !vault.events.contains("remove:old-ref"), "retry deleted a reintroduced live reference")
        }
    }

    static func explicitCorruptRecoveryAndFutureSchemaProtection() throws {
        try withStore { store, _ in
            let vault = MemoryVault()
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            let corrupt = Data(" \n{broken original bytes\u{0}".utf8)
            try corrupt.write(to: store.url)
            try expect(.invalidData) { _ = try repo.load() }
            try expect(.invalidData) { try store.save(fixture()) }
            try expect(.invalidData) { _ = try repo.commit(fixture(), newSecrets: ["old-ref": "password"]) }
            try require(Data(contentsOf: store.url) == corrupt && vault.events.isEmpty, "corruption was auto-reset or touched vault")
            let replacement = fixture()
            _ = try repo.replaceCorrupt(with: replacement)
            try require(store.load() == replacement && vault.events.isEmpty, "explicit recovery failed or accessed vault")
            let backups = try FileManager.default.contentsOfDirectory(at: store.url.deletingLastPathComponent(), includingPropertiesForKeys: nil).filter { $0.pathExtension == "backup" }
            try require(backups.count == 1 && Data(contentsOf: backups[0]) == corrupt && permissions(backups[0]) == 0o600, "corrupt backup lost exact original bytes/privacy")
            try expect(.configurationIsNotCorrupt) { _ = try repo.replaceCorrupt(with: AppConfiguration()) }
            let future = Data("{\"schemaVersion\":99,\"new-semantics\":true}".utf8)
            try future.write(to: store.url)
            try expect(.unsupportedSchemaVersion(99)) { _ = try repo.load() }
            try expect(.unsupportedSchemaVersion(99)) { _ = try repo.commit(replacement) }
            try expect(.unsupportedSchemaVersion(99)) { _ = try repo.replaceCorrupt(with: replacement) }
            try require(Data(contentsOf: store.url) == future && vault.events.isEmpty, "future schema was replaced or accessed vault")
        }
    }

    static func conditionAndDepthLimits() throws {
        try withStore { store, _ in
            var config = fixture()
            config.proxies[0].credentialReference = nil
            config.automations = [AutomationRule(name: "too many conditions", profileID: config.profiles[0].id, conditions: NetworkConditionGroup(conditions: (0..<65).map { .ssid("ssid-\($0)") }))]
            try expect(.tooManyEntries) { try store.save(config) }
            try expect(.tooManyEntries) { _ = try ConfigurationStore.importConfiguration(from: JSONEncoder().encode(config)) }
            let nested = "{\"schemaVersion\":2,\"metadata\":" + String(repeating: "[", count: 40) + "null" + String(repeating: "]", count: 40) + "}"
            try expect(.tooManyEntries) { _ = try ConfigurationStore.importConfiguration(from: Data(nested.utf8)) }
            for invalid in ["{\"schemaVersion\":1}", "{\"schemaVersion\":2}"] {
                try expect(.invalidData) { _ = try ConfigurationStore.importConfiguration(from: Data(invalid.utf8)) }
            }
        }
    }

    static func recoveryRefusesUnsafePathsWithoutVaultCalls() throws {
        try withStore { store, root in
            let outside = root.appendingPathComponent("outside.json")
            let bytes = Data("outside corrupt bytes".utf8)
            try bytes.write(to: outside)
            let vault = MemoryVault()
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            try FileManager.default.createSymbolicLink(at: store.url, withDestinationURL: outside)
            try expect(.unsafeLocation) { _ = try repo.replaceCorrupt(with: fixture()) }
            try expect(.unsafeLocation) { _ = try repo.commit(fixture(), newSecrets: ["old-ref": "password"]) }
            try FileManager.default.removeItem(at: store.url)
            try FileManager.default.linkItem(at: outside, to: store.url)
            try expect(.unsafeLocation) { _ = try repo.replaceCorrupt(with: fixture()) }
            try require(Data(contentsOf: outside) == bytes && vault.events.isEmpty, "unsafe recovery touched outside/vault")
        }
    }

    static func originalFilesystemDefensesAndPermissions() throws {
        try withStore { store, root in
            let manager = FileManager.default
            let missing = ConfigurationStore(url: root.appendingPathComponent("missing/nested/configuration.json"))
            try require(missing.loadWithMetadata() == nil, "missing store was not nil")
            try require(!manager.fileExists(atPath: root.appendingPathComponent("missing").path), "load created a directory")
            try manager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.path)
            try manager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: store.url.deletingLastPathComponent().path)
            try store.save(fixture())
            try require(permissions(root) == 0o755 && permissions(store.url.deletingLastPathComponent()) == 0o700 && permissions(store.url) == 0o600, "private modes or untouched ancestors regressed")
            try require(manager.contentsOfDirectory(atPath: store.url.deletingLastPathComponent().path) == ["configuration.json"], "temporary files left behind")
            let nonfile = ConfigurationStore(url: URL(string: "https://invalid.example/configuration.json")!)
            try expect(.unsafeLocation) { _ = try nonfile.load() }
            try expect(.unsafeLocation) { try nonfile.save(AppConfiguration()) }
            let outside = root.appendingPathComponent("outside", isDirectory: true)
            try manager.createDirectory(at: outside, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
            let linked = root.appendingPathComponent("linked", isDirectory: true)
            try manager.createSymbolicLink(at: linked, withDestinationURL: outside)
            for name in ["configuration.json", "nested/configuration.json"] {
                let unsafe = ConfigurationStore(url: linked.appendingPathComponent(name))
                try expect(.unsafeLocation) { _ = try unsafe.load() }
                try expect(.unsafeLocation) { try unsafe.save(AppConfiguration()) }
            }
            try require(manager.contentsOfDirectory(atPath: outside.path).isEmpty && permissions(outside) == 0o755, "symlink directory changed outside data/permissions")
            let traversal = ConfigurationStore(url: URL(fileURLWithPath: root.path + "/linked/../configuration.json", isDirectory: false))
            try expect(.unsafeLocation) { _ = try traversal.load() }
            try expect(.unsafeLocation) { try traversal.save(AppConfiguration()) }
            let directoryURL = root.appendingPathComponent("directory.json", isDirectory: false)
            try manager.createDirectory(at: directoryURL, withIntermediateDirectories: false)
            let directory = ConfigurationStore(url: directoryURL)
            try expect(.unsafeLocation) { _ = try directory.load() }
            try expect(.unsafeLocation) { try directory.save(AppConfiguration()) }
            let fifoURL = root.appendingPathComponent("fifo.json")
            try require(mkfifo(fifoURL.path, mode_t(0o600)) == 0, "could not create test FIFO")
            let fifo = ConfigurationStore(url: fifoURL)
            try expect(.unsafeLocation) { _ = try fifo.load() }
            try expect(.unsafeLocation) { try fifo.save(AppConfiguration()) }
            let danglingURL = root.appendingPathComponent("dangling.json")
            let nowhere = root.appendingPathComponent("does-not-exist.json")
            try manager.createSymbolicLink(at: danglingURL, withDestinationURL: nowhere)
            let dangling = ConfigurationStore(url: danglingURL)
            try expect(.unsafeLocation) { _ = try dangling.load() }
            try expect(.unsafeLocation) { try dangling.save(AppConfiguration()) }
            try require(!manager.fileExists(atPath: nowhere.path), "dangling symlink treated as missing")
        }
    }

    static func rawAndEncodedSizeAndEntryBounds() throws {
        try withStore { store, _ in
            let original = fixture()
            try store.save(original)
            let bytes = try Data(contentsOf: store.url)
            let excessive = Data(repeating: 0x20, count: 2 * 1_024 * 1_024 + 1)
            try expect(.dataTooLarge) { _ = try ConfigurationStore.importConfiguration(from: excessive) }
            let rules = (0..<10_000).map { index in
                RoutingRule(name: "rule-\(index)", priority: index, match: RuleMatch(kind: .domain, value: "host\(index).example.com"))
            }
            let large = AppConfiguration(profiles: [NetworkProfile(name: "large", rules: rules)])
            let vault = MemoryVault()
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            try expect(.dataTooLarge) { _ = try repo.commit(large) }
            try require(vault.events.isEmpty && Data(contentsOf: store.url) == bytes, "oversized serialization touched vault/original")
            let tooMany = AppConfiguration(proxies: (0..<1_025).map { ProxyEndpoint(name: "proxy-\($0)", host: "proxy.example.com") })
            try expect(.tooManyEntries) { try store.save(tooMany) }
            try expect(.tooManyEntries) { _ = try ConfigurationStore.importConfiguration(from: JSONEncoder().encode(tooMany)) }
            for invalid in ["{}", "{\"schemaVersion\":true}", "{\"schemaVersion\":\"1\"}", "[]"] {
                try expect(.invalidData) { _ = try ConfigurationStore.importConfiguration(from: Data(invalid.utf8)) }
            }
        }
    }

    static func subscriptionURLLivesOnlyInVault() throws {
        try withStore { store, _ in
            let secretURL = "https://subscription.example.com/private?token=very-private-token"
            let source = SubscriptionSource(name: "source", displayHost: "subscription.example.com", urlReference: "fresh-subscription-ref")
            let config = AppConfiguration(subscriptions: [source])
            let vault = MemoryVault()
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            _ = try repo.commit(config, newSecrets: ["fresh-subscription-ref": secretURL])
            try require(vault.values["fresh-subscription-ref"] == secretURL, "subscription URL not stored in vault")
            let text = String(decoding: try Data(contentsOf: store.url), as: UTF8.self)
            try require(!text.contains("very-private-token") && !text.contains(secretURL), "plaintext subscription URL saved")
            var invalid = config
            invalid.subscriptions[0].urlReference = secretURL
            vault.events = []
            try expect { _ = try repo.commit(invalid) }
            invalid = config
            invalid.subscriptions[0].displayHost = secretURL
            try expect { _ = try repo.commit(invalid) }
            try require(vault.events.isEmpty, "plaintext URL metadata reached vault before validation")
        }
    }

    private static let primaryMarker = "PLANTED-HY2-PRIMARY-SECRET-7F8E"
    private static let obfsMarker = "PLANTED-HY2-OBFS-SECRET-3C9A"

    static func dualCredentialFixture() -> AppConfiguration {
        var config = fixture()
        config.proxies[0].kind = .hysteria2
        config.proxies[0].port = 443
        config.proxies[0].username = ""
        config.proxies[0].options = ProxyOptions(tls: true, serverName: "proxy.example.com", hysteria2Obfs: .salamander)
        config.proxies[0].obfsPasswordReference = "old-obfs-ref"
        return config
    }

    static func requireNoCredentialValues(_ data: Data) throws {
        let text = String(decoding: data, as: UTF8.self)
        try require(!text.contains(primaryMarker) && !text.contains(obfsMarker), "credential value leaked into public data")
    }

    static func schema2PrimaryOnlyRemainsCompatible() throws {
        try withStore { store, _ in
            let original = fixture()
            var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as! [String: Any]
            object["proxies"] = (object["proxies"] as! [[String: Any]]).map { value in
                value.filter { $0.key != "obfsPasswordReference" }
            }
            let bytes = try JSONSerialization.data(withJSONObject: object)
            try bytes.write(to: store.url)
            let loaded = try store.loadWithMetadata()!
            try require(!loaded.wasMigrated && loaded.configuration == original, "old schema 2 primary-only data changed")
            try require(loaded.configuration.proxies[0].obfsPasswordReference == nil, "missing secondary reference did not default to nil")
            try require(loaded.configuration.proxies[0].secretReferences == ["old-ref"], "primary-only reference collection changed")
            let vault = MemoryVault(["old-ref": primaryMarker])
            _ = try ConfigurationRepository(url: store.url, credentials: vault).commit(loaded.configuration)
            try require(vault.events.isEmpty && store.load() == original, "unchanged primary-only save accessed vault or changed configuration")
        }
    }

    static func dualCredentialRoundTripAndRedactedExport() throws {
        try withStore { store, _ in
            var config = dualCredentialFixture()
            config.subscriptions = [SubscriptionSource(name: "metadata", displayHost: "subscription.example.com", urlReference: "local-url-ref")]
            let vault = MemoryVault()
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            _ = try repo.commit(config, newSecrets: ["old-ref": primaryMarker, "old-obfs-ref": obfsMarker])
            try require(store.load() == config, "primary and secondary references did not round trip locally")
            try require(config.proxies[0].secretReferences == ["old-ref", "old-obfs-ref"], "secondary missing from endpoint reference set")
            try require(vault.values == ["old-ref": primaryMarker, "old-obfs-ref": obfsMarker], "dual credentials did not reach memory vault")
            try requireNoCredentialValues(Data(contentsOf: store.url))
            let exported = try ConfigurationStore.exportRedacted(config)
            let text = String(decoding: exported, as: UTF8.self)
            for token in ["username", "credentialReference", "obfsPasswordReference", "urlReference", "private-user", "old-ref", "old-obfs-ref", "local-url-ref"] {
                try require(!text.contains(token), "redacted dual-credential export contains private metadata")
            }
            try requireNoCredentialValues(exported)
            var expected = config
            expected.proxies[0].username = ""
            expected.proxies[0].credentialReference = nil
            expected.proxies[0].obfsPasswordReference = nil
            expected.subscriptions[0].urlReference = nil
            // Preserve salamander intent even though external import cannot activate it until
            // its private credential is deliberately reattached. Never silently disable obfs.
            try require(JSONDecoder().decode(AppConfiguration.self, from: exported) == expected, "dual-credential export changed non-secret metadata")
            vault.events = []
            try require(repo.load()?.configuration == config && vault.events.isEmpty, "dual-reference load accessed vault")
        }
    }

    static func externalSecondaryReferencesRejectedInEveryShape() throws {
        let base = try JSONSerialization.jsonObject(with: ConfigurationStore.exportRedacted(fixture())) as! [String: Any]
        // Empty strings, numbers, booleans and containers are also non-null references.
        let references: [Any] = ["foreign-obfs-ref", "", 0, false, [String: String](), [String]()]
        for reference in references {
            var proxyDocument = base
            var proxies = proxyDocument["proxies"] as! [[String: Any]]
            proxies[0]["obfsPasswordReference"] = reference
            proxyDocument["proxies"] = proxies
            try expect(.credentialReferencesNotAllowed) {
                _ = try ConfigurationStore.importConfiguration(from: JSONSerialization.data(withJSONObject: proxyDocument))
            }
            // Invalid schema and missing model fields prove unknown metadata is inspected first.
            let unknown: [String: Any] = ["schemaVersion": 99, "unknown": [["deeper": ["obfsPasswordReference": reference]]]]
            try expect(.credentialReferencesNotAllowed) {
                _ = try ConfigurationStore.importConfiguration(from: JSONSerialization.data(withJSONObject: unknown))
            }
        }
        var nullable = base
        var proxies = nullable["proxies"] as! [[String: Any]]
        proxies[0]["obfsPasswordReference"] = NSNull()
        nullable["proxies"] = proxies
        nullable["unknown"] = [["deeper": ["obfsPasswordReference": NSNull()]]]
        let accepted = try ConfigurationStore.importConfiguration(from: JSONSerialization.data(withJSONObject: nullable))
        try require(accepted.proxies[0].obfsPasswordReference == nil, "null secondary reference was not absent")
    }

    static func primaryAndSecondaryRotateIndependently() throws {
        for rotateSecondary in [false, true] {
            try withStore { store, _ in
                let original = dualCredentialFixture()
                try store.save(original)
                let vault = MemoryVault(["old-ref": primaryMarker, "old-obfs-ref": obfsMarker])
                let repo = ConfigurationRepository(url: store.url, credentials: vault)
                var next = original
                let removed = rotateSecondary ? "old-obfs-ref" : "old-ref"
                let preserved = rotateSecondary ? "old-ref" : "old-obfs-ref"
                let replacement = rotateSecondary ? "fresh-obfs-ref" : "fresh-primary-ref"
                let marker = rotateSecondary ? obfsMarker : primaryMarker
                if rotateSecondary { next.proxies[0].obfsPasswordReference = replacement }
                else { next.proxies[0].credentialReference = replacement }
                let committed = next
                vault.onRemove = { _ in try require(store.load() == committed, "credential removed before dual-reference configuration committed") }
                let result = try repo.commit(next, newSecrets: [replacement: marker], removedSecretRefs: [removed])
                try require(result.cleanupWarnings.isEmpty && store.load() == next, "independent credential rotation failed")
                try require(vault.values[removed] == nil && vault.values[replacement] == marker && vault.values[preserved] != nil, "rotation removed the other credential")
                try require(!vault.events.contains("remove:" + preserved) && !vault.events.contains("set:" + preserved), "rotation modified the preserved credential")
                try requireNoCredentialValues(Data(contentsOf: store.url))
            }
        }
    }

    static func secondaryValidationAndOverwriteProtection() throws {
        try withStore { store, _ in
            let original = dualCredentialFixture()
            try store.save(original)
            let originalBytes = try Data(contentsOf: store.url)
            let vault = MemoryVault(["old-ref": primaryMarker, "old-obfs-ref": obfsMarker, "foreign-obfs-ref": obfsMarker])
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            try expect(.invalidSecretChanges) { _ = try repo.commit(original, newSecrets: ["old-obfs-ref": primaryMarker]) }
            try expect(.invalidSecretChanges) { _ = try repo.commit(original, removedSecretRefs: ["old-obfs-ref"]) }
            for reference in ["", "  ", "bad\nreference", String(repeating: "x", count: 1_025), "https://secret.example/" + obfsMarker] {
                var invalid = original
                invalid.proxies[0].obfsPasswordReference = reference
                try expect(.invalidSecretChanges) { _ = try repo.commit(invalid) }
            }
            try require(vault.events.isEmpty && Data(contentsOf: store.url) == originalBytes, "invalid secondary reference reached vault or changed file")
            var collision = original
            collision.proxies[0].obfsPasswordReference = "foreign-obfs-ref"
            do {
                _ = try repo.commit(collision, newSecrets: ["foreign-obfs-ref": primaryMarker])
                throw Failure(description: "secondary overwrite unexpectedly succeeded")
            } catch let error as ConfigurationStoreError {
                try require(error == .secretReferenceAlreadyExists("foreign-obfs-ref"), "secondary collision has wrong error")
                try requireNoCredentialValues(Data(error.localizedDescription.utf8))
                try require(!error.localizedDescription.contains("foreign-obfs-ref"), "collision diagnostic exposed reference")
            }
            try require(vault.values["foreign-obfs-ref"] == obfsMarker && !vault.events.contains(where: { $0.hasPrefix("set:") || $0.hasPrefix("remove:") }), "secondary collision overwrote vault state")
        }
    }

    static func secondCredentialWriteFailureCompensatesOnlyNewPrimary() throws {
        try withStore { store, _ in
            let original = dualCredentialFixture()
            try store.save(original)
            let bytes = try Data(contentsOf: store.url)
            let oldValues = ["old-ref": primaryMarker, "old-obfs-ref": obfsMarker]
            let vault = MemoryVault(oldValues)
            vault.failSet = ["b-new-obfs"]
            var next = original
            next.proxies[0].credentialReference = "a-new-primary"
            next.proxies[0].obfsPasswordReference = "b-new-obfs"
            try expect {
                _ = try ConfigurationRepository(url: store.url, credentials: vault).commit(next, newSecrets: ["a-new-primary": primaryMarker, "b-new-obfs": obfsMarker], removedSecretRefs: ["old-ref", "old-obfs-ref"])
            }
            try require(vault.events.filter { $0.hasPrefix("set:") } == ["set:a-new-primary", "set:b-new-obfs"], "secondary write was not attempted after primary")
            try require(vault.events.filter { $0.hasPrefix("remove:") } == ["remove:a-new-primary"], "second-write compensation touched anything except new primary")
            try require(vault.values == oldValues && Data(contentsOf: store.url) == bytes, "second-write failure changed old credentials or configuration")
        }
    }

    static func dualCredentialFileFailureCompensatesBothNewWrites() throws {
        try withStore { store, root in
            let original = dualCredentialFixture()
            try store.save(original)
            let bytes = try Data(contentsOf: store.url)
            let moved = store.url.deletingLastPathComponent().appendingPathComponent("original-dual.json")
            let outside = root.appendingPathComponent("outside-dual.json")
            let sentinel = Data("outside dual credential sentinel".utf8)
            try sentinel.write(to: outside)
            let oldValues = ["old-ref": primaryMarker, "old-obfs-ref": obfsMarker]
            let vault = MemoryVault(oldValues)
            vault.onSet = { reference in
                if reference == "b-new-obfs" {
                    try FileManager.default.moveItem(at: store.url, to: moved)
                    try FileManager.default.createSymbolicLink(at: store.url, withDestinationURL: outside)
                }
            }
            var next = original
            next.proxies[0].credentialReference = "a-new-primary"
            next.proxies[0].obfsPasswordReference = "b-new-obfs"
            try expect(.unsafeLocation) {
                _ = try ConfigurationRepository(url: store.url, credentials: vault).commit(next, newSecrets: ["a-new-primary": primaryMarker, "b-new-obfs": obfsMarker], removedSecretRefs: ["old-ref", "old-obfs-ref"])
            }
            try require(vault.events.filter { $0.hasPrefix("remove:") } == ["remove:b-new-obfs", "remove:a-new-primary"], "file rollback did not compensate both new credentials in reverse order")
            try require(vault.values == oldValues && Data(contentsOf: moved) == bytes && Data(contentsOf: outside) == sentinel, "file rollback damaged old credentials or original/outside bytes")
            try FileManager.default.removeItem(at: store.url)
            try FileManager.default.moveItem(at: moved, to: store.url)
            try require(store.load() == original, "dual-reference original not recoverable")
        }
    }

    static func secondaryCleanupWarningJournalRetries() throws {
        try withStore { store, _ in
            let original = dualCredentialFixture()
            try store.save(original)
            let vault = MemoryVault(["old-ref": primaryMarker, "old-obfs-ref": obfsMarker])
            vault.failRemove = ["old-obfs-ref"]
            let repo = ConfigurationRepository(url: store.url, credentials: vault)
            var next = original
            next.proxies[0].obfsPasswordReference = "fresh-obfs-ref"
            let result = try repo.commit(next, newSecrets: ["fresh-obfs-ref": obfsMarker], removedSecretRefs: ["old-obfs-ref"])
            try require(!result.cleanupWarnings.isEmpty && store.load() == next, "secondary cleanup failure rolled back successful save")
            let journal = store.url.deletingLastPathComponent().appendingPathComponent(".configuration.json.pending-secret-cleanup.json")
            let journalBytes = try Data(contentsOf: journal)
            try require(permissions(journal) == 0o600 && permissions(journal.deletingLastPathComponent()) == 0o700, "secondary cleanup journal is not private")
            let object = try JSONSerialization.jsonObject(with: journalBytes) as! [String: Any]
            try require(object["references"] as? [String] == ["old-obfs-ref"], "secondary cleanup reference missing from journal")
            try requireNoCredentialValues(journalBytes)
            try requireNoCredentialValues(Data(result.cleanupWarnings.joined().utf8))
            try requireNoCredentialValues(Data(contentsOf: store.url))
            vault.failRemove = []
            vault.events = []
            let retry = try repo.commit(next)
            try require(retry.cleanupWarnings.isEmpty && vault.values["old-obfs-ref"] == nil && vault.values["old-ref"] == primaryMarker && vault.values["fresh-obfs-ref"] == obfsMarker, "secondary journal retry touched a live credential or failed cleanup")
            try require(vault.events == ["remove:old-obfs-ref"] && !FileManager.default.fileExists(atPath: journal.path), "secondary cleanup retry was not completed exactly once")
        }
    }

    static func pendingSecondaryCleanupProtectsLiveReferencesAcrossSlots() throws {
        for reintroduceAsPrimary in [false, true] {
            try withStore { store, _ in
                let original = dualCredentialFixture()
                try store.save(original)
                let vault = MemoryVault(["old-ref": primaryMarker, "old-obfs-ref": obfsMarker])
                vault.failRemove = ["old-obfs-ref"]
                let repo = ConfigurationRepository(url: store.url, credentials: vault)
                var next = original
                next.proxies[0].obfsPasswordReference = "fresh-obfs-ref"
                _ = try repo.commit(next, newSecrets: ["fresh-obfs-ref": obfsMarker], removedSecretRefs: ["old-obfs-ref"])
                if reintroduceAsPrimary { next.proxies[0].credentialReference = "old-obfs-ref" }
                else { next.proxies[0].obfsPasswordReference = "old-obfs-ref" }
                vault.failRemove = []
                vault.events = []
                let result = try repo.commit(next)
                try require(result.cleanupWarnings.isEmpty && store.load() == next, "reintroduced secondary reference failed save")
                try require(vault.values["old-obfs-ref"] == obfsMarker && vault.events.isEmpty, "pending cleanup removed a reference live in primary or secondary slot")
                let journal = store.url.deletingLastPathComponent().appendingPathComponent(".configuration.json.pending-secret-cleanup.json")
                try require(!FileManager.default.fileExists(atPath: journal.path), "protected live reference remained pending cleanup")
            }
        }
    }

    static func permissions(_ url: URL) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        return (attributes[.posixPermissions] as! NSNumber).intValue & 0o777
    }

    static var cases: [(String, () throws -> Void)] {
        [
            ("pure v1 migration and exact private backup", migrationIsPureAndBacksUpExactBytes),
            ("v2 round trip and redacted subscription import", v2RoundTripAndRedactedSubscriptionImport),
            ("external references rejected before model decoding", externalReferenceBoundaryBeforeModelDecoding),
            ("validation before vault access", invalidConfigurationNeverAccessesVault),
            ("fresh secret transaction and overwrite rejection", freshSecretCommitAndOverwriteRejection),
            ("partial secret failure compensation", partialSecretFailureCompensatesNewWritesOnly),
            ("file failure compensation and no-follow defense", fileFailureCompensatesNewWritesAndPreservesOriginal),
            ("cleanup warnings and private journal retry", cleanupFailureIsWarningAndJournalRetries),
            ("cleanup skips reintroduced live references", pendingCleanupNeverDeletesReintroducedReference),
            ("explicit corrupt recovery and future schema preservation", explicitCorruptRecoveryAndFutureSchemaProtection),
            ("condition count, nesting and incomplete-document bounds", conditionAndDepthLimits),
            ("unsafe recovery paths rejected before vault access", recoveryRefusesUnsafePathsWithoutVaultCalls),
            ("original filesystem/link defenses and private permissions", originalFilesystemDefensesAndPermissions),
            ("2 MB raw/encoded and entry limits", rawAndEncodedSizeAndEntryBounds),
            ("subscription URLs only in credential vault", subscriptionURLLivesOnlyInVault),
            ("old schema 2 primary-only credential compatibility", schema2PrimaryOnlyRemainsCompatible),
            ("dual credentials local round trip and fully redacted export", dualCredentialRoundTripAndRedactedExport),
            ("external secondary references rejected in proxies and unknown metadata", externalSecondaryReferencesRejectedInEveryShape),
            ("primary and secondary credentials rotate independently", primaryAndSecondaryRotateIndependently),
            ("secondary reference validation and overwrite protection", secondaryValidationAndOverwriteProtection),
            ("second credential write failure compensates only new primary", secondCredentialWriteFailureCompensatesOnlyNewPrimary),
            ("dual credential file failure compensates both new writes", dualCredentialFileFailureCompensatesBothNewWrites),
            ("secondary cleanup warning and private journal retry", secondaryCleanupWarningJournalRetries),
            ("pending secondary cleanup protects live references across slots", pendingSecondaryCleanupProtectsLiveReferencesAcrossSlots)
        ]
    }

    static func runAll() throws {
        for (name, check) in cases {
            do { try check() }
            catch { throw Failure(description: "\(name): \(error)") }
        }
    }
}

#if STORAGE_STANDALONE_CHECKS
@main
struct StorageStandaloneChecks {
    static func main() throws {
        for (name, check) in StorageRegressionChecks.cases {
            do { try check() }
            catch {
                FileHandle.standardError.write(Data("FAIL \(name): \(error)\n".utf8))
                exit(1)
            }
            print("PASS \(name)")
        }
        print("PASS \(StorageRegressionChecks.cases.count) storage regression groups (temporary files + memory vault only)")
    }
}
#endif
