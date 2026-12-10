import Foundation
import NetworkPolicy
import NetworkStorage
import XCTest

final class ConfigurationStoreTests: XCTestCase {
    private func temporaryDirectory() throws -> URL {
        // Foundation can normalize /private/var back to the /var symlink even after
        // resolvingSymlinksInPath(). realpath gives an actually symlink-free trusted root.
        let canonicalPath = try XCTUnwrap(realpath(FileManager.default.temporaryDirectory.path, nil))
        defer { free(canonicalPath) }
        let root = URL(fileURLWithPath: String(cString: canonicalPath), isDirectory: true)
            .appendingPathComponent("NetworkStorageTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return root
    }

    private func fixture() -> AppConfiguration {
        let proxy = ProxyEndpoint(name: "本地测试代理", host: "proxy.example.com", port: 1080,
                                  username: "private-user", credentialReference: "local-secret-identifier")
        let dns = DNSPolicy(name: "内部 DNS", domains: ["corp.example.com"],
                            internalResolvers: ["10.0.0.53"])
        let rule = RoutingRule(name: "内部域名", priority: 10,
                               match: RuleMatch(kind: .domainSuffix, value: "corp.example.com"),
                               action: .proxy, proxyID: proxy.id, dnsPolicyID: dns.id)
        let profile = NetworkProfile(name: "办公", context: .office, defaultAction: .direct,
                                     rules: [rule], dnsPolicies: [dns])
        let automation = AutomationRule(name: "办公网络", context: .office, profileID: profile.id)
        return AppConfiguration(proxies: [proxy], profiles: [profile], automations: [automation],
                                selectedProfileID: profile.id)
    }

    private func assertError<T>(_ expected: ConfigurationStoreError,
                                file: StaticString = #filePath, line: UInt = #line,
                                _ body: () throws -> T) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual(error as? ConfigurationStoreError, expected, file: file, line: line)
        }
    }

    func testVeyraStorageMigrationAndTransactionalCredentials() throws {
        try StorageRegressionChecks.runAll()
    }

    func testDefaultURLAndSendablePublicTypes() {
        let url = ConfigurationStore.defaultURL
        XCTAssertTrue(url.isFileURL)
        XCTAssertTrue(url.path.hasSuffix("/Application Support/NetworkClient/configuration.json"))
        func requireSendable<T: Sendable>(_ value: T) {}
        requireSendable(ConfigurationStore())
        requireSendable(KeychainCredentialStore()) // No Keychain operations are performed in tests.
    }

    func testMissingConfigurationReturnsNilWithoutCreatingDirectories() throws {
        let root = try temporaryDirectory()
        let url = root.appendingPathComponent("not-created/configuration.json")
        XCTAssertNil(try ConfigurationStore(url: url).load())
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.deletingLastPathComponent().path))
        XCTAssertNil(try ConfigurationStore(url: root.appendingPathComponent("missing.json")).load())
    }

    func testRoundTripPreservesLocalCredentialReferencesButContainsNoPasswordField() throws {
        let root = try temporaryDirectory()
        let store = ConfigurationStore(url: root.appendingPathComponent("private/configuration.json"))
        let configuration = fixture()
        try store.save(configuration)
        XCTAssertEqual(try store.load(), configuration)
        let data = try Data(contentsOf: store.url)
        let encoded = try XCTUnwrap(String(data: data, encoding: .utf8))
        XCTAssertTrue(encoded.contains("local-secret-identifier"))
        XCTAssertTrue(encoded.contains("private-user"))
        XCTAssertFalse(encoded.contains("\"password\""))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        XCTAssertEqual(data, try encoder.encode(configuration))
    }

    func testSaveReplacesAtomicallyAndLeavesNoTemporaryFiles() throws {
        let root = try temporaryDirectory()
        let store = ConfigurationStore(url: root.appendingPathComponent("private/configuration.json"))
        try store.save(fixture())
        let replacement = AppConfiguration()
        try store.save(replacement)
        XCTAssertEqual(try store.load(), replacement)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: store.url.deletingLastPathComponent().path),
                       ["configuration.json"])
    }

    func testCorruptConfigurationThrowsChineseLocalizedErrorAndIsNotReset() throws {
        let root = try temporaryDirectory()
        let url = root.appendingPathComponent("configuration.json")
        let bytes = Data("not valid JSON".utf8)
        try bytes.write(to: url)
        assertError(.invalidData) { try ConfigurationStore(url: url).load() }
        XCTAssertEqual(try Data(contentsOf: url), bytes)
        XCTAssertTrue(ConfigurationStoreError.invalidData.localizedDescription.contains("配置"))
        assertError(.invalidData) { try ConfigurationStore.importConfiguration(from: bytes) }
    }

    func testFutureSchemaIsRejectedBeforeDecodingFields() throws {
        let root = try temporaryDirectory()
        let url = root.appendingPathComponent("configuration.json")
        let bytes = Data("{\"schemaVersion\":99}".utf8)
        try bytes.write(to: url)
        assertError(.unsupportedSchemaVersion(99)) { try ConfigurationStore(url: url).load() }
        assertError(.unsupportedSchemaVersion(99)) { try ConfigurationStore.importConfiguration(from: bytes) }
        XCTAssertEqual(try Data(contentsOf: url), bytes)
    }

    func testSaveRejectsUnsupportedSchemaWithoutReplacingExistingFile() throws {
        let root = try temporaryDirectory()
        let store = ConfigurationStore(url: root.appendingPathComponent("configuration.json"))
        let original = fixture()
        try store.save(original)
        var invalid = original
        invalid.schemaVersion = 99
        assertError(.unsupportedSchemaVersion(99)) { try store.save(invalid) }
        assertError(.unsupportedSchemaVersion(99)) { try ConfigurationStore.exportRedacted(invalid) }
        XCTAssertEqual(try store.load(), original)
    }

    func testMissingOrWrongSchemaIsCorruption() {
        for text in ["{}", "{\"schemaVersion\":true}", "{\"schemaVersion\":\"1\"}", "[]"] {
            assertError(.invalidData) { try ConfigurationStore.importConfiguration(from: Data(text.utf8)) }
        }
    }

    func testValidationRejectsDanglingReferencesOnSaveLoadAndImport() throws {
        let root = try temporaryDirectory()
        let store = ConfigurationStore(url: root.appendingPathComponent("configuration.json"))
        let base = fixture()
        var variants: [AppConfiguration] = []
        var value = base
        value.selectedProfileID = UUID()
        variants.append(value)
        value = base
        value.profiles[0].defaultAction = .proxy
        value.profiles[0].defaultProxyID = UUID()
        variants.append(value)
        value = base
        value.profiles[0].rules[0].proxyID = UUID()
        variants.append(value)
        value = base
        value.profiles[0].rules[0].dnsPolicyID = UUID()
        variants.append(value)
        value = base
        value.automations[0].profileID = UUID()
        variants.append(value)
        for var invalid in variants {
            XCTAssertThrowsError(try store.save(invalid)) { error in
                guard case .invalidConfiguration(let messages) = error as? ConfigurationStoreError else {
                    return XCTFail("Expected policy validation failure, got \(error)")
                }
                XCTAssertFalse(messages.isEmpty)
            }
            invalid.proxies[0].credentialReference = nil
            let bytes = try JSONEncoder().encode(invalid)
            try bytes.write(to: store.url)
            XCTAssertThrowsError(try store.load())
            XCTAssertThrowsError(try ConfigurationStore.importConfiguration(from: bytes))
        }
    }

    func testRedactedExportOmitsCredentialsAndUsernameAndCanBeImported() throws {
        let configuration = fixture()
        let bytes = try ConfigurationStore.exportRedacted(configuration)
        let text = try XCTUnwrap(String(data: bytes, encoding: .utf8))
        XCTAssertFalse(text.contains("credentialReference"))
        XCTAssertFalse(text.contains("username"))
        XCTAssertFalse(text.contains("local-secret-identifier"))
        XCTAssertFalse(text.contains("private-user"))
        var expected = configuration
        expected.proxies[0].username = ""
        expected.proxies[0].credentialReference = nil
        XCTAssertEqual(try ConfigurationStore.importConfiguration(from: bytes), expected)
        XCTAssertEqual(configuration.proxies[0].username, "private-user")
        XCTAssertEqual(configuration.proxies[0].credentialReference, "local-secret-identifier")
        let object = try JSONSerialization.jsonObject(with: bytes)
        XCTAssertEqual(bytes, try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]))
    }

    func testImportRejectsExistingLocalOrForeignCredentialIdentifiers() throws {
        let bytes = try JSONEncoder().encode(fixture())
        assertError(.credentialReferencesNotAllowed) { try ConfigurationStore.importConfiguration(from: bytes) }
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: ConfigurationStore.exportRedacted(fixture())) as? [String: Any])
        // Even a reference hidden in unknown metadata must not bypass the import boundary.
        object["metadata"] = ["nested": [["credentialReference": "foreign-secret-id"]]]
        let nested = try JSONSerialization.data(withJSONObject: object)
        assertError(.credentialReferencesNotAllowed) { try ConfigurationStore.importConfiguration(from: nested) }
    }

    func testImportAcceptsNullCredentialReferenceButRejectsEmptyStringReference() throws {
        var configuration = fixture()
        configuration.proxies[0].credentialReference = nil
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(configuration)) as? [String: Any])
        var proxies = try XCTUnwrap(object["proxies"] as? [[String: Any]])
        proxies[0]["credentialReference"] = NSNull()
        object["proxies"] = proxies
        XCTAssertEqual(try ConfigurationStore.importConfiguration(from: JSONSerialization.data(withJSONObject: object)), configuration)
        proxies[0]["credentialReference"] = ""
        object["proxies"] = proxies
        assertError(.credentialReferencesNotAllowed) {
            try ConfigurationStore.importConfiguration(from: JSONSerialization.data(withJSONObject: object))
        }
    }

    func testImportAndLoadAreSizeBounded() throws {
        let bytes = Data(repeating: 0x20, count: 2 * 1_024 * 1_024 + 1)
        assertError(.dataTooLarge) { try ConfigurationStore.importConfiguration(from: bytes) }
        let root = try temporaryDirectory()
        let store = ConfigurationStore(url: root.appendingPathComponent("configuration.json"))
        try bytes.write(to: store.url)
        assertError(.dataTooLarge) { try store.load() }
    }

    func testSaveIsSizeBoundedAndDoesNotTouchExistingData() throws {
        let root = try temporaryDirectory()
        let store = ConfigurationStore(url: root.appendingPathComponent("configuration.json"))
        let original = fixture()
        try store.save(original)
        let rules = (0..<10_000).map { index in
            RoutingRule(name: "rule-\(index)", priority: index,
                        match: RuleMatch(kind: .domain, value: "host\(index).example.com"))
        }
        let oversized = AppConfiguration(profiles: [NetworkProfile(name: "large", rules: rules)])
        assertError(.dataTooLarge) { try store.save(oversized) }
        XCTAssertEqual(try store.load(), original)
    }

    func testSensibleCountLimit() throws {
        let root = try temporaryDirectory()
        let store = ConfigurationStore(url: root.appendingPathComponent("configuration.json"))
        let configuration = AppConfiguration(proxies: (0..<1_025).map {
            ProxyEndpoint(name: "proxy-\($0)", host: "proxy.example.com")
        })
        assertError(.tooManyEntries) { try store.save(configuration) }
        let bytes = try JSONEncoder().encode(configuration)
        assertError(.tooManyEntries) { try ConfigurationStore.importConfiguration(from: bytes) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.url.path))
    }

    func testPrivatePermissionsWithoutChangingAncestors() throws {
        let root = try temporaryDirectory()
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.path)
        let directory = root.appendingPathComponent("private", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o755])
        let store = ConfigurationStore(url: directory.appendingPathComponent("configuration.json"))
        // Normal saves must not auto-reset corruption; seed an actual valid document.
        try JSONEncoder().encode(AppConfiguration()).write(to: store.url)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: store.url.path)
        try store.save(fixture())
        func permissions(_ url: URL) throws -> Int {
            let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
            return try XCTUnwrap(attributes[.posixPermissions] as? NSNumber).intValue & 0o777
        }
        XCTAssertEqual(try permissions(root), 0o755)
        XCTAssertEqual(try permissions(directory), 0o700)
        XCTAssertEqual(try permissions(store.url), 0o600)
    }

    func testRefusesSymlinkTargetWithoutReadingOrChangingOutsideFile() throws {
        let root = try temporaryDirectory()
        let outside = root.appendingPathComponent("outside.json")
        let bytes = try JSONEncoder().encode(fixture())
        try bytes.write(to: outside)
        let directory = root.appendingPathComponent("private", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let url = directory.appendingPathComponent("configuration.json")
        try FileManager.default.createSymbolicLink(at: url, withDestinationURL: outside)
        let store = ConfigurationStore(url: url)
        assertError(.unsafeLocation) { try store.load() }
        assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
        XCTAssertEqual(try Data(contentsOf: outside), bytes)
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: url.path), outside.path)
    }

    func testRefusesDanglingSymlinkTargetInsteadOfTreatingItAsMissing() throws {
        let root = try temporaryDirectory()
        let url = root.appendingPathComponent("configuration.json")
        let outside = root.appendingPathComponent("does-not-exist.json")
        try FileManager.default.createSymbolicLink(at: url, withDestinationURL: outside)
        let store = ConfigurationStore(url: url)
        assertError(.unsafeLocation) { try store.load() }
        assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: outside.path))
    }

    func testRefusesSymlinkDirectoryAndSymlinkAncestor() throws {
        let root = try temporaryDirectory()
        let outside = root.appendingPathComponent("outside", isDirectory: true)
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o755])
        let link = root.appendingPathComponent("linked", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: outside)
        for path in ["configuration.json", "nested/configuration.json"] {
            let store = ConfigurationStore(url: link.appendingPathComponent(path))
            assertError(.unsafeLocation) { try store.load() }
            assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: outside.path), [])
        let attributes = try FileManager.default.attributesOfItem(atPath: outside.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o755)
    }

    func testRefusesDirectoryAsConfigurationFile() throws {
        let root = try temporaryDirectory()
        let url = root.appendingPathComponent("configuration.json", isDirectory: false)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        let store = ConfigurationStore(url: url)
        assertError(.unsafeLocation) { try store.load() }
        assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
    }

    func testRefusesHardLinkedConfigurationFile() throws {
        let root = try temporaryDirectory()
        let outside = root.appendingPathComponent("outside.json")
        let bytes = try JSONEncoder().encode(fixture())
        try bytes.write(to: outside)
        let url = root.appendingPathComponent("configuration.json")
        try FileManager.default.linkItem(at: outside, to: url)
        let store = ConfigurationStore(url: url)
        assertError(.unsafeLocation) { try store.load() }
        assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
        XCTAssertEqual(try Data(contentsOf: outside), bytes)
    }

    func testRefusesPathTraversalInsteadOfNormalizingAwayAnUnsafeDirectory() throws {
        let root = try temporaryDirectory()
        let url = URL(fileURLWithPath: root.path + "/linked/../configuration.json", isDirectory: false)
        let store = ConfigurationStore(url: url)
        assertError(.unsafeLocation) { try store.load() }
        assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("configuration.json").path))
    }

    func testRefusesFIFOWithoutBlocking() throws {
        let root = try temporaryDirectory()
        let url = root.appendingPathComponent("configuration.json")
        XCTAssertEqual(mkfifo(url.path, mode_t(0o600)), 0)
        let store = ConfigurationStore(url: url)
        assertError(.unsafeLocation) { try store.load() }
        assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
    }

    func testNewIntermediateDirectoriesArePrivate() throws {
        let root = try temporaryDirectory()
        let directory = root.appendingPathComponent("new-parent/new-store", isDirectory: true)
        let store = ConfigurationStore(url: directory.appendingPathComponent("configuration.json"))
        try store.save(AppConfiguration())
        for url in [directory.deletingLastPathComponent(), directory] {
            let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
            XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        }
    }

    func testRefusesNonFileURL() throws {
        let store = ConfigurationStore(url: try XCTUnwrap(URL(string: "https://example.invalid/configuration.json")))
        assertError(.unsafeLocation) { try store.load() }
        assertError(.unsafeLocation) { try store.save(AppConfiguration()) }
    }
}
