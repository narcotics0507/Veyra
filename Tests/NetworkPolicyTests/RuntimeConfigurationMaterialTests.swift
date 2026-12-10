import Foundation
import XCTest
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
@testable import NetworkPolicy

private actor CountingCredentials: EngineCredentialProvider {
    private var references: [String] = []
    let result: String?
    let shouldThrow: Bool

    init(_ result: String?, shouldThrow: Bool = false) {
        self.result = result
        self.shouldThrow = shouldThrow
    }

    func password(for reference: String) async throws -> String? {
        references.append(reference)
        if shouldThrow { throw NSError(domain: "PRIVATE_PROVIDER_ERROR_" + reference, code: 1) }
        return result
    }

    func count() -> Int { references.count }
}

final class RuntimeConfigurationMaterialTests: XCTestCase {
    private func temporaryRoot() throws -> URL {
        guard let path = realpath(FileManager.default.temporaryDirectory.path, nil) else {
            throw RuntimePreparationError.unsafeLocation
        }
        defer { free(path) }
        let url = URL(fileURLWithPath: String(cString: path), isDirectory: true)
            .appendingPathComponent("NetworkPolicyTests-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }

    private func authenticatedProxy(name: String = "代理", reference: String? = "PRIVATE_REFERENCE") -> ProxyEndpoint {
        ProxyEndpoint(name: name, host: "proxy.example", username: "user\" : # \\ quote", credentialReference: reference)
    }

    private func permissions(_ url: URL) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        return (attributes[.posixPermissions] as! NSNumber).intValue & 0o777
    }

    func testSecretsStayOpaqueAndOnlyWriteIntoPrivateGeneration() async throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let runtime = root.appendingPathComponent("runtime", isDirectory: true)
        let password = "PRIVATE_PASSWORD\n\" : [a] # \\ \u{2028}end"
        let provider = CountingCredentials(password)
        let proxies = [authenticatedProxy(), authenticatedProxy(name: "第二个代理")]
        let profile = NetworkProfile(name: "运行", defaultAction: .proxy, defaultProxyID: proxies[0].id,
                                     rules: [RoutingRule(name: "第二个", priority: 1, match: .init(value: "example.com"), action: .proxy, proxyID: proxies[1].id)])
        let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: proxies,
                                                                        listeners: .isolated, credentialProvider: provider)
        let count = await provider.count()
        XCTAssertEqual(count, 1, "Shared references must only resolve once per preparation")
        XCTAssertEqual(Mirror(reflecting: material).children.count, 0)
        XCTAssertFalse(String(describing: material).contains("PRIVATE"))
        XCTAssertFalse(String(reflecting: material).contains("PRIVATE"))
        let prepared = try material.write(to: runtime)
        let directory = URL(fileURLWithPath: prepared.directoryPath, isDirectory: true)
        XCTAssertEqual(directory.deletingLastPathComponent().path, runtime.path)
        XCTAssertEqual(UUID(uuidString: directory.lastPathComponent), prepared.id)
        XCTAssertEqual(prepared.profileID, profile.id)
        XCTAssertEqual(prepared.listeners, .isolated)
        XCTAssertEqual(try permissions(runtime), 0o700)
        XCTAssertEqual(try permissions(directory), 0o700)
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        XCTAssertEqual(Set(files.map(\.lastPathComponent)), ["mihomo.yaml", "Corefile"])
        for file in files {
            XCTAssertEqual(file.deletingLastPathComponent().path, directory.path)
            XCTAssertEqual(try permissions(file), 0o600)
        }
        let yaml = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
        XCTAssertTrue(yaml.contains("password: " + PolicySyntax.yaml(password)))
        XCTAssertFalse(yaml.contains("PRIVATE_REFERENCE"))
        XCTAssertFalse(yaml.contains("PRIVATE_PASSWORD\n"), "Newlines must remain inside escaped YAML scalars")
        let serializedMetadata = String(decoding: try JSONEncoder().encode(prepared), as: UTF8.self)
        XCTAssertFalse(serializedMetadata.contains("PRIVATE"))
        let preview = try ConfigurationCompiler.compile(profile: profile, proxies: proxies, listeners: .isolated)
        XCTAssertFalse((preview.mihomo + preview.coreDNS + preview.warnings.joined()).contains("PRIVATE"))
        XCTAssertFalse(preview.mihomo.contains("password:"))
    }

    func testReadinessZoneIsLocalAuthoritativeAndGenerationSpecific() async throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let profile = NetworkProfile(name: "无上游", dnsPolicies: [])
        let first = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [], listeners: .isolated,
                                                                     credentialProvider: NoEngineCredentials()).write(to: root)
        let second = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [], listeners: .isolated,
                                                                      credentialProvider: NoEngineCredentials()).write(to: root)
        XCTAssertNotEqual(first.id, second.id)
        XCTAssertNotEqual(first.probeName, second.probeName)
        XCTAssertNotEqual(first.probeValue, second.probeValue)
        XCTAssertTrue(first.probeName.hasSuffix(".networkclient.invalid."))
        let corefile = try String(contentsOfFile: first.coreDNSConfigPath, encoding: .utf8)
        let yaml = try String(contentsOfFile: first.mihomoConfigPath, encoding: .utf8)
        let zone = try XCTUnwrap(corefile.components(separatedBy: "\n\n").first { $0.contains(first.probeName + ":25353") })
        XCTAssertTrue(zone.contains("bind 127.0.0.1"))
        XCTAssertTrue(zone.contains("template IN TXT"))
        XCTAssertTrue(zone.contains("answer \"{{ .Name }} 0 IN TXT \\\"" + first.probeValue + "\\\"\""))
        XCTAssertTrue(zone.contains("rcode REFUSED"))
        XCTAssertFalse(zone.contains("forward"))
        XCTAssertFalse(corefile.contains("forward ."))
        XCTAssertTrue(yaml.contains(PolicySyntax.yaml(String(first.probeName.dropLast())) + ": [\"127.0.0.1:25353\"]"))
        XCTAssertTrue(yaml.contains("listen: \"127.0.0.1:21053\""))
    }

    func testKnownGoodFilesAreNotOverwrittenOrCredentialsReread() async throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let provider = CountingCredentials("password")
        let proxy = authenticatedProxy()
        let material = try await ConfigurationCompiler.runtimeMaterial(profile: NetworkProfile(name: "冻结", defaultAction: .proxy, defaultProxyID: proxy.id),
            proxies: [proxy], listeners: .isolated, credentialProvider: provider)
        let prepared = try material.write(to: root)
        let original = try Data(contentsOf: URL(fileURLWithPath: prepared.mihomoConfigPath))
        XCTAssertThrowsError(try material.write(to: root))
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: prepared.mihomoConfigPath)), original)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path).count, 1)
        let count = await provider.count()
        XCTAssertEqual(count, 1)
    }

    func testMissingAuthenticationFailsWithoutFallingBackAnonymous() async throws {
        let noProvider = CountingCredentials(nil)
        var referenceOnly = authenticatedProxy()
        referenceOnly.username = ""
        for proxy in [authenticatedProxy(reference: nil), referenceOnly] {
            do {
                _ = try await ConfigurationCompiler.runtimeMaterial(profile: NetworkProfile(name: "认证", defaultAction: .proxy, defaultProxyID: proxy.id),
                    proxies: [proxy], listeners: .isolated, credentialProvider: noProvider)
                XCTFail("Incomplete authentication must fail")
            } catch { XCTAssertEqual(error as? RuntimePreparationError, .incompleteAuthentication) }
        }
        let count = await noProvider.count()
        XCTAssertEqual(count, 0)
        for provider in [CountingCredentials(nil), CountingCredentials(""), CountingCredentials(nil, shouldThrow: true)] {
            do {
                let proxy = authenticatedProxy()
                _ = try await ConfigurationCompiler.runtimeMaterial(profile: NetworkProfile(name: "认证", defaultAction: .proxy, defaultProxyID: proxy.id),
                    proxies: [proxy], listeners: .isolated, credentialProvider: provider)
                XCTFail("Missing or failed credentials must fail")
            } catch {
                XCTAssertEqual(error as? RuntimePreparationError, .credentialsUnavailable)
                XCTAssertFalse(String(reflecting: error).contains("PRIVATE"))
                XCTAssertFalse(error.localizedDescription.contains("PRIVATE"))
            }
        }
    }

    func testAnonymousProxyNeedsNoProviderAndInvalidPolicyNeverReadsSecrets() async throws {
        let provider = CountingCredentials("PRIVATE")
        _ = try await ConfigurationCompiler.runtimeMaterial(profile: NetworkProfile(name: "匿名"),
            proxies: [ProxyEndpoint(name: "匿名", host: "127.0.0.1")], listeners: .isolated, credentialProvider: provider)
        do {
            _ = try await ConfigurationCompiler.runtimeMaterial(profile: NetworkProfile(name: ""),
                proxies: [authenticatedProxy()], listeners: .isolated, credentialProvider: provider)
            XCTFail("Invalid policy must fail before reading credentials")
        } catch { XCTAssertEqual(error as? RuntimePreparationError, .invalidConfiguration) }
        let count = await provider.count()
        XCTAssertEqual(count, 0)
    }

    func testSymlinkRootAndAncestorAreRefusedWithoutWritingTarget() async throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let target = root.appendingPathComponent("target", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
        let link = root.appendingPathComponent("link", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        let material = try await ConfigurationCompiler.runtimeMaterial(profile: NetworkProfile(name: "安全路径"),
            proxies: [], listeners: .isolated, credentialProvider: NoEngineCredentials())
        for location in [link, link.appendingPathComponent("runtime", isDirectory: true)] {
            XCTAssertThrowsError(try material.write(to: location)) { error in
                XCTAssertEqual(error as? RuntimePreparationError, .unsafeLocation)
            }
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: target.path), [])
        let notDirectory = root.appendingPathComponent("file")
        try Data("not a directory".utf8).write(to: notDirectory)
        XCTAssertThrowsError(try material.write(to: notDirectory))
    }

    func testOversizedMaterialFailsBeforeCreatingPartialGeneration() throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let material = RuntimeConfigurationMaterial(id: UUID(), profileID: UUID(), listeners: .isolated,
            probeName: "readiness.invalid.", probeValue: "test", mihomo: String(repeating: "a", count: 4 * 1_024 * 1_024), coreDNS: "b")
        XCTAssertThrowsError(try material.write(to: root)) { error in
            XCTAssertEqual(error as? RuntimePreparationError, .invalidConfiguration)
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
    }

    func testCancelledWriteDoesNotLeavePartialGeneration() async throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let material = try await ConfigurationCompiler.runtimeMaterial(profile: NetworkProfile(name: "取消"),
            proxies: [], listeners: .isolated, credentialProvider: NoEngineCredentials())
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try material.write(to: root)
        }
        do {
            _ = try await task.value
            XCTFail("Cancelled material write must fail")
        } catch { XCTAssertTrue(error is CancellationError) }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
    }
}
