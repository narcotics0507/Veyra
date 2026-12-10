import Foundation
import NetworkPolicy
import NetworkRuntime

/// Repeatable CLT-compatible regressions. All credentials are injected fixtures; no engine process,
/// socket, Keychain operation, existing configuration write, or system networking operation occurs.
@MainActor
enum RuntimeMaterialChecks {
    static func run() async -> (successCount: Int, failureCount: Int) {
        let runner = RuntimeMaterialCheckRunner()
        await runner.run()
        return (runner.successCount, runner.failureCount)
    }
}

private actor RuntimeMaterialFixtureCredentials: EngineCredentialProvider {
    private(set) var calls = 0
    let value: String?
    let shouldFail: Bool

    init(_ value: String?, shouldFail: Bool = false) {
        self.value = value
        self.shouldFail = shouldFail
    }

    func password(for reference: String) async throws -> String? {
        calls += 1
        if shouldFail { throw NSError(domain: "PRIVATE_PROVIDER_ERROR_" + reference, code: 99) }
        return value
    }
}

@MainActor
private final class RuntimeMaterialCheckRunner {
    private(set) var successCount = 0
    private(set) var failureCount = 0

    func run() async {
        do { try await cases() }
        catch {
            // Never echo arbitrary provider/configuration errors, even in the check executable.
            failureCount += 1
            print("FAIL Runtime material checks encountered an unexpected setup or I/O failure")
        }
    }

    private func check(_ name: String, _ assertion: @autoclosure () throws -> Bool) {
        do {
            guard try assertion() else {
                failureCount += 1
                print("FAIL " + name)
                return
            }
            successCount += 1
            print("PASS " + name)
        } catch {
            failureCount += 1
            print("FAIL " + name)
        }
    }

    private func rejectsCompiler(_ name: String, _ operation: () throws -> Void) {
        do {
            try operation()
            check(name, false)
        } catch is CompilerError {
            check(name, true)
        } catch {
            check(name, false)
        }
    }

    private func rejectsPreparation(_ name: String, expected: RuntimePreparationError? = nil,
                                    _ operation: () throws -> Void) {
        do {
            try operation()
            check(name, false)
        } catch let error as RuntimePreparationError {
            check(name, expected == nil || error == expected)
        } catch {
            check(name, false)
        }
    }

    private func cases() async throws {
        let manager = FileManager.default
        guard let canonicalPath = realpath(manager.temporaryDirectory.path, nil) else {
            throw RuntimePreparationError.unsafeLocation
        }
        defer { free(canonicalPath) }
        let root = URL(fileURLWithPath: String(cString: canonicalPath), isDirectory: true)
            .appendingPathComponent("NetworkMaterialChecks-" + UUID().uuidString, isDirectory: true)
        try manager.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? manager.removeItem(at: root) }

        let password = "PRIVATE_PASSWORD\n\" : [a] # \\ \u{2028}end"
        let provider = RuntimeMaterialFixtureCredentials(password)
        let proxies = [
            ProxyEndpoint(name: "one", host: "proxy.example", username: "user", credentialReference: "PRIVATE_REFERENCE"),
            ProxyEndpoint(name: "two", host: "proxy.example", username: "user2", credentialReference: "PRIVATE_REFERENCE")
        ]
        let profile = NetworkProfile(name: "Offline runtime material", defaultAction: .proxy, defaultProxyID: proxies[0].id,
                                     rules: [RoutingRule(name: "Second referenced proxy", priority: 10,
                                                         match: RuleMatch(kind: .domain, value: "second.example"),
                                                         action: .proxy, proxyID: proxies[1].id)])
        let preview = try ConfigurationCompiler.compile(profile: profile, proxies: proxies, listeners: .isolated)
        let previewText = preview.mihomo + preview.coreDNS + preview.warnings.joined()
        // Match whole numeric tokens, not an accidental digit sequence inside a proxy UUID.
        check("Injected listeners leave no preview ports",
              previewText.range(of: #"(?<![0-9A-Za-z])(?:17890|11053|15353)(?![0-9A-Za-z])"#,
                                options: .regularExpression) == nil)
        check("Injected root REFUSED uses selected CoreDNS port", preview.coreDNS.contains(".:25353"))
        check("Preview never contains runtime credentials", !previewText.contains("PRIVATE") && !previewText.contains("password:"))
        check("Original preview compilation API is preserved",
              try ConfigurationCompiler.compile(profile: profile, proxies: proxies)
                == ConfigurationCompiler.compile(profile: profile, proxies: proxies, listeners: .preview))

        for settings in [EngineListenSettings(mixedPort: 1023, mihomoDNSPort: 21053, coreDNSPort: 25353),
                         EngineListenSettings(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 21053),
                         EngineListenSettings(mixedPort: 65536, mihomoDNSPort: 21053, coreDNSPort: 25353)] {
            rejectsCompiler("Unsafe listener settings are rejected") { try settings.validate() }
        }
        let compatible = try ConfigurationCompiler.compile(profile: profile, proxies: proxies, listeners: .systemTunnel)
        check("Clash-compatible mixed, HTTP and SOCKS listeners are distinct and loopback-only",
              ["mixed-port: 7890", "port: 7892", "socks-port: 7891", "allow-lan: false", "bind-address: \"127.0.0.1\""]
                .allSatisfy { compatible.mihomo.split(separator: "\n").contains(Substring($0)) })
        var duplicate = EngineListenSettings.systemTunnel
        duplicate.socksPort = duplicate.mixedPort
        rejectsCompiler("Dedicated SOCKS cannot duplicate the mixed listener") { try duplicate.validate() }
        let selfProxy = ProxyEndpoint(name: "Own HTTP listener", kind: .http, host: "127.0.0.1", port: 7892)
        let loopProfile = NetworkProfile(name: "Listener cycle", defaultAction: .proxy, defaultProxyID: selfProxy.id)
        rejectsCompiler("Dedicated HTTP listeners are also protected against upstream loops") {
            _ = try ConfigurationCompiler.compile(profile: loopProfile, proxies: [selfProxy], listeners: .systemTunnel)
        }
        for port in [27890, 21053, 25353] {
            for host in ["127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"] {
                let dns = DNSPolicy(name: "Loop", domains: ["."], mode: .publicOnly, publicResolvers: ["\(host):\(port)"])
                rejectsCompiler("Injected listener cycle is rejected") {
                    _ = try ConfigurationCompiler.compile(profile: NetworkProfile(name: "Loop", dnsPolicies: [dns]),
                                                          proxies: [], listeners: .isolated)
                }
            }
        }

        let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: proxies,
            listeners: .isolated, credentialProvider: provider)
        let calls = await provider.calls
        check("Distinct credential reference is read exactly once", calls == 1)
        check("Opaque runtime material descriptions are redacted",
              !String(describing: material).contains("PRIVATE") && !String(reflecting: material).contains("PRIVATE"))
        check("Opaque runtime material reflection hides configuration", Mirror(reflecting: material).children.isEmpty)
        let runtime = root.appendingPathComponent("runtime", isDirectory: true)
        let prepared = try material.write(to: runtime)
        let directory = URL(fileURLWithPath: prepared.directoryPath, isDirectory: true)
        let files = try manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        func mode(_ url: URL) throws -> Int {
            (try manager.attributesOfItem(atPath: url.path)[.posixPermissions] as! NSNumber).intValue & 0o777
        }
        check("Generation is a UUID direct child of runtime root",
              directory.deletingLastPathComponent().path == runtime.path && UUID(uuidString: directory.lastPathComponent) == prepared.id)
        check("Runtime root and generation both use private0700", try mode(runtime) == 0o700 && mode(directory) == 0o700)
        check("Generation has only private0600 direct-child files",
              try files.count == 2 && files.allSatisfy { try mode($0) == 0o600 && $0.deletingLastPathComponent().path == directory.path })
        let yaml = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
        let corefile = try String(contentsOfFile: prepared.coreDNSConfigPath, encoding: .utf8)
        check("Runtime password uses quoted newline-escaped YAML",
              yaml.contains("password: \"PRIVATE_PASSWORD\\u000A\\\" : [a] # \\\\ \\u2028end\""))
        check("Runtime YAML never serializes credential references", !yaml.contains("PRIVATE_REFERENCE"))
        check("Both active shared-reference nodes render authentication",
              yaml.components(separatedBy: "    password: ").count == 3
                && proxies.allSatisfy { yaml.contains("proxy-" + $0.id.uuidString.lowercased()) })
        let metadata = String(decoding: try JSONEncoder().encode(prepared), as: UTF8.self)
        check("Generation metadata contains no secret configuration", !metadata.contains("PRIVATE") && !metadata.contains("password:"))
        let zone = corefile.components(separatedBy: "\n\n").first { $0.contains(prepared.probeName + ":25353") } ?? ""
        check("Readiness zone contains exact local TXT marker",
              zone.contains("answer \"{{ .Name }} 0 IN TXT \\\"" + prepared.probeValue + "\\\"\""))
        check("Authoritative readiness zone never forwards", !zone.contains("forward") && zone.contains("rcode REFUSED"))
        check("Mihomo readiness policy forwards only to local CoreDNS",
              yaml.contains("\"" + String(prepared.probeName.dropLast()) + "\": [\"127.0.0.1:25353\"]"))
        for required in ["geo-auto-update: false", "auto-redirect: false", "sniffer:\n  enable: false", "geoip: false",
                         "external-controller: \"\"", "proxy-providers: {}", "rule-providers: {}"] {
            check("Runtime explicitly disables unwanted engine feature", yaml.contains(required))
        }

        let original = try Data(contentsOf: URL(fileURLWithPath: prepared.mihomoConfigPath))
        rejectsPreparation("Existing frozen generation refuses overwrite") { _ = try material.write(to: runtime) }
        check("Known-good generation bytes are retained exactly",
              try Data(contentsOf: URL(fileURLWithPath: prepared.mihomoConfigPath)) == original)
        let next = try await RuntimeConfigurationBuilder.prepare(profile: NetworkProfile(name: "Offline direct generation"),
                                                                 proxies: [], listeners: .isolated,
                                                                 runtimeRoot: runtime, credentialProvider: NoEngineCredentials())
        check("Builder returns unique generation and readiness markers",
              next.id != prepared.id && next.probeName != prepared.probeName && next.probeValue != prepared.probeValue)

        let target = root.appendingPathComponent("target", isDirectory: true)
        try manager.createDirectory(at: target, withIntermediateDirectories: false)
        let link = root.appendingPathComponent("link", isDirectory: true)
        try manager.createSymbolicLink(at: link, withDestinationURL: target)
        for location in [link, link.appendingPathComponent("runtime", isDirectory: true)] {
            rejectsPreparation("Runtime symlink root or ancestor is refused", expected: .unsafeLocation) {
                _ = try material.write(to: location)
            }
        }
        check("Refused symlink target remains untouched", try manager.contentsOfDirectory(atPath: target.path).isEmpty)
        for endpoint in [ProxyEndpoint(name: "Missing reference", host: "proxy.example", username: "user"),
                         ProxyEndpoint(name: "Missing username", host: "proxy.example", credentialReference: "PRIVATE_REFERENCE")] {
            do {
                let authenticationProfile = NetworkProfile(name: "Active authentication rejection", defaultAction: .proxy,
                                                           defaultProxyID: endpoint.id)
                _ = try await ConfigurationCompiler.runtimeMaterial(profile: authenticationProfile, proxies: [endpoint], listeners: .isolated,
                                                                     credentialProvider: provider)
                check("Incomplete authentication never becomes anonymous", false)
            } catch let error as RuntimePreparationError {
                check("Incomplete authentication never becomes anonymous", error == .incompleteAuthentication)
            }
        }
        for badProvider in [RuntimeMaterialFixtureCredentials(nil), RuntimeMaterialFixtureCredentials(""),
                            RuntimeMaterialFixtureCredentials(nil, shouldFail: true)] {
            do {
                let authenticationProfile = NetworkProfile(name: "Active credential provider rejection", defaultAction: .proxy,
                                                           defaultProxyID: proxies[0].id)
                _ = try await ConfigurationCompiler.runtimeMaterial(profile: authenticationProfile, proxies: [proxies[0]], listeners: .isolated,
                                                                     credentialProvider: badProvider)
                check("Missing or throwing credential provider is sanitized", false)
            } catch let error as RuntimePreparationError {
                check("Missing or throwing credential provider is sanitized",
                      error == .credentialsUnavailable && !String(reflecting: error).contains("PRIVATE"))
            }
        }
        let unusedProvider = RuntimeMaterialFixtureCredentials(nil, shouldFail: true)
        let activeAnonymous = ProxyEndpoint(name: "Active anonymous proxy", host: "proxy.example")
        let unusedUnavailable = ProxyEndpoint(name: "Unused unavailable credential", kind: .vless,
                                              host: "unused.example", credentialReference: "UNUSED_PRIVATE_REFERENCE")
        let unusedIncomplete = ProxyEndpoint(name: "Unused incomplete authentication", host: "unused.example", username: "user")
        let activeOnlyProfile = NetworkProfile(name: "Active nodes only", defaultAction: .proxy, defaultProxyID: activeAnonymous.id,
                                              rules: [RoutingRule(name: "Disabled credential route", enabled: false, priority: 10,
                                                                  match: RuleMatch(kind: .domain, value: "unused.example"),
                                                                  action: .proxy, proxyID: unusedUnavailable.id)])
        let activeOnly = try await RuntimeConfigurationBuilder.prepare(
            profile: activeOnlyProfile, proxies: [activeAnonymous, unusedUnavailable, unusedIncomplete], listeners: .isolated,
            runtimeRoot: runtime, credentialProvider: unusedProvider)
        check("Unreferenced unavailable and incomplete credentials do not block the active profile", activeOnly.profileID == activeOnlyProfile.id)
        let unusedCalls = await unusedProvider.calls
        check("Unused and disabled-route credentials never query the provider", unusedCalls == 0)
        let activeOnlyYAML = try String(contentsOfFile: activeOnly.mihomoConfigPath, encoding: .utf8)
        check("Unreferenced credential nodes are absent from runtime configuration",
              activeOnlyYAML.contains("proxy-" + activeAnonymous.id.uuidString.lowercased())
                && !activeOnlyYAML.contains("proxy-" + unusedUnavailable.id.uuidString.lowercased())
                && !activeOnlyYAML.contains("proxy-" + unusedIncomplete.id.uuidString.lowercased())
                && !activeOnlyYAML.contains("UNUSED_PRIVATE_REFERENCE") && !activeOnlyYAML.contains("password:"))

        let beforeCancellation = try manager.contentsOfDirectory(atPath: runtime.path).sorted()
        let cancelled = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try material.write(to: runtime)
        }
        do {
            _ = try await cancelled.value
            check("Cancelled material write stops before file access", false)
        } catch is CancellationError {
            check("Cancelled material write stops before file access", true)
        }
        check("Cancelled write leaves no partial generation",
              try manager.contentsOfDirectory(atPath: runtime.path).sorted() == beforeCancellation)
    }
}
