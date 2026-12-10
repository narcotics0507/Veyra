import Foundation
import Darwin
import NetworkPolicy

@main
struct NetworkSystemPolicyChecks {
    struct CheckFailure: Error {}
    struct Credentials: EngineCredentialProvider {
        func password(for reference: String) async throws -> String? {
            reference == "fixture-reference" ? "synthetic-system-policy-secret" : nil
        }
    }

    static func main() async {
        do {
            let count = try await run()
            print("PASS \(count) system policy assertions; no sockets, engines, Keychain or system network changes; NOT enforcement proof")
        } catch {
            print("FAIL system policy assertion; no system networking was changed")
            exit(1)
        }
    }

    static func run() async throws -> Int {
        var count = 0
        func check(_ condition: Bool) throws {
            guard condition else { throw CheckFailure() }
            count += 1
        }
        func rejects(_ body: () throws -> Void) throws {
            do { try body() } catch { count += 1; return }
            throw CheckFailure()
        }

        let legacy = try JSONDecoder().decode(ProductPreferences.self, from: Data("{}".utf8))
        try check(legacy.systemAccess == .legacyLocal)
        try check(ProductPreferences().systemAccess == .legacyLocal)
        try check(SystemAccessSettings().mode == .systemTunnel)
        try SystemAccessSettings().validate()
        try rejects { try SystemAccessSettings(mode: .systemTunnel, protection: .disabled).validate() }
        try rejects { try SystemAccessSettings(mode: .localProxy).validate() }
        try rejects { try SystemAccessSettings(mtu: 1279).validate() }
        try rejects { try SystemAccessSettings(mtu: 1501).validate() }
        let encoded = try JSONEncoder().encode(ProductPreferences(systemAccess: .init()))
        let decoded = try JSONDecoder().decode(ProductPreferences.self, from: encoded)
        try check(decoded.systemAccess == .init())

        let tunnel = SystemTunConfiguration(interfaceName: "utun17", ipv6Address: "fdfe:dcba:9876::1/126")
        let binding = try SystemRuntimeBinding(tunnel: tunnel, physicalInterface: "en0")
        try rejects { _ = try SystemRuntimeBinding(tunnel: tunnel, physicalInterface: "utun3") }
        try rejects { _ = try SystemRuntimeBinding(tunnel: tunnel, physicalInterface: "en0\nsecret: nope") }
        try rejects { try SystemTunConfiguration(interfaceName: "utun17", fileDescriptor: 4).validate() }
        try rejects { try SystemTunConfiguration(interfaceName: "utun17\n", ipv4Address: "198.18.0.1/30").validate() }
        try rejects { _ = try SystemRuntimeBinding(tunnel: .init(interfaceName: "utun17", mtu: 9000), physicalInterface: "en0") }

        let endpoint = ProxyEndpoint(name: "Synthetic fixture", host: "203.0.113.7", port: 1080,
                                     username: "qa", credentialReference: "fixture-reference")
        let profile = NetworkProfile(name: "Synthetic system policy", defaultAction: .proxy,
                                     defaultProxyID: endpoint.id,
                                     dnsPolicies: [.init(name: "Public DNS", domains: ["."], mode: .publicOnly)])
        let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [endpoint])
        try check(preview.mihomo.contains("tun:\n  enable: false"))
        try check(!preview.mihomo.contains("synthetic-system-policy-secret"))
        try check(!preview.mihomo.contains(SystemRuntimeBinding.controllerSocketPath))
        let material = try await ConfigurationCompiler.runtimeMaterial(
            profile: profile, proxies: [endpoint], listeners: .isolated,
            credentialProvider: Credentials(), systemBinding: binding)
        try check(!String(reflecting: material).contains("synthetic-system-policy-secret"))

        let root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appendingPathComponent("VeyraSystemPolicyChecks-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let prepared = try material.write(to: root)
        let yaml = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
        try check(yaml.contains("tun:\n  enable: true"))
        try check(yaml.contains("  file-descriptor: 3"))
        try check(yaml.contains("  stack: gvisor"))
        try check(yaml.contains("interface-name: \"en0\""))
        try check(yaml.contains("  auto-route: false"))
        try check(yaml.contains("  auto-detect-interface: false"))
        try check(yaml.contains("  dns-mode: disabled"))
        try check(yaml.contains("\"any:53\""))
        try check(yaml.contains("\"tcp://any:53\""))
        try check(yaml.contains("external-controller: \"\""))
        try check(yaml.contains("external-controller-unix: \"" + SystemRuntimeBinding.controllerSocketPath + "\""))
        try check(!yaml.contains("external-controller: \"127.0.0.1:"))
        try check(prepared.controlAccessPath == nil)
        try check(yaml.contains("synthetic-system-policy-secret"))
        var info = stat()
        try check(lstat(prepared.mihomoConfigPath, &info) == 0 && info.st_mode & 0o777 == 0o600)
        let local = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [endpoint],
                                                                    listeners: .isolated, credentialProvider: Credentials())
        let localPrepared = try local.write(to: root)
        let localYAML = try String(contentsOfFile: localPrepared.mihomoConfigPath, encoding: .utf8)
        try check(localYAML.contains("tun:\n  enable: false"))
        try check(!localYAML.contains("file-descriptor:"))
        try check(!localYAML.contains(SystemRuntimeBinding.controllerSocketPath))
        do {
            _ = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: [endpoint],
                listeners: .init(mixedPort: 27890, mihomoDNSPort: 21053, coreDNSPort: 25353, controllerPort: 29090),
                credentialProvider: Credentials(), systemBinding: binding)
            throw CheckFailure()
        } catch RuntimePreparationError.invalidConfiguration { count += 1 }
        return count
    }
}
