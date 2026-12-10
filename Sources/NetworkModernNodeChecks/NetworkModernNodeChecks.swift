import Foundation
import Darwin
import CryptoKit
import NetworkPolicy
import NetworkRuntime

@main
struct NetworkModernNodeChecks {
    @MainActor static func main() async {
        do {
            let package = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let build = package.appendingPathComponent(".build", isDirectory: true)
            let locations = try EngineLocations.discover(developmentBuildRoot: build)
            let suite = try ModernNodeSuite(engine: locations.mihomoURL, build: build)
            let successful = await suite.run()
            if !successful { exit(1) }
        } catch {
            print("FAIL isolated modern-node setup: \((error as? ModernCheckFailure)?.description ?? "private fixture setup failed")")
            exit(1)
        }
    }
}

private struct FixtureCredentials: EngineCredentialProvider {
    let values: [String: String]
    func password(for reference: String) async throws -> String? { values[reference] }
}

/// Different roles deliberately have different references AND different secret values.
/// A provider returning one password for every reference would invalidate Salamander QA.
private struct NodeCaseSecrets {
    let primaryRef = "fixture.auth." + UUID().uuidString.lowercased()
    let secondaryRef = "fixture.obfs." + UUID().uuidString.lowercased()
    let primary: String
    let secondary = "fixture-obfs-" + UUID().uuidString.lowercased()
    var provider: FixtureCredentials { .init(values: [primaryRef: primary, secondaryRef: secondary]) }
}

private enum NegativeCategory: String {
    case unknownCA = "CERTIFICATE-UNKNOWN-CA"
    case wrongHostname = "CERTIFICATE-HOSTNAME"
    case authentication = "AUTHENTICATION"
    case obfuscationTimeout = "OBFUSCATION-HANDSHAKE-TIMEOUT"
}

private struct ProtocolCase {
    let label: String
    let kind: ProxyKind
    var tls = false
    var cipher: String? = nil
    var transport: NodeTransport = .tcp
    var reality = false
    var salamander = false
    var modern: Bool { kind == .hysteria2 || kind == .anytls }
}

@MainActor
private final class ModernNodeSuite {
    private let engine: URL
    private let root: URL
    private var passed = 0
    private var failed = 0
    private var unverified = 0
    private var activeCase: String?
    private var caseResults: [String: (passed: Int, failed: Int, unverified: Int, nonce: Int)] = [:]
    private var children: [OwnedFixtureProcess] = []
    private var ca: URL!
    private var certificate: URL!
    private var privateKey: URL!
    private var origin: LocalNonceOrigin!
    private let tlsName = "fixture.veyra.invalid"

    init(engine: URL, build: URL) throws {
        self.engine = engine
        root = build.appendingPathComponent("modern-node-checks-" + UUID().uuidString, isDirectory: true)
        try OwnedFixtureProcess.privateDirectory(root)
    }

    func run() async -> Bool {
        print("SAFETY: isolated 127.0.0.1 listeners/origin only; no real nodes, system proxy/DNS/TUN changes, downloads, user configs, or Keychain changes.")
        print("TRUST: temporary CA is process-local only; typed proxy skip-cert-verify remains false.")
        do {
            let version = try launch(engine, ["-v"], directory: root, label: "version")
            guard try await version.waitForExit() == 0,
                  version.boundedLog().range(of: #"(?<![0-9.])1\.19\.34(?![0-9.])"#, options: .regularExpression) != nil else {
                throw ModernCheckFailure("The explicitly provisioned engine is not pinned Mihomo v1.19.34.")
            }
            pass("Pinned Mihomo v1.19.34 executable")
            origin = try LocalNonceOrigin()
            try await createCertificates()
            let cases: [ProtocolCase] = [
                .init(label: "HTTP", kind: .http),
                .init(label: "SS-AES128-GCM", kind: .shadowsocks, cipher: "aes-128-gcm"),
                .init(label: "SS-2022-AES128", kind: .shadowsocks, cipher: "2022-blake3-aes-128-gcm"),
                .init(label: "VMess-TCP", kind: .vmess),
                .init(label: "VLESS-TCP-local-plaintext", kind: .vless),
                .init(label: "HTTPS", kind: .https, tls: true),
                .init(label: "Trojan-TLS", kind: .trojan, tls: true),
                .init(label: "VMess-TLS", kind: .vmess, tls: true),
                .init(label: "VLESS-TLS", kind: .vless, tls: true),
                .init(label: "VMess-WS-TLS", kind: .vmess, tls: true, transport: .ws),
                .init(label: "VLESS-WS-TLS", kind: .vless, tls: true, transport: .ws),
                .init(label: "Trojan-WS-TLS", kind: .trojan, tls: true, transport: .ws),
                .init(label: "VMess-gRPC-TLS", kind: .vmess, tls: true, transport: .grpc),
                .init(label: "VLESS-gRPC-TLS", kind: .vless, tls: true, transport: .grpc),
                .init(label: "Trojan-gRPC-TLS", kind: .trojan, tls: true, transport: .grpc),
                .init(label: "VLESS-REALITY", kind: .vless, tls: true, reality: true),
                .init(label: "HY2-no-obfs", kind: .hysteria2, tls: true),
                .init(label: "HY2-Salamander", kind: .hysteria2, tls: true, salamander: true),
                .init(label: "AnyTLS", kind: .anytls, tls: true)
            ]
            for item in cases { await check(item) }
        } catch { fail((error as? ModernCheckFailure)?.description ?? "Isolated setup failed without exposing private engine output.") }
        var stopped = true
        for process in children.reversed() { if !(await process.stop()) { stopped = false } }
        if let origin, !(await origin.stop()) { stopped = false }
        if stopped {
            do { try FileManager.default.removeItem(at: root); pass("All explicitly owned processes stopped and private CA/key/config/log files removed") }
            catch { fail("Owned processes stopped, but private fixture cleanup failed.") }
        } else {
            fail("Owned fixture termination was not confirmed; private evidence was retained instead of claiming cleanup.")
        }
        for label in caseResults.keys.sorted() {
            let result = caseResults[label]!
            print("PROTOCOL \(label): \(result.passed) passed, \(result.failed) failed, \(result.unverified) unverified; actual nonce HTTP successes=\(result.nonce)")
        }
        print("RESULT \(passed) passed, \(failed) failed, \(unverified) unverified")
        print("COVERAGE: loopback TCP nonce HTTP only (HY2 carries TCP streams over QUIC/UDP with intrinsic h3); UDP payload/UoT forwarding unverified. No external providers, real subscriptions, system integration, or performance certification.")
        print("READY: \(failed == 0 && unverified == 0 ? "true" : "false") (this isolated TCP-payload fixture scope only)")
        return failed == 0 && unverified == 0
    }

    private func check(_ item: ProtocolCase) async {
        activeCase = item.label
        caseResults[item.label] = (0, 0, 0, 0)
        defer { activeCase = nil }
        let startIndex = children.count
        do {
            let directory = root.appendingPathComponent(item.label, isDirectory: true)
            try OwnedFixtureProcess.privateDirectory(directory)
            let ports = try unusedLocalPorts(count: 6)
            let serverPort = ports[0], tlsTargetPort = ports[4]
            let listeners = EngineListenSettings(mixedPort: ports[1], mihomoDNSPort: ports[2], coreDNSPort: ports[3], controllerPort: item.kind == .https || item.kind == .hysteria2 ? ports[5] : nil)
            let credential: String
            if item.kind == .vmess || item.kind == .vless { credential = UUID().uuidString.lowercased() }
            else if item.cipher?.hasPrefix("2022-") == true { credential = Data((0..<16).map { _ in UInt8.random(in: 0...255) }).base64EncodedString() }
            else { credential = "fixture-private-" + UUID().uuidString.lowercased() }
            let secrets = NodeCaseSecrets(primary: credential)
            guard secrets.primary != secrets.secondary,
                  try await secrets.provider.password(for: secrets.primaryRef) == secrets.primary,
                  try await secrets.provider.password(for: secrets.secondaryRef) == secrets.secondary,
                  try await secrets.provider.password(for: "fixture.unknown-reference") == nil else {
                throw ModernCheckFailure("\(item.label): private credential provider is not keyed by reference and role.")
            }
            let realityKey = Curve25519.KeyAgreement.PrivateKey()
            let shortID = "0123456789abcdef"
            let serverYAML = try serverConfiguration(item, port: serverPort, tlsTargetPort: tlsTargetPort, credential: credential, obfsSecret: secrets.secondary, realityKey: base64URL(realityKey.rawRepresentation), shortID: shortID)
            let serverConfig = directory.appendingPathComponent("server.yaml")
            try OwnedFixtureProcess.privateFile(Data(serverYAML.utf8), at: serverConfig)
            let serverValidation = try launch(engine, ["-t", "-d", directory.path, "-f", serverConfig.path], directory: directory, label: "server-validation")
            guard try await serverValidation.waitForExit() == 0 else {
                if item.modern {
                    markUnverified("\(item.label) INBOUND: pinned -t rejected the official local listener fields; no connectivity claim")
                    return
                }
                throw ModernCheckFailure("\(item.label): pinned -t rejected the local server fixture.")
            }
            let server = try launch(engine, ["-d", directory.path, "-f", serverConfig.path], directory: directory, label: "server")
            if item.kind == .hysteria2 {
                // Official v1.19.34 sing_hysteria2.New uses ListenPacket("udp").
                // Its post-bind log is startup evidence only; nonce HTTP below is the actual readiness proof.
                try await waitForQUICBind(serverPort, process: server)
            } else {
                try await waitForTCP(serverPort, process: server, label: item.label + " server")
            }

            var options = ProxyOptions(cipher: item.cipher, alterID: item.kind == .vmess ? 0 : nil, tls: item.tls, serverName: item.tls ? tlsName : nil, transport: item.transport, wsPath: item.transport == .ws ? "/typed-fixture" : nil, wsHost: item.transport == .ws ? tlsName : nil, grpcServiceName: item.transport == .grpc ? "typed-fixture" : nil, clientFingerprint: item.reality || item.kind == .anytls ? "chrome" : nil, realityPublicKey: item.reality ? base64URL(realityKey.publicKey.rawRepresentation) : nil, realityShortID: item.reality ? shortID : nil)
            if item.kind == .hysteria2 {
                options.hysteria2Obfs = item.salamander ? .salamander : nil
                // h3 is intrinsic to HY2, not a TLS-over-TCP transport selection.
                options.alpn = ["h3"]
                options.udp = true // Pinned adapter hardcodes UDP=true; explicit false must be rejected by policy.
                if item.salamander {
                    options.hysteria2Up = "100 Mbps"
                    options.hysteria2Down = "100 Mbps"
                    options.hysteria2Ports = String(serverPort) // Only this owned port; not a port-hopping coverage claim.
                    options.hysteria2HopInterval = "30"
                }
            }
            if item.kind == .anytls {
                options.udp = false
                options.anyTLSIdleSessionCheckInterval = 2
                options.anyTLSIdleSessionTimeout = 10
                options.anyTLSMinIdleSession = 0
                options.anyTLSDisableReuse = true
            }
            let proxy = ProxyEndpoint(name: item.label, kind: item.kind, host: "127.0.0.1", port: serverPort, username: [.http, .https].contains(item.kind) ? "fixture-user" : "", credentialReference: secrets.primaryRef, options: options, obfsPasswordReference: item.salamander ? secrets.secondaryRef : nil)
            let profile = NetworkProfile(name: "Local " + item.label, defaultAction: .proxy, defaultProxyID: proxy.id, defaultProxyTCPOnly: true)
            let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [proxy], listeners: listeners)
            if item.kind == .hysteria2 {
                var unsupported = proxy
                unsupported.options?.udp = false
                do {
                    _ = try ConfigurationCompiler.compile(profile: profile, proxies: [unsupported], listeners: listeners)
                    throw ModernCheckFailure("\(item.label): explicit udp:false was silently accepted despite the pinned core's intrinsic UDP support.")
                } catch CompilerError.validationFailed(let issues) {
                    guard issues.contains(where: { $0.severity == .error && $0.id.hasSuffix(".udp") }) else {
                        throw ModernCheckFailure("\(item.label): explicit udp:false was not rejected in the UDP policy category.")
                    }
                }
                pass("\(item.label) POLICY-NEGATIVE: udp:false explicitly rejected; never claimed as a working core option")
            }
            guard !preview.mihomo.contains(credential), !preview.mihomo.contains(secrets.secondary) else { throw ModernCheckFailure("\(item.label): preview exposed a fixture credential.") }
            let clientRoot = directory.appendingPathComponent("client", isDirectory: true)
            try OwnedFixtureProcess.privateDirectory(clientRoot)
            let generation = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: [proxy], listeners: listeners, runtimeRoot: clientRoot, credentialProvider: secrets.provider)
            let configURL = URL(fileURLWithPath: generation.mihomoConfigPath)
            let privateYAML = try String(contentsOf: configURL, encoding: .utf8)
            guard privateYAML.contains(credential), !item.salamander || privateYAML.contains(secrets.secondary) else {
                throw ModernCheckFailure("\(item.label): runtime did not independently resolve the required private credential roles.")
            }
            let baseYAML = try String(contentsOf: configURL, encoding: .utf8).replacingOccurrences(of: "log-level: \"silent\"", with: "log-level: \"warning\"") + "\nntp:\n  enable: false\n"
            guard !baseYAML.contains("skip-cert-verify: true"), !item.tls || baseYAML.contains("skip-cert-verify: false") else {
                throw ModernCheckFailure("\(item.label): typed generation weakened certificate verification.")
            }
            try OwnedFixtureProcess.privateFile(Data(baseYAML.utf8), at: configURL)
            let clientDirectory = URL(fileURLWithPath: generation.directoryPath, isDirectory: true)
            let validation = try launch(engine, ["-t", "-d", clientDirectory.path, "-f", configURL.path], directory: clientDirectory, label: "typed-validation")
            guard try await validation.waitForExit() == 0 else { throw ModernCheckFailure("\(item.label): pinned -t rejected the typed runtime configuration.") }
            pass("\(item.label) SYNTAX: actual pinned -t accepted typed private client + loopback inbound")

            if item.tls && !item.reality {
                let unknown = try launch(engine, ["-d", clientDirectory.path, "-f", configURL.path], directory: clientDirectory, label: "unknown-ca-client")
                try await waitForSOCKS(listeners.mixedPort, process: unknown, label: item.label)
                let before = origin.requestCount
                let received = (try? await nonceHTTPViaSOCKS(mixedPort: listeners.mixedPort, originPort: origin.port, nonce: origin.nonce, timeoutSeconds: item.modern ? 12 : 2)) ?? false
                try await Task.sleep(for: .milliseconds(60))
                let log = unknown.boundedLog().lowercased()
                let certificateError = log.contains("x509") && (log.contains("unknown authority") || log.contains("not trusted") || log.contains("untrusted"))
                guard !received, origin.requestCount == before, unknown.isRunning, certificateError else {
                    throw ModernCheckFailure("\(item.label): unknown-CA rejection was not proven by an actual certificate error.")
                }
                pass("\(item.label) CERTIFICATE-NEGATIVE: unknown fixture CA rejected, nonce origin untouched")
                guard await unknown.stop() else { throw ModernCheckFailure("\(item.label): unknown-CA client cleanup was not confirmed.") }
                if item.kind == .https {
                    let envOnly = try launch(engine, ["-d", clientDirectory.path, "-f", configURL.path], directory: clientDirectory, label: "env-ca-client", trustedCA: ca)
                    try await waitForSOCKS(listeners.mixedPort, process: envOnly, label: item.label)
                    let accepted = (try? await nonceHTTPViaSOCKS(mixedPort: listeners.mixedPort, originPort: origin.port, nonce: origin.nonce, timeoutSeconds: item.modern ? 12 : 2)) ?? false
                    print("INFO TLS SSL_CERT_FILE-only isolated trust: \(accepted ? "honored" : "not honored on this pinned macOS engine; official process-local CA used below")")
                    guard await envOnly.stop() else { throw ModernCheckFailure("HTTPS: env-only client cleanup was not confirmed.") }
                }
                // Exact upstream v1.19.34 RawTLS key, including upstream's spelling.
                // https://github.com/MetaCubeX/mihomo/blob/v1.19.34/config/config.go (RawTLS)
                // https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go (ca.AddCertificate)
                // This alters only the standalone fixture Process trust pool, not typed node fields or OS trust.
                let pem = try String(contentsOf: ca, encoding: .utf8)
                let trust = "\ntls:\n  custom-certifactes:\n    - |\n" + pem.split(separator: "\n").map { "      " + $0 }.joined(separator: "\n") + "\n"
                try OwnedFixtureProcess.privateFile(Data((baseYAML + trust).utf8), at: configURL)
            }

            if item.kind == .vless && item.tls && item.transport == .tcp && !item.reality {
                // Reproduce the historical wrong key under the SAME process-local CA.
                // -t accepts ignored keys, so require an actual hostname-verification
                // failure and an untouched nonce origin before testing the fixed config.
                let trustedYAML = try String(contentsOf: configURL, encoding: .utf8)
                let correctField = "    servername: \"\(tlsName)\"\n"
                guard trustedYAML.contains(correctField) else { throw ModernCheckFailure("VLESS-TLS: typed servername regression assertion failed.") }
                let legacyYAML = trustedYAML.replacingOccurrences(of: correctField, with: "    sni: \"\(tlsName)\"\n")
                let legacyConfig = clientDirectory.appendingPathComponent("legacy-wrong-sni.yaml")
                try OwnedFixtureProcess.privateFile(Data(legacyYAML.utf8), at: legacyConfig)
                let wrongName = try launch(engine, ["-d", clientDirectory.path, "-f", legacyConfig.path], directory: clientDirectory, label: "wrong-sni-client", trustedCA: ca)
                try await waitForSOCKS(listeners.mixedPort, process: wrongName, label: item.label)
                let before = origin.requestCount
                let received = (try? await nonceHTTPViaSOCKS(mixedPort: listeners.mixedPort, originPort: origin.port, nonce: origin.nonce, timeoutSeconds: item.modern ? 12 : 2)) ?? false
                try await Task.sleep(for: .milliseconds(60))
                let log = wrongName.boundedLog().lowercased()
                let hostnameError = log.contains("x509") && (log.contains("ip sans") || log.contains("cannot validate certificate") || log.contains("not valid for"))
                guard !received, origin.requestCount == before, wrongName.isRunning, hostnameError else {
                    throw ModernCheckFailure("VLESS-TLS: legacy sni key was not rejected by actual hostname verification.")
                }
                pass("VLESS-TLS SERVERNAME-NEGATIVE: legacy sni key fails hostname verification against DNS-only SAN over 127.0.0.1; nonce origin untouched")
                guard await wrongName.stop() else { throw ModernCheckFailure("VLESS-TLS: wrong-name client cleanup was not confirmed.") }
            }
            let client = try launch(engine, ["-d", clientDirectory.path, "-f", configURL.path], directory: clientDirectory, label: "positive-client", trustedCA: item.tls && !item.reality ? ca : nil)
            try await waitForSOCKS(listeners.mixedPort, process: client, label: item.label)
            if item.kind == .https || item.kind == .hysteria2 {
                // Pinned Http/HY2 constructors capture RootCAs while parsing, before ApplyConfig resets/adds CA.
                // A single local authenticated reload reparses the SAME typed configuration after CA bootstrap.
                try await reloadIsolatedTrust(generation: generation)
                print("INFO \(item.label) strict-TLS fixture: one authenticated loopback reload reparses typed adapter after process-local CA bootstrap")
            }
            let before = origin.requestCount
            let connected = (try? await nonceHTTPViaSOCKS(mixedPort: listeners.mixedPort, originPort: origin.port, nonce: origin.nonce, timeoutSeconds: item.modern ? 12 : 2)) ?? false
            guard connected, origin.requestCount == before + 1 else {
                if item.reality {
                    markUnverified("\(item.label) CONNECTIVITY: typed -t passed, but the self-signed local REALITY camouflage fixture did not deliver nonce HTTP; no connectivity claim")
                    for process in children[startIndex...].reversed() { _ = await process.stop() }
                    return
                }
                throw ModernCheckFailure("\(item.label): actual typed-proxy nonce HTTP did not traverse the controlled inbound; diagnostic categories=\(diagnosticSummary(client)).")
            }
            caseResults[item.label]?.nonce += 1
            pass("\(item.label) CONNECTIVITY: nonce HTTP traversed typed client -> pinned protocol inbound -> local origin\(item.tls && !item.reality ? "; strict TLS + process-local fixture CA" : "")\(item.kind == .hysteria2 ? "; TCP payload over QUIC/UDP, intrinsic h3" : "")")
            var routingClient = client
            if item.modern {
                // New clients and fresh typed generations prevent cached QUIC/AnyTLS sessions from hiding bad credentials.
                guard await client.stop() else { throw ModernCheckFailure("\(item.label): positive client cleanup was not confirmed.") }
                try await checkModernNegative(.wrongHostname, item: item, proxy: proxy, profile: profile, listeners: listeners, secrets: secrets, directory: directory, server: server)
                try await checkModernNegative(.authentication, item: item, proxy: proxy, profile: profile, listeners: listeners, secrets: secrets, directory: directory, server: server)
                if item.salamander {
                    try await checkModernNegative(.obfuscationTimeout, item: item, proxy: proxy, profile: profile, listeners: listeners, secrets: secrets, directory: directory, server: server)
                }
                // Keep a fresh known-good client for the stopped-server test; never use an already-broken negative config.
                let stoppedClient = try launch(engine, ["-d", clientDirectory.path, "-f", configURL.path], directory: clientDirectory, label: "stopped-server-client")
                try await waitForSOCKS(listeners.mixedPort, process: stoppedClient, label: item.label)
                if item.kind == .hysteria2 { try await reloadIsolatedTrust(generation: generation) }
                let controlBefore = origin.requestCount
                let restored = try await nonceHTTPViaSOCKS(mixedPort: listeners.mixedPort, originPort: origin.port, nonce: origin.nonce, timeoutSeconds: 12)
                guard restored, origin.requestCount == controlBefore + 1 else { throw ModernCheckFailure("\(item.label): same-server good-credential control did not recover after the one-field negatives.") }
                caseResults[item.label]?.nonce += 1
                pass("\(item.label) RECOVERY-CONTROL: original strict-TLS typed credentials deliver nonce after negative mutations")
                routingClient = stoppedClient
                if item.kind == .hysteria2 {
                    // Do not confuse closing an established QUIC session with a new dial to a stopped UDP server.
                    guard await stoppedClient.stop() else { throw ModernCheckFailure("\(item.label): recovery client cleanup was not confirmed.") }
                    let freshClient = try launch(engine, ["-d", clientDirectory.path, "-f", configURL.path], directory: clientDirectory, label: "fresh-no-fallback-client")
                    try await waitForSOCKS(listeners.mixedPort, process: freshClient, label: item.label)
                    try await reloadIsolatedTrust(generation: generation)
                    routingClient = freshClient
                }
            }
            guard await server.stop() else { throw ModernCheckFailure("\(item.label): server cleanup was not confirmed.") }
            let after = origin.requestCount
            let bypassed = (try? await nonceHTTPViaSOCKS(mixedPort: listeners.mixedPort, originPort: origin.port, nonce: origin.nonce, timeoutSeconds: item.modern ? 12 : 2)) ?? false
            guard !bypassed, origin.requestCount == after else { throw ModernCheckFailure("\(item.label): stopping the proxy inbound exposed an unexpected DIRECT fallback.") }
            if item.modern {
                let unavailable = await waitForDiagnostic(routingClient) { log in
                    !log.contains("x509") && (log.contains("connection refused") || log.contains("timeout") || log.contains("deadline exceeded"))
                }
                guard routingClient.isRunning, unavailable else { throw ModernCheckFailure("\(item.label): stopped-server failure was not classified as connection-refused/timeout; diagnostic categories=\(diagnosticSummary(routingClient)).") }
            }
            pass("\(item.label) ROUTING-NEGATIVE: stopped proxy cannot reach nonce origin; no DIRECT fallback\(item.modern ? "; category=connection-refused/timeout" : "")")
        } catch { fail((error as? ModernCheckFailure)?.description ?? "\(item.label): private fixture operation failed.") }
        for process in children[startIndex...].reversed() {
            if !(await process.stop()) { fail("\(item.label): explicitly owned process cleanup was not confirmed.") }
        }
    }

    private func checkModernNegative(_ category: NegativeCategory, item: ProtocolCase, proxy original: ProxyEndpoint, profile: NetworkProfile, listeners: EngineListenSettings, secrets: NodeCaseSecrets, directory: URL, server: OwnedFixtureProcess) async throws {
        var proxy = original
        var values = secrets.provider.values
        switch category {
        case .wrongHostname: proxy.options?.serverName = "wrong.fixture.veyra.invalid"
        case .authentication: values[secrets.primaryRef] = "wrong-auth-" + UUID().uuidString.lowercased()
        case .obfuscationTimeout: values[secrets.secondaryRef] = "wrong-obfs-" + UUID().uuidString.lowercased()
        case .unknownCA: break
        }
        let negativeRoot = directory.appendingPathComponent(category.rawValue, isDirectory: true)
        try OwnedFixtureProcess.privateDirectory(negativeRoot)
        let generation = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: [proxy], listeners: listeners, runtimeRoot: negativeRoot, credentialProvider: FixtureCredentials(values: values))
        let config = URL(fileURLWithPath: generation.mihomoConfigPath)
        var yaml = try String(contentsOf: config, encoding: .utf8).replacingOccurrences(of: "log-level: \"silent\"", with: "log-level: \"warning\"") + "\nntp:\n  enable: false\n"
        guard yaml.contains("skip-cert-verify: false"), yaml.contains(values[secrets.primaryRef]!),
              !item.salamander || yaml.contains(values[secrets.secondaryRef]!) else {
            throw ModernCheckFailure("\(item.label): typed negative did not materialize its independent credential roles with strict TLS.")
        }
        if category != .unknownCA { yaml += try isolatedTrustYAML() }
        try OwnedFixtureProcess.privateFile(Data(yaml.utf8), at: config)
        let clientDirectory = URL(fileURLWithPath: generation.directoryPath, isDirectory: true)
        let validation = try launch(engine, ["-t", "-d", clientDirectory.path, "-f", config.path], directory: clientDirectory, label: "negative-validation")
        guard try await validation.waitForExit() == 0 else { throw ModernCheckFailure("\(item.label): negative was an invalid configuration, not a protocol rejection.") }
        let client = try launch(engine, ["-d", clientDirectory.path, "-f", config.path], directory: clientDirectory, label: "negative-client")
        try await waitForSOCKS(listeners.mixedPort, process: client, label: item.label)
        if item.kind == .hysteria2 && category != .unknownCA { try await reloadIsolatedTrust(generation: generation) }
        let before = origin.requestCount
        let observation = try await nonceHTTPObservationViaSOCKS(mixedPort: listeners.mixedPort, originPort: origin.port, nonce: origin.nonce, timeoutSeconds: 12)
        let received = observation == .success
        let classified = await waitForDiagnostic(client) { log in
            switch category {
            case .unknownCA:
                return log.contains("x509") && (log.contains("unknown authority") || log.contains("not trusted") || log.contains("untrusted"))
            case .wrongHostname:
                return log.contains("x509") && (log.contains("not valid for") || log.contains("wanted to match") || log.contains("certificate is valid for"))
            case .authentication:
                guard !log.contains("x509"), !log.contains("timeout"), !log.contains("deadline exceeded") else { return false }
                if item.kind == .hysteria2 {
                    return log.contains("authentication") || log.contains("auth failed") || log.contains("status code: 404")
                }
                // v1.19.34 listener/anytls/server.go silently closes when SHA256(password) is absent.
                // Successful same-server strict-TLS nonce control ran immediately before this one-field mutation.
                // This core often has no warning for the silent auth close. Require observed peer EOF,
                // not a caught error, timeout, bad HTTP, or generic SOCKS refusal.
                return observation == .peerClosed && (log.isEmpty || !log.contains("error") || log.contains("eof") || log.contains("session closed") || log.contains("connection reset by peer"))
            case .obfuscationTimeout:
                return !log.contains("x509") && (log.contains("timeout") || log.contains("deadline exceeded"))
            }
        }
        guard !received, origin.requestCount == before, client.isRunning, server.isRunning, classified else {
            throw ModernCheckFailure("\(item.label): \(category.rawValue) rejection was not proven by its explicit diagnostic and untouched nonce origin; transport=\(observation.rawValue), diagnostic categories=\(diagnosticSummary(client)).")
        }
        pass("\(item.label) \(category.rawValue)-NEGATIVE: fresh typed client rejected; nonce origin untouched\(category == .authentication && item.kind == .anytls ? "; peer/session EOF differential against successful strict-TLS same-server control" : "")")
        guard await client.stop() else { throw ModernCheckFailure("\(item.label): negative client cleanup was not confirmed.") }
    }

    private func isolatedTrustYAML() throws -> String {
        let pem = try String(contentsOf: ca, encoding: .utf8)
        return "\ntls:\n  custom-certifactes:\n    - |\n" + pem.split(separator: "\n").map { "      " + $0 }.joined(separator: "\n") + "\n"
    }

    /// Fixed labels only: never print uncontrolled core logs, which can contain private material.
    private func diagnosticSummary(_ process: OwnedFixtureProcess) -> String {
        let log = process.boundedLog().lowercased()
        let known = ["x509", "unknown authority", "not valid for", "authentication", "auth failed", "404", "eof", "closed", "broken pipe", "reset by peer", "timeout", "deadline exceeded", "context canceled", "session", "stream", "connection refused", "handshake", "application error", "no recent network activity"]
        let labels = known.filter { log.contains($0) }
        return labels.isEmpty ? "none" : labels.joined(separator: ",")
    }

    private func waitForDiagnostic(_ process: OwnedFixtureProcess, matching predicate: (String) -> Bool) async -> Bool {
        let deadline = ContinuousClock.now + .seconds(7)
        while process.isRunning, ContinuousClock.now < deadline {
            if predicate(process.boundedLog().lowercased()) { return true }
            try? await Task.sleep(for: .milliseconds(40))
        }
        return predicate(process.boundedLog().lowercased())
    }

    private func serverConfiguration(_ item: ProtocolCase, port: Int, tlsTargetPort: Int, credential: String, obfsSecret: String, realityKey: String, shortID: String) throws -> String {
        let type = item.kind == .https ? "http" : item.kind == .shadowsocks ? "shadowsocks" : item.kind.rawValue
        var yaml = """
        mixed-port: 0
        port: 0
        socks-port: 0
        redir-port: 0
        tproxy-port: 0
        allow-lan: false
        bind-address: 127.0.0.1
        mode: rule
        log-level: \(item.modern ? "info" : "warning")
        find-process-mode: off
        ipv6: false
        geodata-mode: false
        geo-auto-update: false
        external-controller: ""
        external-controller-tls: ""
        external-controller-unix: ""
        external-ui: ""
        external-ui-url: ""
        profile:
          store-selected: false
          store-fake-ip: false
        tun:
          enable: false
          auto-route: false
          auto-redirect: false
        ntp:
          enable: false
        dns:
          enable: false
        sniffer:
          enable: false
        proxies: []
        proxy-providers: {}
        rule-providers: {}
        rules:
          - "AND,((IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,\(origin.port))),DIRECT"
          - "MATCH,REJECT"
        listeners:
          - name: protocol-fixture
            type: \(type)
            listen: 127.0.0.1
            port: \(port)
        """ + "\n"
        if item.modern {
            // Exact pinned source: listener/inbound/{hysteria2,anytls}.go Users map[string]string.
            // https://github.com/MetaCubeX/mihomo/tree/v1.19.34/listener/inbound
            yaml += "    users:\n      fixture-user: \(credential)\n"
            if item.kind == .hysteria2 {
                yaml += "    alpn: [h3]\n"
                if item.salamander { yaml += "    obfs: salamander\n    obfs-password: \(obfsSecret)\n" }
            }
        } else if item.kind == .shadowsocks {
            yaml += "    cipher: \(item.cipher!)\n    password: \(credential)\n    udp: false\n"
        } else if item.kind == .vmess || item.kind == .vless {
            yaml += "    users:\n      - username: fixture-user\n        uuid: \(credential)\n"
            if item.kind == .vmess { yaml += "        alterId: 0\n" }
            if item.kind == .vless && !item.tls { yaml += "    allow-insecure: true\n" } // Deliberately plaintext loopback server only.
        } else {
            yaml += "    users:\n      - username: fixture-user\n        password: \(credential)\n"
        }
        if item.transport == .ws { yaml += "    ws-path: /typed-fixture\n" }
        if item.transport == .grpc { yaml += "    grpc-service-name: typed-fixture\n" }
        if item.reality {
            yaml += "    reality-config:\n      dest: 127.0.0.1:\(tlsTargetPort)\n      proxy: DIRECT\n      server-names: [\(tlsName)]\n      private-key: \(realityKey)\n      short-id: [\"\(shortID)\"]\n"
            yaml += "  - name: reality-local-tls-target\n    type: http\n    listen: 127.0.0.1\n    port: \(tlsTargetPort)\n    users: []\n"
        }
        if item.tls {
            let cert = try String(contentsOf: certificate, encoding: .utf8)
            let key = try String(contentsOf: privateKey, encoding: .utf8)
            yaml += "    certificate: |\n" + cert.split(separator: "\n").map { "      " + $0 }.joined(separator: "\n") + "\n"
            yaml += "    private-key: |\n" + key.split(separator: "\n").map { "      " + $0 }.joined(separator: "\n") + "\n"
        }
        return yaml
    }

    private func createCertificates() async throws {
        let directory = root.appendingPathComponent("tls", isDirectory: true)
        try OwnedFixtureProcess.privateDirectory(directory)
        ca = directory.appendingPathComponent("ca.pem")
        certificate = directory.appendingPathComponent("server.pem")
        privateKey = directory.appendingPathComponent("server.key")
        let caKey = directory.appendingPathComponent("ca.key"), csr = directory.appendingPathComponent("server.csr")
        let caConfig = directory.appendingPathComponent("ca.cnf"), requestConfig = directory.appendingPathComponent("server.cnf"), extensions = directory.appendingPathComponent("server.ext")
        for file in [ca!, certificate!, privateKey!, caKey, csr] { try OwnedFixtureProcess.privateFile(Data(), at: file) }
        try OwnedFixtureProcess.privateFile(Data("[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Veyra Isolated Fixture CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n".utf8), at: caConfig)
        try OwnedFixtureProcess.privateFile(Data("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=\(tlsName)\n".utf8), at: requestConfig)
        // Connections still dial 127.0.0.1, so a missing/ignored server-name
        // override must fail certificate verification instead of matching an IP SAN.
        try OwnedFixtureProcess.privateFile(Data("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:\(tlsName)\n".utf8), at: extensions)
        let commands: [[String]] = [
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1", "-sha256", "-config", caConfig.path, "-keyout", caKey.path, "-out", ca.path],
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", requestConfig.path, "-keyout", privateKey.path, "-out", csr.path],
            ["x509", "-req", "-in", csr.path, "-CA", ca.path, "-CAkey", caKey.path, "-set_serial", "2", "-days", "1", "-sha256", "-extfile", extensions.path, "-out", certificate.path],
            ["verify", "-CAfile", ca.path, certificate.path]
        ]
        for (index, arguments) in commands.enumerated() {
            let process = try launch(URL(fileURLWithPath: "/usr/bin/openssl"), arguments, directory: directory, label: "certificate-\(index)")
            guard try await process.waitForExit() == 0 else { throw ModernCheckFailure("Installed OpenSSL could not create/verify the isolated fixture certificate.") }
        }
        let inspect = try launch(URL(fileURLWithPath: "/usr/bin/openssl"), ["x509", "-in", certificate.path, "-noout", "-text"], directory: directory, label: "certificate-san")
        guard try await inspect.waitForExit() == 0,
              inspect.boundedLog().contains("DNS:\(tlsName)"),
              !inspect.boundedLog().contains("IP Address:") else {
            throw ModernCheckFailure("The strict TLS fixture must have its explicit DNS SAN and no IP SAN.")
        }
        for file in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) {
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            guard (attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600 else { throw ModernCheckFailure("A temporary fixture certificate/key/log was not owner-only.") }
        }
        pass("Ephemeral CA + DNS-only SAN server certificate verified (no 127.0.0.1 IP SAN); all certificate/key/CSR/config/log files are 0600")
    }

    private func reloadIsolatedTrust(generation: PreparedGeneration) async throws {
        guard let path = generation.controlAccessPath, let port = generation.listeners.controllerPort,
              let access = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as? [String: Any],
              let secret = access["secret"] as? String else { throw ModernCheckFailure("Strict-TLS fixture private control metadata is unavailable.") }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        configuration.urlCache = nil; configuration.httpCookieStorage = nil; configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 3; configuration.timeoutIntervalForResource = 3
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let url = URL(string: "http://127.0.0.1:\(port)/configs")!
        var request = URLRequest(url: url, timeoutInterval: 3)
        request.httpMethod = "PUT"
        request.setValue("Bearer " + secret, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["path": generation.mihomoConfigPath])
        do {
            let (_, response) = try await session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 204 else { throw ModernCheckFailure("Strict-TLS isolated CA bootstrap reload was rejected.") }
        } catch { throw ModernCheckFailure("Strict-TLS isolated CA bootstrap reload failed without exposing control metadata.") }
    }

    private func launch(_ executable: URL, _ arguments: [String], directory: URL, label: String, trustedCA: URL? = nil) throws -> OwnedFixtureProcess {
        let process = try OwnedFixtureProcess(executable: executable, arguments: arguments, directory: directory, label: label, trustedCA: trustedCA)
        children.append(process)
        return process
    }
    private func waitForQUICBind(_ port: Int, process: OwnedFixtureProcess) async throws {
        let deadline = ContinuousClock.now + .seconds(4)
        while process.isRunning, ContinuousClock.now < deadline {
            if process.boundedLog().contains("Hysteria2[protocol-fixture] proxy listening at: 127.0.0.1:\(port)") { return }
            try await Task.sleep(for: .milliseconds(40))
        }
        throw ModernCheckFailure("HY2: explicitly owned QUIC/UDP server did not report its loopback bind; TCP readiness is not used.")
    }
    private func waitForTCP(_ port: Int, process: OwnedFixtureProcess, label: String) async throws {
        let deadline = ContinuousClock.now + .seconds(4)
        while process.isRunning, ContinuousClock.now < deadline {
            if (try? await EngineProbe.tcpReadiness(port: port, timeout: 0.15)) != nil { return }
            try await Task.sleep(for: .milliseconds(40))
        }
        throw ModernCheckFailure("\(label): owned loopback listener did not become ready.")
    }
    private func waitForSOCKS(_ port: Int, process: OwnedFixtureProcess, label: String) async throws {
        let deadline = ContinuousClock.now + .seconds(4)
        while process.isRunning, ContinuousClock.now < deadline {
            if (try? await EngineProbe.socksGreeting(port: port, timeout: 0.15)) != nil { return }
            try await Task.sleep(for: .milliseconds(40))
        }
        throw ModernCheckFailure("\(label): generated mixed listener did not become ready.")
    }
    private func pass(_ message: String) {
        passed += 1
        if let activeCase { caseResults[activeCase]?.passed += 1 }
        print("PASS " + message)
    }
    private func fail(_ message: String) {
        failed += 1
        if let activeCase { caseResults[activeCase]?.failed += 1 }
        print("FAIL " + message)
    }
    private func markUnverified(_ message: String) {
        unverified += 1
        if let activeCase { caseResults[activeCase]?.unverified += 1 }
        print("UNVERIFIED " + message)
    }
    private func base64URL(_ data: Data) -> String { data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
}
