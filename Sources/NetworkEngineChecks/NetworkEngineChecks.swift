import Foundation
import Darwin
import NetworkPolicy
import NetworkRuntime
import NetworkStorage

private struct MemoryCredentials: EngineCredentialProvider {
    let reference: String
    let secret: String
    func password(for reference: String) async throws -> String? { reference == self.reference ? secret : nil }
}

@MainActor
private final class CheckSuite {
    private(set) var passed = 0
    private(set) var failed = 0
    private(set) var skipped: [String] = []

    func check(_ name: String, _ condition: @autoclosure () -> Bool) {
        if condition() { passed += 1; print("PASS \(name)") }
        else { failed += 1; print("FAIL \(name)") }
    }
    func test(_ name: String, _ body: () throws -> Void) {
        do { try body(); passed += 1; print("PASS \(name)") }
        catch { failed += 1; print("FAIL \(name): \(error)") }
    }
    func failure(_ name: String, _ error: any Error) {
        failed += 1; print("FAIL \(name): \(error)")
    }
    func skip(_ detail: String) { skipped.append(detail); print("UNVERIFIED \(detail)") }
    func summary() {
        print("RESULT \(passed) passed, \(failed) failed, \(skipped.count) unverified")
        for item in skipped { print("UNVERIFIED \(item)") }
    }
}

private func require(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
    guard try condition() else { throw CheckFailure(message) }
}

private func privateRoot(_ label: String) throws -> URL {
    // Foundation may canonicalize /private/var back to /var; POSIX realpath preserves the
    // physical spelling required by the runtime's component-by-component O_NOFOLLOW walk.
    guard let physical = realpath(FileManager.default.temporaryDirectory.path, nil) else {
        throw CheckFailure("Unable to resolve private temporary directory")
    }
    defer { free(physical) }
    let base = URL(fileURLWithPath: String(cString: physical), isDirectory: true)
    let root = base.appendingPathComponent("NetworkEngineChecks-\(label)-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    return root
}

private func listeners(excluding fixturePorts: Set<Int>) throws -> EngineListenSettings {
    var taken = fixturePorts
    let mixed = try freeEnginePort(excluding: taken); taken.insert(mixed)
    let mihomo = try freeEnginePort(excluding: taken); taken.insert(mihomo)
    let core = try freeEnginePort(excluding: taken)
    return EngineListenSettings(mixedPort: mixed, mihomoDNSPort: mihomo, coreDNSPort: core)
}

/// Explicit bundle selection never falls back to development binaries and never writes
/// inside the app. Host working directories and every generated file remain private roots.
private func appEngineLocations(arguments: [String]) throws -> EngineLocations? {
    let selections = arguments.indices.filter { arguments[$0] == "--app" }
    guard !selections.isEmpty else { return nil }
    guard selections.count == 1, let index = selections.first,
          arguments.indices.contains(index + 1), arguments[index + 1].hasPrefix("/") else {
        throw CheckFailure("Usage: NetworkEngineChecks [--app /absolute/Veyra.app] [--project-root /absolute/project]")
    }
    let app = URL(fileURLWithPath: arguments[index + 1], isDirectory: true).standardizedFileURL
    var directory: ObjCBool = false
    guard app.pathExtension.lowercased() == "app",
          FileManager.default.fileExists(atPath: app.path, isDirectory: &directory), directory.boolValue else {
        throw CheckFailure("--app must name an existing absolute .app directory")
    }
    let helpers = app.appendingPathComponent("Contents/Helpers", isDirectory: true)
    let locations = EngineLocations(hostURL: helpers.appendingPathComponent("NetworkEngineHost"),
                                    mihomoURL: helpers.appendingPathComponent("mihomo"),
                                    coreDNSURL: helpers.appendingPathComponent("coredns"))
    for helper in [locations.hostURL, locations.mihomoURL, locations.coreDNSURL] {
        guard FileManager.default.isExecutableFile(atPath: helper.path),
              (try? helper.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else {
            throw CheckFailure("--app is missing an executable helper: \(helper.lastPathComponent)")
        }
    }
    print("ENGINE SOURCE packaged-app \(app.path) (read-only; no development fallback)")
    return locations
}

private func exitRepetitionCount(arguments: [String]) throws -> Int {
    let selections = arguments.indices.filter { arguments[$0] == "--exit-repetitions" }
    guard !selections.isEmpty else { return 5 }
    guard selections.count == 1, let index = selections.first,
          arguments.indices.contains(index + 1), let count = Int(arguments[index + 1]), (1...20).contains(count) else {
        throw CheckFailure("--exit-repetitions requires an integer from 1 through 20")
    }
    return count
}

private func processExists(_ pid: Int32?) -> Bool {
    guard let pid, pid > 1 else { return false }
    return Darwin.kill(pid, 0) == 0 || errno == EPERM
}

private func waitForExit(_ pids: [Int32?], seconds: Double = 6) async -> Bool {
    for _ in 0..<Int(seconds * 20) {
        if !pids.contains(where: processExists) { return true }
        try? await Task.sleep(for: .milliseconds(50))
    }
    return !pids.contains(where: processExists)
}

@main
struct NetworkEngineChecks {
    @MainActor static func main() async {
        let suite = CheckSuite()
        do { try await run(suite) }
        catch {
            suite.failure("integration setup/execution", error)
            suite.skip("Suite aborted before all scheduled DNS/routing/lifecycle/EOF checks completed")
        }
        suite.summary()
        Darwin.exit(suite.failed == 0 && suite.skipped.isEmpty ? 0 : 1)
    }

    @MainActor private static func run(_ suite: CheckSuite) async throws {
        let arguments = CommandLine.arguments
        let exitRepetitions = try exitRepetitionCount(arguments: arguments)
        let packagedLocations = try appEngineLocations(arguments: arguments)
        let nonce = UUID().uuidString.lowercased()
        let primary = try DNSFixture(modes: [
            "high.ttl.test": .answer(ttl: 600), "low.ttl.test": .answer(ttl: 0),
            "terminalnx.test": .nxdomain, "terminalsf.test": .servfail,
            "fallback.test": .discard, "internalonly.test": .discard
        ])
        defer { primary.stop() }
        let secondary = try DNSFixture(defaultMode: .answer(ttl: 45))
        defer { secondary.stop() }
        let httpObservations = HTTPObservations()
        let origin = try makeHTTPFixture(nonce: nonce, observations: httpObservations)
        defer { origin.stop() }
        let secret = "only-in-memory-" + UUID().uuidString + "-quoted:\"\\"
        let credentialReference = "engine-check-" + UUID().uuidString
        let socksObservations = SOCKSObservations()
        let upstream = try makeSOCKSFixture(originPort: origin.port, allowedDomain: "proxy.route.test", username: "fixture-user", password: secret, observations: socksObservations)
        defer { upstream.stop() }
        let fixturePorts: Set<Int> = [primary.port, secondary.port, origin.port, upstream.port]
        let selected = try listeners(excluding: fixturePorts)
        print("LOOPBACK PORTS mixed=\(selected.mixedPort) mihomoDNS=\(selected.mihomoDNSPort) coreDNS=\(selected.coreDNSPort) primaryDNS=\(primary.port) secondaryDNS=\(secondary.port) HTTP=\(origin.port) upstreamSOCKS=\(upstream.port)")
        print("SAFETY all listeners/resolvers 127.0.0.1; no system proxy, Keychain, administrator access, or external nodes")

        // Verify the harness itself over both transports before involving either engine.
        suite.test("fixture UDP DNS gives unique configured answer") {
            let result = try dnsQuery(port: primary.port, name: "selfcheck.high.ttl.test")
            try require(result.rcode == 0 && result.answerTTLs == [600] && result.ipv4Answers == ["127.0.0.1"], "Unexpected UDP fixture answer")
        }
        suite.test("fixture TCP DNS frames are valid") {
            let result = try dnsQuery(port: primary.port, name: "selfcheck.low.ttl.test", tcp: true)
            try require(result.answerTTLs == [0], "Unexpected TCP fixture answer")
        }

        let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
        let project: URL
        if let index = arguments.firstIndex(of: "--project-root"), arguments.indices.contains(index + 1) {
            project = URL(fileURLWithPath: arguments[index + 1], isDirectory: true).resolvingSymlinksInPath()
        } else if FileManager.default.fileExists(atPath: cwd.appendingPathComponent("Package.swift").path) {
            project = cwd.resolvingSymlinksInPath()
        } else {
            project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().resolvingSymlinksInPath()
        }
        let locations: EngineLocations
        if let packagedLocations {
            locations = packagedLocations
        } else {
            do {
                locations = try EngineLocations.discover(developmentBuildRoot: project.appendingPathComponent(".build", isDirectory: true))
                print("ENGINE SOURCE default discovery (development path retained)")
            } catch {
                suite.skip("pinned engine/host discovery unavailable: \(error)")
                return
            }
        }
        print("DISCOVERED host=\(locations.hostURL.path) mihomo=\(locations.mihomoURL.path) coredns=\(locations.coreDNSURL.path)")
        let root = try privateRoot("managed")
        print("PRIVATE RUNTIME ROOT \(root.path)")
        defer { try? FileManager.default.removeItem(at: root) }
        let ownedCleanup = OwnedProcessCleanup(locations: locations, root: root)
        defer { suite.check("private root leaves no verified-owned host or engines", ownedCleanup.cleanup()) }
        let provider = MemoryCredentials(reference: credentialReference, secret: secret)
        let proxy = ProxyEndpoint(name: "authenticated-loopback-fixture", host: "127.0.0.1", port: upstream.port, username: "fixture-user", credentialReference: credentialReference)
        let primaryResolver = "127.0.0.1:\(primary.port)"
        let secondaryResolver = "127.0.0.1:\(secondary.port)"
        func policy(_ zone: String, _ mode: DNSMode = .internalFirst, minimum: Int = 10, maximum: Int = 60) -> DNSPolicy {
            DNSPolicy(name: zone, domains: [zone], mode: mode, internalResolvers: [primaryResolver], publicResolvers: [secondaryResolver], minimumTTL: minimum, maximumTTL: maximum)
        }
        let profile = NetworkProfile(name: "real-loopback-checks", rules: [
            RoutingRule(name: "DIRECT fixture", priority: 10, match: RuleMatch(kind: .domain, value: "direct.route.test", transport: .tcp), action: .direct),
            RoutingRule(name: "PROXY authenticated fixture", priority: 20, match: RuleMatch(kind: .domain, value: "proxy.route.test", transport: .tcp), action: .proxy, proxyID: proxy.id),
            RoutingRule(name: "BLOCK fixture", priority: 30, match: RuleMatch(kind: .domain, value: "blocked.route.test", transport: .tcp), action: .block),
            RoutingRule(name: "Wildcard BLOCK fixture", priority: 40,
                        match: RuleMatch(kind: .domainWildcard, value: "*.wildcard.route.test"), action: .block),
            RoutingRule(name: "Single character BLOCK fixture", priority: 50,
                        match: RuleMatch(kind: .domainWildcard, value: "api?.pattern.route.test"), action: .block)
        ], dnsPolicies: [
            policy(".", .internalOnly), policy("high.ttl.test"), policy("low.ttl.test"),
            policy("terminalnx.test"), policy("terminalsf.test"), policy("fallback.test"),
            policy("internalonly.test", .internalOnly), policy("publiconly.test", .publicOnly)
        ])
        let configuration = try ConfigurationCompiler.compile(profile: profile, proxies: [proxy])
        if packagedLocations != nil {
            try await checkMihomoRules(suite, profile: profile, proxy: proxy, locations: locations, provider: provider,
                                       origin: origin.port, excluding: fixturePorts.union(selected.proxyPorts), observations: socksObservations)
        }
        suite.check("preview contains neither password nor credential reference", !(configuration.mihomo + configuration.coreDNS).contains(secret) && !(configuration.mihomo + configuration.coreDNS).contains(credentialReference))
        do {
            _ = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: [proxy], listeners: selected, runtimeRoot: root, credentialProvider: NoEngineCredentials())
            suite.check("missing credential provider fails closed", false)
        } catch let error as RuntimePreparationError {
            suite.check("missing credential provider category", error == .credentialsUnavailable)
            suite.check("missing credential error is redacted", !String(describing: error).contains(secret) && !error.localizedDescription.contains(credentialReference))
        } catch { suite.failure("missing credential provider wrong error category", error) }
        let prepared = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: [proxy], listeners: selected, runtimeRoot: root, credentialProvider: provider)
        let ipc = try JSONEncoder().encode(EngineHostRequest(operation: "apply", generation: prepared))
        suite.check("IPC parameters contain no password/reference", !String(decoding: ipc, as: UTF8.self).contains(secret) && !String(decoding: ipc, as: UTF8.self).contains(credentialReference))
        let attributes = try FileManager.default.attributesOfItem(atPath: prepared.mihomoConfigPath)
        suite.check("private runtime config is owner-only", (attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600)
        let material = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
        suite.check("runtime uses chosen loopback listener ports", material.contains("127.0.0.1:\(selected.mihomoDNSPort)") && material.contains("127.0.0.1:\(selected.coreDNSPort)"))
        // This preflight-only generation was never handed to the host; remove our own secret
        // material now so later stop/EOF assertions measure only host-managed generations.
        try FileManager.default.removeItem(atPath: prepared.directoryPath)

        let driver = ManagedEngineDriver(locations: locations, runtimeRoot: root, credentialProvider: provider, listeners: selected)
        do {
            try await driver.apply(profile: profile, proxies: [proxy], configuration: configuration)
            try await driver.healthCheck()
            let status = await driver.status()
            ownedCleanup.capture(status: status)
            suite.check("managed engines become running", status.state == .running && status.profileID == profile.id)
            suite.check("managed engine PIDs are owned and alive", processExists(status.mihomoPID) && processExists(status.coreDNSPID) && status.mihomoPID != status.coreDNSPID)
            if ownedCleanup.verifiedIdentityCount != 3 {
                for pid in [status.mihomoPID, status.coreDNSPID].compactMap({ $0 }) {
                    print("OWNERSHIP DIAGNOSTIC pid=\(pid) \(ownedCleanup.diagnostic(pid: pid))")
                    if let parent = ownedProcessParentPID(pid) { print("OWNERSHIP DIAGNOSTIC pid=\(parent) \(ownedCleanup.diagnostic(pid: parent))") }
                }
                throw CheckFailure("Emergency cleanup verified \(ownedCleanup.verifiedIdentityCount)/3 required process identities")
            }
            suite.check("emergency cleanup verifies owned host and both engine identities", true)
            print("VERSIONS \(status.versions.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " | "))")
            suite.check("actual pinned Mihomo version", status.versions.values.contains { $0.contains("1.19.34") })
            suite.check("actual pinned CoreDNS version", status.versions.values.contains { $0.contains("1.15.0") })
            suite.check("status/log messages redact password/reference", !String(describing: status).contains(secret) && !String(describing: status).contains(credentialReference))

            runDNSChecks(suite, selected: selected, primary: primary, secondary: secondary, nonce: nonce)
            runRoutingChecks(suite, selected: selected, origin: origin, nonce: nonce, http: httpObservations, socks: socksObservations)
            try await runLifecycleChecks(suite, driver: driver, profile: profile, proxies: [proxy], configuration: configuration, locations: locations, provider: provider, fixturePorts: fixturePorts, selected: selected, originPort: origin.port, nonce: nonce, exitRepetitions: exitRepetitions, ownedCleanup: ownedCleanup)
            let beforeStop = await driver.status()
            try await driver.stop()
            let stopped = await driver.status()
            suite.check("explicit stop reports stopped", stopped.state == .stopped && stopped.mihomoPID == nil && stopped.coreDNSPID == nil)
            let gone = await waitForExit([beforeStop.mihomoPID, beforeStop.coreDNSPID])
            suite.check("explicit stop reaps only owned engine PIDs", gone)
            suite.test("stopped listener ports can be rebound") { try EngineProbe.preflight(listeners: selected) }
            suite.test("stop removes all managed credential-bearing generation files") {
                try require(FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty, "Managed generation files remain after stop")
            }
            try await runHostProtocolChecks(suite, profile: profile, proxies: [proxy], locations: locations, provider: provider, secret: secret, credentialReference: credentialReference, excluding: fixturePorts.union([selected.mixedPort, selected.mihomoDNSPort, selected.coreDNSPort]))
            await runNoResolveChecks(suite, locations: locations, excluding: fixturePorts)
        } catch {
            try? await driver.stop()
            throw error
        }
    }

    @MainActor private static func runNoResolveChecks(_ suite: CheckSuite, locations: EngineLocations, excluding: Set<Int>) async {
        // Each cell has a fresh host process, generation/cache directory, DNS fixture,
        // origin and synthetic hostname. No flow can inherit a previous cell's DNS cache.
        for conjunction in [false, true] {
            for flag: Bool? in [nil, true, false] {
                let label = "\(conjunction ? "AND-IP-port-TCP" : "IP-only") noResolve=\(flag.map(String.init) ?? "nil-legacy")"
                do { try await runNoResolveCase(suite, locations: locations, excluding: excluding, flag: flag, conjunction: conjunction, label: label) }
                catch { suite.failure("real pinned DNS behavior \(label)", error) }
            }
        }
    }

    @MainActor private static func runNoResolveCase(_ suite: CheckSuite, locations: EngineLocations, excluding: Set<Int>, flag: Bool?, conjunction: Bool, label: String) async throws {
        let nonce = UUID().uuidString.lowercased()
        let domain = "flow-\(nonce).noresolve.test"
        let dns = try DNSFixture(modes: [domain: .answer(ttl: 1)], defaultMode: .nxdomain)
        defer { dns.stop() }
        let http = HTTPObservations()
        let origin = try makeHTTPFixture(nonce: nonce, observations: http)
        defer { origin.stop() }
        let ports = try listeners(excluding: excluding.union([dns.port, origin.port]))
        let root = try privateRoot("noresolve")
        defer {
            do { try FileManager.default.removeItem(at: root) }
            catch { suite.failure("noResolve private root removal \(label)", error) }
        }
        let cleanup = OwnedProcessCleanup(locations: locations, root: root)
        defer { suite.check("noResolve leaves no verified-owned host/engines \(label)", cleanup.cleanup()) }
        let ipRule = RoutingRule(name: "IP rejects before domain", priority: 10,
                                 match: RuleMatch(kind: .ipCIDR, value: "127.0.0.1/32",
                                                  destinationPort: conjunction ? origin.port : nil,
                                                  transport: conjunction ? .tcp : .any, noResolve: flag), action: .block)
        let domainRule = RoutingRule(name: "Only fresh domain may connect", priority: 20,
                                     match: RuleMatch(kind: .domain, value: domain), action: .direct)
        let profile = NetworkProfile(name: "no-resolve-" + nonce, defaultAction: .block, rules: [ipRule, domainRule],
                                     dnsPolicies: [DNSPolicy(name: "loopback fixture only", domains: ["."], mode: .internalOnly,
                                                             internalResolvers: ["127.0.0.1:\(dns.port)"], publicResolvers: [], minimumTTL: 1, maximumTTL: 1)])
        let preview = try ConfigurationCompiler.compile(profile: profile, proxies: [])
        let prepared = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: [], listeners: ports,
                                                                      runtimeRoot: root, credentialProvider: NoEngineCredentials())
        let material = try String(contentsOfFile: prepared.mihomoConfigPath, encoding: .utf8)
        let corefile = try String(contentsOfFile: prepared.coreDNSConfigPath, encoding: .utf8)
        let noResolve = flag ?? true
        let expectedIP: String
        if conjunction {
            expectedIP = "AND,((IP-CIDR,127.0.0.1/32\(noResolve ? ",no-resolve" : "")),(DST-PORT,\(origin.port)),(NETWORK,TCP)),REJECT"
        } else {
            expectedIP = "IP-CIDR,127.0.0.1/32,REJECT\(noResolve ? ",no-resolve" : "")"
        }
        let expectedRules = [expectedIP, "DOMAIN,\(domain),DIRECT", "MATCH,REJECT"]
        func rules(in yaml: String) throws -> [String] {
            let sections = yaml.components(separatedBy: "\nrules:\n")
            guard sections.count == 2 else { throw CheckFailure("Missing or repeated rules section") }
            return try sections[1].split(separator: "\n").map { line in
                guard line.hasPrefix("  - ") else { throw CheckFailure("Unexpected compiled rule line") }
                return try JSONDecoder().decode(String.self, from: Data(line.dropFirst(4).utf8))
            }
        }
        try require(rules(in: material) == expectedRules && rules(in: preview.mihomo) == expectedRules,
                    "Runtime/preview flag placement, order or fail-closed tail differs from expected rules")
        suite.check("noResolve exact runtime+preview compiled rule including AND placement \(label)", true)
        for role in ["default-nameserver", "nameserver", "proxy-server-nameserver", "direct-nameserver"] {
            try require(material.contains("  \(role):\n    - \"127.0.0.1:\(ports.coreDNSPort)\"\n"), "DNS role \(role) is not loopback CoreDNS")
        }
        try require(corefile.contains("forward . dns://127.0.0.1:\(dns.port) {") && !corefile.contains("tls://"),
                    "CoreDNS upstream differs from local fixture")
        suite.check("noResolve all DNS roles stay loopback; authoritative readiness retained \(label)", true)
        let simulated = PolicyMatcher.evaluate(request: RequestContext(domain: domain, port: origin.port, transport: .tcp), profile: profile)
        try require(simulated.ruleID == domainRule.id && simulated.action == .direct && dns.snapshot().isEmpty,
                    "Pure matcher must not resolve context.domain even when noResolve=false")
        suite.check("noResolve pure matcher remains non-resolving domain-only simulation \(label)", true)

        let host = try HostFixture(locations: locations, root: root)
        defer { suite.check("noResolve host fixture EOF/identity cleanup \(label)", host.cleanup()) }
        let running = try host.request(EngineHostRequest(operation: "apply", generation: prepared))
        cleanup.capture(status: running.status)
        try require(running.error == nil && running.status.state == .running, "Isolated host apply failed: \(String(describing: running.error))")
        try require(running.status.versions.values.contains { $0.contains("1.19.34") }
                    && running.status.versions.values.contains { $0.contains("1.15.0") }
                    && cleanup.verifiedIdentityCount == 3, "Missing pinned versions or three verified process identities")
        suite.check("noResolve actual pinned engines running with owned private process/cache root \(label)", true)
        try require(dns.snapshot().isEmpty && http.contactTimes().isEmpty, "Readiness polluted fixture DNS/origin counts")
        suite.check("noResolve fresh DNS nonce/cache has zero pre-flow queries or origin contacts \(label)", true)
        print("NORESOLVE CASE \(label) nonce=\(domain) root=\(root.path) host=\(host.pid) mihomo=\(running.status.mihomoPID ?? -1) coreDNS=\(running.status.coreDNSPID ?? -1) DNS=127.0.0.1:\(dns.port) origin=127.0.0.1:\(origin.port) rule=\(expectedIP)")

        let path = "noresolve-" + nonce
        let flow = try observedSOCKSHTTP(port: ports.mixedPort, domain: domain, destinationPort: origin.port, path: path)
        // REJECT can close an eagerly acknowledged SOCKS stream. A deadline, EPIPE,
        // malformed frame, unavailable listener or arbitrary error never counts as REJECT.
        let health = try host.request(EngineHostRequest(operation: "health"), seconds: 6)
        try require(health.error == nil && health.status.state == .running
                    && health.status.mihomoPID == running.status.mihomoPID && health.status.coreDNSPID == running.status.coreDNSPID,
                    "Flow failure came from an unhealthy/replaced engine, not routing")
        let queries = dns.snapshot()
        let contacts = http.contactTimes()
        let queryDetails = queries.map { "\($0.name):type=\($0.type):\($0.tcp ? "TCP" : "UDP")@\($0.uptimeNanoseconds)" }.joined(separator: ",")
        print("NORESOLVE PROOF \(label) nonce=\(domain) DNSCOUNT=\(queries.count) originContacts=\(contacts.count) HTTPcount=\(http.count(containing: path)) outcome=\(flow.outcome) CONNECTsent=\(flow.connectSentAt) CONNECTreply=\(flow.connectReplyAt.map(String.init) ?? "none") completed=\(flow.completedAt) DNS=[\(queryDetails)] originAccept=\(contacts.map(String.init).joined(separator: ","))")
        try require(!queries.isEmpty && queries.contains { $0.name == domain && $0.type == 1 }
                    && queries.allSatisfy { $0.name == domain && ($0.type == 1 || $0.type == 28) },
                    "Expected actual fixture A query for exact fresh nonce; no unrelated/readiness DNS permitted")
        suite.check("noResolve real fresh domain DNS observed at loopback fixture \(label)", true)
        if noResolve {
            try require(flow.closure == nil && flow.response.hasPrefix("HTTP/1.1 200 OK\r\n")
                        && flow.response.hasSuffix("origin-" + nonce) && contacts.count == 1 && http.count(containing: path) == 1,
                        "IP must skip resolution during matching, reach DOMAIN,DIRECT, then resolve for origin connection; actual=\(flow.outcome)")
        } else {
            try require(flow.isPolicyRejection && contacts.isEmpty && http.count(containing: path) == 0,
                        "IP must resolve during matching and REJECT before origin; actual=\(flow.outcome)")
        }
        suite.check("noResolve actual domain SOCKS \(noResolve ? "DOMAIN allows origin; connection DNS is expected" : "IP resolves then REJECT; zero origin contacts") \(label)", true)
        try require(queries.allSatisfy { $0.uptimeNanoseconds >= flow.connectSentAt && $0.uptimeNanoseconds <= flow.completedAt }
                    && contacts.allSatisfy { $0 >= (queries.map(\.uptimeNanoseconds).min() ?? UInt64.max) && $0 <= flow.completedAt },
                    "DNS/origin observations fall outside request timeline or origin preceded DNS")
        suite.check("noResolve DNS timing belongs to this flow; origin follows DNS, not a DNS-free DIRECT claim \(label)", true)

        // A literal 127.0.0.1 destination must hit the very same IP rule for every flag.
        // This rules out a localhost bypass/autodetection explanation for the domain result.
        let literal = try observedSOCKSHTTP(port: ports.mixedPort, domain: "127.0.0.1", destinationPort: origin.port,
                                          path: "literal-" + nonce, numericLoopback: true)
        let afterLiteral = try host.request(EngineHostRequest(operation: "health"), seconds: 6)
        try require(literal.isPolicyRejection && dns.snapshot().count == queries.count && http.contactTimes().count == contacts.count
                    && afterLiteral.error == nil && afterLiteral.status.state == .running,
                    "Literal loopback must REJECT without DNS/origin and without crashing engines; actual=\(literal.outcome)")
        print("NORESOLVE LITERAL CONTROL \(label) outcome=\(literal.outcome) DNSdelta=\(dns.snapshot().count - queries.count) originDelta=\(http.contactTimes().count - contacts.count)")
        suite.check("noResolve literal loopback is not bypassed and performs no extra DNS/origin contact \(label)", true)
        let stopped = try host.request(EngineHostRequest(operation: "stop"), seconds: 8)
        host.closeInput()
        let exited = await waitForExit([host.pid, running.status.mihomoPID, running.status.coreDNSPID], seconds: 8)
        try require(stopped.error == nil && stopped.status.state == .stopped && exited, "Isolated stop/EOF failed to reap owned processes")
        suite.check("noResolve explicit stop and EOF reap only this case's three owned PIDs \(label)", true)
        suite.test("noResolve releases ports and removes private generation/cache files \(label)") {
            try EngineProbe.preflight(listeners: ports)
            try require(FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty, "Private generation/cache remains after stop")
        }
        print("NORESOLVE CLEANUP \(label) nonce=\(domain) ownedPIDsGone=\(exited) rootFiles=\(try FileManager.default.contentsOfDirectory(atPath: root.path).count)")
    }

    @MainActor private static func runDNSChecks(_ suite: CheckSuite, selected: EngineListenSettings, primary: DNSFixture, secondary: DNSFixture, nonce: String) {
        for tcp in [false, true] {
            let transport = tcp ? "TCP" : "UDP"
            suite.test("real Mihomo→CoreDNS→fixture \(transport) high TTL clamp") {
                let result = try dnsQuery(port: selected.mihomoDNSPort, name: "\(tcp ? "tcp" : "udp").\(nonce).high.ttl.test", tcp: tcp)
                try require(result.rcode == 0 && result.ipv4Answers == ["127.0.0.1"], "Real engine answer missing")
                try require(!result.answerTTLs.isEmpty && result.answerTTLs.allSatisfy { (10...60).contains($0) }, "High answer TTL escaped 10...60: \(result.answerTTLs)")
            }
            suite.test("real Mihomo→CoreDNS→fixture \(transport) low TTL clamp") {
                let result = try dnsQuery(port: selected.mihomoDNSPort, name: "\(tcp ? "tcp" : "udp").\(nonce).low.ttl.test", tcp: tcp)
                try require(result.rcode == 0 && !result.answerTTLs.isEmpty && result.answerTTLs.allSatisfy { (9...60).contains($0) }, "Low answer TTL not raised to minimum: \(result.answerTTLs)")
            }
        }
        suite.check("TTL answers reached intended upstream fixture", primary.count(suffix: "high.ttl.test") >= 3 && primary.count(suffix: "low.ttl.test") >= 3)
        suite.check("successful internal answers never touch public role", secondary.count(suffix: "high.ttl.test") == 0 && secondary.count(suffix: "low.ttl.test") == 0)
        for (zone, rcode) in [("terminalnx.test", 3), ("terminalsf.test", 2)] {
            for tcp in [false, true] {
                suite.test("terminal \(zone) \(tcp ? "TCP" : "UDP") preserves RCODE without fallback") {
                    let result = try dnsQuery(port: selected.mihomoDNSPort, name: "\(tcp ? "tcp" : "udp").\(nonce).\(zone)", tcp: tcp)
                    try require(result.rcode == rcode, "Expected RCODE \(rcode), got \(result.rcode)")
                    try require(primary.count(suffix: zone) > 0 && secondary.count(suffix: zone) == 0, "Terminal DNS response incorrectly fell back")
                }
            }
        }
        suite.test("genuine packet-discard timeout falls back to second role") {
            let result = try dnsQuery(port: selected.mihomoDNSPort, name: "\(nonce).fallback.test", timeout: 12)
            try require(result.rcode == 0 && result.ipv4Answers == ["127.0.0.1"], "Timeout fallback did not resolve")
            try require(primary.count(suffix: "fallback.test") > 0 && secondary.count(suffix: "fallback.test") > 0, "Both actual resolver roles were not observed")
        }
        suite.test("internal-only packet-discard never reaches second role") {
            do {
                let result = try dnsQuery(port: selected.mihomoDNSPort, name: "\(nonce).internalonly.test", timeout: 12)
                try require(result.rcode == 2, "Internal-only unreachable should SERVFAIL")
            } catch let error as CheckFailure {
                // A client deadline is not equivalent to a fake closed-port timeout; the fixture remains bound.
                guard error.description.contains("DNS receive") else { throw error }
            }
            try require(primary.count(suffix: "internalonly.test") > 0 && secondary.count(suffix: "internalonly.test") == 0, "Internal-only leaked to public role")
        }
        suite.test("public-only skips internal resolver role") {
            let result = try dnsQuery(port: selected.mihomoDNSPort, name: "\(nonce).publiconly.test")
            try require(result.rcode == 0 && secondary.count(suffix: "publiconly.test") > 0 && primary.count(suffix: "publiconly.test") == 0, "Public-only role selection is wrong")
        }
        suite.test("real CoreDNS TCP listener independently answers") {
            let result = try dnsQuery(port: selected.coreDNSPort, name: "coretcp.\(nonce).high.ttl.test", tcp: true)
            try require(result.rcode == 0 && !result.answerTTLs.isEmpty && result.answerTTLs.allSatisfy { (10...60).contains($0) }, "CoreDNS TCP response invalid")
            try require(primary.count(suffix: "high.ttl.test", tcpOnly: true) > 0, "TCP DNS did not reach real upstream fixture")
        }
        suite.check("health nonce never leaves local CoreDNS template", primary.count(suffix: "networkclient.invalid") == 0 && secondary.count(suffix: "networkclient.invalid") == 0)
        for zone in ["high.ttl.test", "low.ttl.test", "terminalnx.test", "terminalsf.test", "fallback.test", "internalonly.test", "publiconly.test"] {
            print("DNS QUERY COUNTS \(zone) internal=\(primary.count(suffix: zone)) public=\(secondary.count(suffix: zone))")
        }
    }

    @MainActor private static func runRoutingChecks(_ suite: CheckSuite, selected: EngineListenSettings, origin: TCPFixture, nonce: String, http: HTTPObservations, socks: SOCKSObservations) {
        let initial = socks.snapshot().count
        suite.test("DIRECT actual mixed-port request reaches nonce origin without upstream") {
            let response = try mixedHTTP(port: selected.mixedPort, domain: "direct.route.test", destinationPort: origin.port, path: "direct-" + nonce)
            try require(response.contains("origin-" + nonce), "DIRECT did not receive unique origin response")
            try require(http.count(containing: "direct-" + nonce) == 1 && socks.snapshot().count == initial, "DIRECT unexpectedly used upstream")
        }
        suite.test("PROXY actual mixed-port request uses authenticated selected upstream") {
            let response = try mixedHTTP(port: selected.mixedPort, domain: "proxy.route.test", destinationPort: origin.port, path: "proxy-" + nonce)
            try require(response.contains("origin-" + nonce), "PROXY did not receive unique origin response")
            let selected = socks.snapshot().dropFirst(initial)
            try require(selected.count == 1 && selected.allSatisfy { $0.authenticated && $0.port == origin.port && ($0.destination == "proxy.route.test" || $0.destination == "127.0.0.1") }, "Selected SOCKS upstream/auth/destination not observed")
            try require(http.count(containing: "proxy-" + nonce) == 1, "Proxy did not forward to real origin")
        }
        let upstreamBeforeBlock = socks.snapshot().count
        suite.test("BLOCK actual mixed-port connection fails before origin/upstream") {
            do {
                let response = try mixedHTTP(port: selected.mixedPort, domain: "blocked.route.test", destinationPort: origin.port, path: "block-" + nonce)
                try require(response.isEmpty, "BLOCK returned data: \(response.prefix(40))")
            } catch let error as CheckFailure {
                guard error.description.contains("Mixed SOCKS connect rejected") || error.description.contains("receive exact frame") else { throw error }
            }
            try require(http.count(containing: "block-" + nonce) == 0 && socks.snapshot().count == upstreamBeforeBlock, "BLOCK contacted origin or upstream")
        }
        suite.test("native wildcard matches subdomains and a single character without including the parent domain") {
            for host in ["one.wildcard.route.test", "two.one.wildcard.route.test", "api4.pattern.route.test"] {
                do {
                    let response = try mixedHTTP(port: selected.mixedPort, domain: host, destinationPort: origin.port, path: "wildcard-block-" + nonce)
                    try require(response.isEmpty, "Wildcard did not reject \(host)")
                } catch let error as CheckFailure {
                    guard error.description.contains("Mixed SOCKS connect rejected") || error.description.contains("receive exact frame") else { throw error }
                }
            }
            for host in ["wildcard.route.test", "otherwildcard.route.test", "api44.pattern.route.test"] {
                let response = try mixedHTTP(port: selected.mixedPort, domain: host, destinationPort: origin.port, path: "wildcard-direct-" + nonce)
                try require(response.contains("origin-" + nonce), "Wildcard incorrectly rejected \(host)")
            }
            try require(http.count(containing: "wildcard-block-" + nonce) == 0 &&
                        http.count(containing: "wildcard-direct-" + nonce) == 3, "Unexpected origin connections for wildcard rules")
        }
    }

    @MainActor private static func checkMihomoRules(_ suite: CheckSuite, profile: NetworkProfile, proxy: ProxyEndpoint,
                                                   locations: EngineLocations, provider: MemoryCredentials, origin: Int,
                                                   excluding: Set<Int>, observations: SOCKSObservations) async throws {
        let root = try privateRoot("mihomo-rules")
        defer { try? FileManager.default.removeItem(at: root) }
        let ports = try listeners(excluding: excluding)
        var scene = profile
        scene.defaultAction = .proxy
        scene.defaultProxyID = proxy.id
        let conditions = [
            "GEOSITE,cn", "GEOIP,CN,no-resolve",
            "AND,((DST-PORT,1/\(origin)),(NOT,((GEOSITE,cn))),(DOMAIN,mail.route.test))"
        ]
        scene.rules = conditions.enumerated().map { index, condition in
            RoutingRule(name: "Native fixture \(index)", priority: index,
                        match: RuleMatch(kind: .mihomo, value: condition), action: .block)
        }
        let prepared = try await RuntimeConfigurationBuilder.prepare(profile: scene, proxies: [proxy], listeners: ports,
                                                                       runtimeRoot: root, credentialProvider: provider)
        let host = try HostFixture(locations: locations, root: root)
        defer { suite.check("native rules fixture leaves no owned engines", host.cleanup()) }
        let running = try host.request(EngineHostRequest(operation: "apply", generation: prepared))
        try require(running.error == nil && running.status.state == .running, "Pinned geo databases did not load")
        let before = observations.snapshot().count
        suite.test("native rules match Geosite, GeoIP and nested mail conditions before the proxy fallback") {
            for domain in ["www.baidu.com", "223.5.5.5", "mail.route.test"] {
                do {
                    let response = try mixedHTTP(port: ports.mixedPort, domain: domain, destinationPort: origin, path: "/native-block")
                    try require(response.isEmpty, "Native rule returned origin data for \(domain)")
                } catch let error as CheckFailure {
                    guard error.description.contains("Mixed SOCKS connect rejected") || error.description.contains("receive exact frame") else { throw error }
                }
            }
            try require(observations.snapshot().count == before, "A native-rule request reached the fallback proxy")
            let response = try mixedHTTP(port: ports.mixedPort, domain: "proxy.route.test", destinationPort: origin, path: "/native-fallback")
            try require(response.contains("origin-"), "An unmatched request did not use its loopback fallback proxy")
            try require(observations.snapshot().count == before + 1, "Fallback proxy was not observed")
        }
        _ = try host.request(EngineHostRequest(operation: "stop"))
    }

    @MainActor private static func runHostProtocolChecks(_ suite: CheckSuite, profile: NetworkProfile, proxies: [ProxyEndpoint], locations: EngineLocations, provider: MemoryCredentials, secret: String, credentialReference: String, excluding: Set<Int>) async throws {
        let root = try privateRoot("host-eof")
        defer { try? FileManager.default.removeItem(at: root) }
        let ports = try listeners(excluding: excluding)
        print("HOST PROTOCOL LOOPBACK PORTS mixed=\(ports.mixedPort) mihomoDNS=\(ports.mihomoDNSPort) coreDNS=\(ports.coreDNSPort)")
        let prepared = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: proxies, listeners: ports, runtimeRoot: root, credentialProvider: provider)
        let host = try HostFixture(locations: locations, root: root)
        defer { suite.check("raw host fixture leaves no verified-owned processes", host.cleanup()) }
        let running = try host.request(EngineHostRequest(operation: "apply", generation: prepared))
        suite.check("raw shipped host applies prepared generation", running.error == nil && running.status.state == .running)
        guard running.error == nil, running.status.state == .running else {
            throw running.error ?? EngineRuntimeError.readinessFailed
        }
        suite.test("live host/engine arguments and environment contain no secret/reference") {
            for pid in [host.pid, running.status.mihomoPID, running.status.coreDNSPID].compactMap({ $0 }) {
                let arguments = String(decoding: try processArgumentData(pid), as: UTF8.self)
                try require(!arguments.contains(secret) && !arguments.contains(credentialReference), "Secret leaked through owned process arguments/environment")
            }
        }
        let token = ManagedEngineToken(hostSessionID: running.sessionID, generationID: prepared.id)
        let invalidOperation = try host.request(EngineHostRequest(operation: "not-an-operation"))
        suite.check("invalid IPC operation exact category", invalidOperation.error == .invalidRequest && invalidOperation.status.state == .running)

        // A stored snapshot must use frozen bytes rather than re-read the mutated source file/provider.
        try Data("deliberately: [invalid YAML".utf8).write(to: URL(fileURLWithPath: prepared.mihomoConfigPath))
        let restored = try host.request(EngineHostRequest(operation: "restore", token: token))
        suite.check("restore uses frozen known-good bytes despite source mutation", restored.error == nil && restored.status.state == .running && restored.status.generationID == prepared.id)
        let bad = try await RuntimeConfigurationBuilder.prepare(profile: profile, proxies: proxies, listeners: ports, runtimeRoot: root, credentialProvider: provider)
        try Data("deliberately: [invalid YAML".utf8).write(to: URL(fileURLWithPath: bad.mihomoConfigPath))
        let rejected = try host.request(EngineHostRequest(operation: "apply", generation: bad))
        suite.check("actual pinned Mihomo validation exact category", rejected.error == .validationFailed)
        let validationPIDsGone = await waitForExit([restored.status.mihomoPID, restored.status.coreDNSPID])
        suite.check("engine validation failure stops owned processes", rejected.status.mihomoPID == nil && rejected.status.coreDNSPID == nil && validationPIDsGone)
        let recovered = try host.request(EngineHostRequest(operation: "restore", token: token))
        suite.check("restore recovers after actual engine validation failure", recovered.error == nil && recovered.status.state == .running && recovered.status.generationID == prepared.id)
        let foreign = ManagedEngineToken(hostSessionID: UUID(), generationID: prepared.id)
        let foreignResponse = try host.request(EngineHostRequest(operation: "restore", token: foreign))
        suite.check("foreign host-session snapshot exact category", foreignResponse.error == .snapshotUnavailable && foreignResponse.status.state == .running)
        suite.check("actual host IPC responses/log summaries redact password/reference", host.frames.allSatisfy {
            let text = String(decoding: $0, as: UTF8.self)
            return !text.contains(secret) && !text.contains(credentialReference)
        })
        let enginePIDs = [recovered.status.mihomoPID, recovered.status.coreDNSPID]
        let hostPID = host.pid
        host.closeInput()
        let allGone = await waitForExit(enginePIDs + [hostPID], seconds: 8)
        suite.check("actual stdin EOF cleans host and both owned engines", allGone)
        suite.test("EOF cleanup releases all listener ports") { try EngineProbe.preflight(listeners: ports) }
        suite.test("EOF cleanup removes all managed credential-bearing generation files") {
            try require(FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty, "Managed generation files remain after EOF")
        }
    }

    @MainActor private static func runLifecycleChecks(_ suite: CheckSuite, driver: ManagedEngineDriver, profile: NetworkProfile, proxies: [ProxyEndpoint], configuration: CompiledConfiguration, locations: EngineLocations, provider: MemoryCredentials, fixturePorts: Set<Int>, selected: EngineListenSettings, originPort: Int, nonce: String, exitRepetitions: Int, ownedCleanup: OwnedProcessCleanup) async throws {
        let snapshot = try await driver.snapshot()
        let original = await driver.status()
        var switched = profile
        switched.id = UUID(); switched.name = "second-real-generation"
        if let index = switched.rules.firstIndex(where: { $0.match.value == "proxy.route.test" }) {
            switched.rules[index].action = .block
            switched.rules[index].proxyID = nil
        }
        let secondConfig = try ConfigurationCompiler.compile(profile: switched, proxies: proxies)
        try await driver.apply(profile: switched, proxies: proxies, configuration: secondConfig)
        let second = await driver.status()
        ownedCleanup.capture(status: second)
        suite.check("generation switch changes active generation/profile", second.profileID == switched.id && second.generationID != original.generationID && second.state == .running)
        suite.test("new generation actually changes prior PROXY route to BLOCK") {
            do {
                let response = try mixedHTTP(port: selected.mixedPort, domain: "proxy.route.test", destinationPort: originPort, path: "switched-" + nonce)
                try require(response.isEmpty, "Switched BLOCK route returned origin data")
            } catch let error as CheckFailure {
                guard error.description.contains("Mixed SOCKS connect rejected") || error.description.contains("receive exact frame") else { throw error }
            }
        }
        try await driver.restore(snapshot: snapshot)
        try await driver.healthCheck()
        let restored = await driver.status()
        ownedCleanup.capture(status: restored)
        suite.check("snapshot restores exact known-good generation", restored.generationID == original.generationID && restored.profileID == profile.id && restored.state == .running)
        suite.test("rollback restores real authenticated PROXY traffic, not just status") {
            let response = try mixedHTTP(port: selected.mixedPort, domain: "proxy.route.test", destinationPort: originPort, path: "restored-" + nonce)
            try require(response.contains("origin-" + nonce), "Restored route did not reach authenticated upstream/origin")
        }
        let replacedPIDsGone = await waitForExit([second.mihomoPID, second.coreDNSPID])
        suite.check("replaced generation engine PIDs are reaped", replacedPIDsGone)

        var invalid = profile
        invalid.rules.append(RoutingRule(name: "invalid app identity", priority: 0, match: RuleMatch(kind: .application, value: "com.example.never-launch")))
        do {
            try await driver.apply(profile: invalid, proxies: proxies, configuration: configuration)
            suite.check("invalid policy rejected before launch", false)
        } catch let error as RuntimePreparationError {
            suite.check("invalid policy exact preparation category", error == .invalidConfiguration)
        } catch { suite.failure("invalid policy wrong error category", error) }
        let still = await driver.status()
        suite.check("validation failure preserves active generation", still.generationID == restored.generationID && still.state == .running)

        let blocker = try TCPFixture { _ in }
        defer { blocker.stop() }
        let collisionRoot = try privateRoot("collision")
        defer { try? FileManager.default.removeItem(at: collisionRoot) }
        let collisionCleanup = OwnedProcessCleanup(locations: locations, root: collisionRoot)
        defer { suite.check("collision root leaves no verified-owned host or engines", collisionCleanup.cleanup()) }
        let free = try listeners(excluding: fixturePorts.union([blocker.port, selected.mixedPort, selected.mihomoDNSPort, selected.coreDNSPort]))
        let collisionPorts = EngineListenSettings(mixedPort: blocker.port, mihomoDNSPort: free.mihomoDNSPort, coreDNSPort: free.coreDNSPort)
        let collisionDriver = ManagedEngineDriver(locations: locations, runtimeRoot: collisionRoot, credentialProvider: provider, listeners: collisionPorts)
        do {
            try await collisionDriver.apply(profile: profile, proxies: proxies, configuration: configuration)
            suite.check("port collision rejects launch", false)
        } catch let error as EngineRuntimeError {
            suite.check("port collision exact category", error == .portUnavailable)
        } catch { suite.failure("port collision wrong error category", error) }
        try? await collisionDriver.stop()
        suite.test("collision leaves original listener alive") {
            let fd = try connectLoopback(blocker.port); Darwin.close(fd)
        }
        try await driver.healthCheck()
        let afterCollision = await driver.status()
        suite.check("collision leaves running generation unchanged", afterCollision.generationID == restored.generationID)

        for iteration in 1...exitRepetitions {
            let beforeExit = await driver.status()
            ownedCleanup.capture(status: beforeExit)
            guard let ownedPID = beforeExit.mihomoPID else {
                throw CheckFailure("Owned-engine exit iteration \(iteration) lacks an owned Mihomo PID; state=\(beforeExit.state.rawValue)")
            }
            let hostPID = ownedProcessParentPID(ownedPID)
            let label = "[exit \(iteration)/\(exitRepetitions)]"
            print("ENGINE EXIT REGRESSION \(label) mihomoPID=\(ownedPID) coreDNSPID=\(beforeExit.coreDNSPID ?? -1) hostPID=\(hostPID ?? -1)")
            // The PID came from this exact private host session. No process-name/port discovery.
            suite.check("owned engine termination signal delivered \(label)", ownedCleanup.signalOwnedPID(ownedPID, signal: SIGTERM))
            let exited = await waitForExit([ownedPID])
            suite.check("owned engine exit observed within deadline \(label)", exited)
            // Cover both health-first and monitor-first cleanup without retries or accepting busy.
            let offsets = [0, 10, 50, 180, 220]
            let offset = offsets[(iteration - 1) % offsets.count]
            if offset > 0 { try await Task.sleep(for: .milliseconds(offset)) }
            let healthStart = ContinuousClock.now
            do {
                try await driver.healthCheck()
                suite.check("unexpected owned engine exit fails readiness \(label) actual=success", false)
            } catch let error as EngineRuntimeError {
                let detail = "expected=readinessFailed actual=\(error.rawValue) description=\(error.localizedDescription) elapsed=\(healthStart.duration(to: .now)) hostAlive=\(processExists(hostPID))"
                suite.check("unexpected engine exit exact readiness category \(label) \(detail)", error == .readinessFailed)
                if error != .readinessFailed {
                    let diagnostic = await driver.status()
                    print("ENGINE EXIT DIAGNOSTIC \(label) state=\(diagnostic.state.rawValue) generation=\(diagnostic.generationID?.uuidString ?? "nil") mihomoPID=\(diagnostic.mihomoPID ?? -1) coreDNSPID=\(diagnostic.coreDNSPID ?? -1) hostAlive=\(processExists(hostPID))")
                }
            } catch {
                // Unknown error payloads can contain provider data; only its type is safe to print.
                suite.failure("engine exit wrong error category \(label)", CheckFailure("type=\(String(reflecting: type(of: error))); details suppressed"))
            }
            let peerExited = await waitForExit([beforeExit.coreDNSPID])
            suite.check("unexpected engine exit reaps owned peer \(label)", peerExited)
            do {
                try await driver.restore(snapshot: snapshot)
                try await driver.healthCheck()
            } catch let error as EngineRuntimeError {
                print("ENGINE EXIT RESTORE DIAGNOSTIC \(label) actual=\(error.rawValue) description=\(error.localizedDescription) hostAlive=\(processExists(hostPID))")
                throw error
            }
            let recovered = await driver.status()
            ownedCleanup.capture(status: recovered)
            suite.check("snapshot restores after owned engine exits \(label)", recovered.generationID == original.generationID && recovered.state == .running)
            suite.test("engine-exit recovery restores real authenticated traffic \(label)") {
                let response = try mixedHTTP(port: selected.mixedPort, domain: "proxy.route.test", destinationPort: originPort, path: "recovered-\(iteration)-" + nonce)
                try require(response.contains("origin-" + nonce), "Recovered route failed after owned engine exit")
            }
        }
    }
}
