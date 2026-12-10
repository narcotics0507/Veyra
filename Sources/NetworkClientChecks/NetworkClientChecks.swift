import Foundation
import NetworkPolicy
import NetworkRuntime
import NetworkStorage

/// Offline integration checks for hosts with Command Line Tools but without XCTest.
/// Uses temporary files and SimulationDriver only: no sockets, processes, system settings or Keychain.
@main
struct NetworkClientChecks {
    @MainActor
    static func main() async {
        let checks = IntegrationChecks()
        await checks.run()
        exit(checks.failureCount == 0 ? EXIT_SUCCESS : EXIT_FAILURE)
    }
}

@MainActor
private final class IntegrationChecks {
    private var successCount = 0
    private(set) var failureCount = 0

    func run() async {
        do { try policyChecks() } catch { fail("Policy setup", error) }
        do { try storageChecks() } catch { fail("Storage setup", error) }
        await runtimeChecks()
        let materialChecks = await RuntimeMaterialChecks.run()
        successCount += materialChecks.successCount
        failureCount += materialChecks.failureCount
        print("\nSummary: \(successCount) passed, \(failureCount) failed. No Keychain or system network access.")
    }

    private func check(_ name: String, _ assertion: () throws -> Bool) {
        do {
            if try assertion() {
                successCount += 1
                print("PASS \(name)")
            } else {
                fail(name, CheckError.assertionFailed)
            }
        } catch {
            fail(name, error)
        }
    }

    private func rejects(_ name: String, _ operation: () throws -> Void) {
        do {
            try operation()
            fail(name, CheckError.expectedRejection)
        } catch {
            successCount += 1
            print("PASS \(name)")
        }
    }

    private func rejectsStorage(_ name: String, _ expected: ConfigurationStoreError,
                                _ operation: () throws -> Void) {
        check(name) {
            do {
                try operation()
                return false
            } catch let error as ConfigurationStoreError {
                return error == expected
            }
        }
    }

    private func fail(_ name: String, _ error: Error) {
        failureCount += 1
        print("FAIL \(name): \(error.localizedDescription)")
    }

    private func fixture() -> AppConfiguration {
        let proxy = ProxyEndpoint(name: "Offline proxy", host: "proxy.example.com", port: 1080,
                                  username: "private-user", credentialReference: "local-secret-reference")
        let internalDNS = DNSPolicy(name: "Corporate DNS", domains: ["corp.example.com"],
                                    internalResolvers: ["10.0.0.53"], minimumTTL: 5, maximumTTL: 60)
        let rootDNS = DNSPolicy(name: "Public DNS", domains: ["."], mode: .publicOnly)
        let rules = [
            RoutingRule(name: "General proxy", priority: 100,
                        match: RuleMatch(kind: .domainSuffix, value: "example.com"),
                        action: .proxy, proxyID: proxy.id),
            RoutingRule(name: "Disabled catch-all", enabled: false, priority: 0,
                        match: RuleMatch(kind: .all, value: ""), action: .block),
            RoutingRule(name: "Corporate proxy", priority: 10,
                        match: RuleMatch(kind: .domainSuffix, value: "corp.example.com"),
                        action: .proxy, proxyID: proxy.id, dnsPolicyID: internalDNS.id),
            RoutingRule(name: "Direct exception", priority: 5,
                        match: RuleMatch(kind: .domain, value: "payroll.corp.example.com")),
            RoutingRule(name: "Blocked domain", priority: 1,
                        match: RuleMatch(kind: .domain, value: "denied.example.net"), action: .block),
            RoutingRule(name: "Disabled application", enabled: false, priority: 2,
                        match: RuleMatch(kind: .application, value: "com.apple.Safari"),
                        action: .proxy, proxyID: proxy.id)
        ]
        let profile = NetworkProfile(name: "Office", context: .office, rules: rules,
                                     dnsPolicies: [rootDNS, internalDNS])
        let automation = AutomationRule(name: "Office automation", context: .office, profileID: profile.id)
        return AppConfiguration(proxies: [proxy], profiles: [profile], automations: [automation],
                                selectedProfileID: profile.id)
    }

    private func policyChecks() throws {
        let configuration = fixture()
        let profile = configuration.profiles[0]
        let proxies = configuration.proxies
        func decision(_ domain: String) -> PolicyDecision {
            PolicyMatcher.evaluate(request: RequestContext(domain: domain), profile: profile)
        }
        check("Policy fixture validates without errors") {
            !PolicyValidator.validate(configuration: configuration).contains { $0.severity == .error }
        }
        check("Lower numeric priority wins over array order") {
            decision("service.corp.example.com").ruleID == profile.rules[2].id
        }
        check("Explicit direct exception precedes corporate proxy") {
            let result = decision("payroll.corp.example.com")
            return result.action == .direct && result.ruleID == profile.rules[3].id
        }
        check("General domain suffix routes to the selected proxy") {
            let result = decision("www.example.com")
            return result.action == .proxy && result.proxyID == proxies[0].id
        }
        check("Suffix matching respects DNS label boundaries") {
            let result = decision("badexample.com")
            return result.action == .direct && result.ruleID == nil
        }
        check("Block rule rejects its target") { decision("denied.example.net").action == .block }
        check("Disabled catch-all never shadows default routing") {
            let result = decision("unmatched.example.org")
            return result.action == .direct && result.ruleID == nil
        }
        check("Most-specific DNS partition wins over root") {
            decision("service.corp.example.com").dnsPolicyID == profile.dnsPolicies[1].id
        }
        var tieProfile = NetworkProfile(name: "Stable ordering", rules: [
            RoutingRule(name: "First", priority: 1, match: RuleMatch(kind: .domainSuffix, value: "example.com"), action: .block),
            RoutingRule(name: "Second", priority: 1, match: RuleMatch(kind: .domain, value: "www.example.com"))
        ])
        check("Equal priorities retain original rule order") {
            PolicyMatcher.evaluate(request: RequestContext(domain: "www.example.com"), profile: tieProfile).ruleID == tieProfile.rules[0].id
        }
        tieProfile.rules = [RoutingRule(name: "UDP DNS", priority: 1,
                                       match: RuleMatch(kind: .all, value: "", destinationPort: 53, transport: .udp), action: .block)]
        check("Protocol and destination port are both enforced") {
            let udp = PolicyMatcher.evaluate(request: RequestContext(port: 53, transport: .udp), profile: tieProfile)
            let tcp = PolicyMatcher.evaluate(request: RequestContext(port: 53, transport: .tcp), profile: tieProfile)
            let other = PolicyMatcher.evaluate(request: RequestContext(port: 443, transport: .udp), profile: tieProfile)
            return udp.action == .block && tcp.action == .direct && other.action == .direct
        }
        tieProfile.rules = [RoutingRule(name: "Private IPv4", priority: 1,
                                       match: RuleMatch(kind: .ipCIDR, value: "10.0.0.0/8"), action: .block)]
        check("IPv4 CIDR matching works locally") {
            PolicyMatcher.evaluate(request: RequestContext(destinationIP: "10.23.4.5"), profile: tieProfile).action == .block
        }
        tieProfile.rules[0].match.value = "2001:db8::/32"
        check("IPv6 CIDR matching works locally") {
            PolicyMatcher.evaluate(request: RequestContext(destinationIP: "2001:db8::5"), profile: tieProfile).action == .block
        }
        var invalid = configuration
        invalid.selectedProfileID = UUID()
        check("Dangling selected-profile reference is rejected") { hasErrors(invalid) }
        invalid = configuration
        invalid.profiles[0].defaultAction = .proxy
        invalid.profiles[0].defaultProxyID = UUID()
        check("Dangling default proxy is rejected") { hasErrors(invalid) }
        invalid = configuration
        invalid.profiles[0].rules[0].proxyID = UUID()
        check("Dangling rule proxy is rejected") { hasErrors(invalid) }
        invalid = configuration
        invalid.profiles[0].rules[0].dnsPolicyID = UUID()
        check("Dangling DNS reference is rejected") { hasErrors(invalid) }
        invalid = configuration
        invalid.automations[0].profileID = UUID()
        check("Dangling automation profile is rejected") { hasErrors(invalid) }
        invalid = configuration
        invalid.proxies[0].port = 65_536
        check("Out-of-range proxy port is rejected") { hasErrors(invalid) }
        let dns = profile.dnsPolicies[1]
        check("Unreachable internal DNS permits explicit public fallback") { dns.permitsPublicFallback(after: .unreachable) }
        for outcome in [DNSOutcome.nxdomain, .refused, .servfail, .answer] {
            check("DNS \(outcome.rawValue) never permits public fallback") { !dns.permitsPublicFallback(after: outcome) }
        }
        var internalOnly = dns
        internalOnly.mode = .internalOnly
        check("Internal-only DNS never uses public fallback") { !internalOnly.permitsPublicFallback(after: .unreachable) }
        let compiled = try ConfigurationCompiler.compile(profile: profile, proxies: proxies)
        check("Compiler emits loopback-only proxy and DNS listeners") {
            compiled.mihomo.contains("bind-address: \"127.0.0.1\"")
                && compiled.mihomo.contains("listen: \"127.0.0.1:11053\"")
                && compiled.coreDNS.contains("bind 127.0.0.1")
                && !compiled.coreDNS.contains("0.0.0.0")
        }
        check("Compiler disables LAN, TUN and external controller") {
            compiled.mihomo.contains("allow-lan: false") && compiled.mihomo.contains("  enable: false")
                && compiled.mihomo.contains("external-controller: \"\"")
        }
        check("Compiler clamps response TTL as well as cache TTL") {
            compiled.coreDNS.contains("rewrite ttl regex .* 5-60")
                && compiled.coreDNS.contains("success 9984 60 5") && compiled.coreDNS.contains("denial 9984 60 5")
        }
        check("Compiler does not add RCODE failover directives") {
            !compiled.coreDNS.contains("failover") && !compiled.coreDNS.contains("next NXDOMAIN")
                && compiled.coreDNS.contains("policy sequential")
        }
        check("Compiler excludes credentials and disabled application rules") {
            !compiled.mihomo.contains("local-secret-reference") && !compiled.mihomo.contains("password:")
                && !compiled.mihomo.contains("com.apple.Safari") && !compiled.mihomo.contains("PROCESS-NAME")
        }
        check("Compiler output is deterministic") {
            try compiled == ConfigurationCompiler.compile(profile: profile, proxies: proxies)
        }
        var subtreeProfile = profile
        let childDNS = DNSPolicy(name: "Public subtree", domains: ["payroll.corp.example.com"], mode: .publicOnly)
        subtreeProfile.dnsPolicies.append(childDNS)
        subtreeProfile.rules[3].match.kind = .domainSuffix
        subtreeProfile.rules[3].dnsPolicyID = childDNS.id
        check("Compiler preserves higher-priority complete-subtree DNS exceptions") {
            let preview = try ConfigurationCompiler.compile(profile: subtreeProfile, proxies: proxies)
            return preview.coreDNS.contains("payroll.corp.example.com:15353")
        }
        var unsafeSubtree = subtreeProfile
        unsafeSubtree.rules[3].match.kind = .domain
        rejects("Exact-name route cannot claim to override an entire DNS subtree") {
            _ = try ConfigurationCompiler.compile(profile: unsafeSubtree, proxies: proxies)
        }
        unsafeSubtree = subtreeProfile
        unsafeSubtree.rules[3].enabled = false
        rejects("Disabled exception cannot override parent DNS semantics") {
            _ = try ConfigurationCompiler.compile(profile: unsafeSubtree, proxies: proxies)
        }
        unsafeSubtree = subtreeProfile
        unsafeSubtree.rules[3].priority = 20
        rejects("Lower-priority exception cannot override parent DNS semantics") {
            _ = try ConfigurationCompiler.compile(profile: unsafeSubtree, proxies: proxies)
        }
        var applicationProfile = profile
        applicationProfile.rules[5].enabled = true
        rejects("Compiler rejects active bundle-identity rules rather than guessing process names") {
            _ = try ConfigurationCompiler.compile(profile: applicationProfile, proxies: proxies)
        }
        invalid = configuration
        invalid.proxies[0].host = "example.com\nexternal-controller: 0.0.0.0:9090"
        rejects("Compiler rejects configuration-text injection") {
            _ = try ConfigurationCompiler.compile(profile: invalid.profiles[0], proxies: invalid.proxies)
        }
        var badTTL = configuration
        badTTL.profiles[0].dnsPolicies[0].minimumTTL = 61
        badTTL.profiles[0].dnsPolicies[0].maximumTTL = 60
        check("Invalid DNS TTL interval is rejected") { hasErrors(badTTL) }
    }

    private func hasErrors(_ configuration: AppConfiguration) -> Bool {
        PolicyValidator.validate(configuration: configuration).contains { $0.severity == .error }
    }

    private func storageChecks() throws {
        let manager = FileManager.default
        guard let canonicalPath = realpath(manager.temporaryDirectory.path, nil) else { throw CheckError.setupFailed }
        defer { free(canonicalPath) }
        let root = URL(fileURLWithPath: String(cString: canonicalPath), isDirectory: true)
            .appendingPathComponent("NetworkClientChecks-\(UUID().uuidString)", isDirectory: true)
        try manager.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
        defer { try? manager.removeItem(at: root) }
        let store = ConfigurationStore(url: root.appendingPathComponent("private/configuration.json"))
        let configuration = fixture()
        check("Missing configuration returns nil without creating a directory") {
            try store.load() == nil && !manager.fileExists(atPath: store.url.deletingLastPathComponent().path)
        }
        try store.save(configuration)
        check("Local configuration round-trip preserves credential references") { try store.load() == configuration }
        check("Saved JSON is pretty printed with sorted keys") {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            return try Data(contentsOf: store.url) == encoder.encode(configuration)
        }
        check("Store directory is owner-only 0700") { try permissions(store.url.deletingLastPathComponent()) == 0o700 }
        check("Configuration file is owner-only 0600") { try permissions(store.url) == 0o600 }
        check("Store does not recursively chmod user parent directories") { try permissions(root) == 0o755 }
        let redacted = try ConfigurationStore.exportRedacted(configuration)
        check("Redacted JSON omits username and all credential-reference keys") {
            let text = String(decoding: redacted, as: UTF8.self)
            return !text.contains("username") && !text.contains("credentialReference")
                && !text.contains("local-secret-reference") && !text.contains("private-user")
        }
        var anonymous = configuration
        anonymous.proxies[0].username = ""
        anonymous.proxies[0].credentialReference = nil
        check("Redacted export can be reimported as anonymous configuration") {
            try ConfigurationStore.importConfiguration(from: redacted) == anonymous
        }
        rejectsStorage("Import refuses foreign or existing Keychain references", .credentialReferencesNotAllowed) {
            _ = try ConfigurationStore.importConfiguration(from: JSONEncoder().encode(configuration))
        }
        rejectsStorage("Import refuses unsupported schema before decoding fields", .unsupportedSchemaVersion(7)) {
            _ = try ConfigurationStore.importConfiguration(from: Data("{\"schemaVersion\":7}".utf8))
        }
        rejectsStorage("Import reports corrupt JSON rather than resetting", .invalidData) {
            _ = try ConfigurationStore.importConfiguration(from: Data("corrupt".utf8))
        }
        var invalid = configuration
        invalid.schemaVersion = 99
        rejectsStorage("Save refuses unsupported schema", .unsupportedSchemaVersion(99)) { try store.save(invalid) }
        check("Rejected save leaves the known-good configuration intact") { try store.load() == configuration }
        invalid = configuration
        invalid.selectedProfileID = UUID()
        rejects("Store validates dangling references before saving") { try store.save(invalid) }
        rejectsStorage("Import is bounded to 2 MiB", .dataTooLarge) {
            _ = try ConfigurationStore.importConfiguration(from: Data(repeating: 0x20, count: 2 * 1_024 * 1_024 + 1))
        }
        let corruptURL = root.appendingPathComponent("corrupt.json")
        let corruptBytes = Data("broken configuration".utf8)
        try corruptBytes.write(to: corruptURL)
        rejectsStorage("Load reports corruption instead of silently replacing it", .invalidData) {
            _ = try ConfigurationStore(url: corruptURL).load()
        }
        check("Corrupt load does not modify the file") { try Data(contentsOf: corruptURL) == corruptBytes }
        try Data("{\"schemaVersion\":42}".utf8).write(to: corruptURL)
        rejectsStorage("Local load rejects unsupported schema", .unsupportedSchemaVersion(42)) {
            _ = try ConfigurationStore(url: corruptURL).load()
        }
        let outside = root.appendingPathComponent("outside.json")
        let outsideBytes = try JSONEncoder().encode(configuration)
        try outsideBytes.write(to: outside)
        let linkedFile = root.appendingPathComponent("linked.json")
        try manager.createSymbolicLink(at: linkedFile, withDestinationURL: outside)
        let linkedStore = ConfigurationStore(url: linkedFile)
        rejectsStorage("Load refuses symlink target", .unsafeLocation) { _ = try linkedStore.load() }
        rejectsStorage("Save refuses symlink target", .unsafeLocation) { try linkedStore.save(configuration) }
        check("Symlink refusal leaves outside data unchanged") { try Data(contentsOf: outside) == outsideBytes }
        let outsideDirectory = root.appendingPathComponent("outside", isDirectory: true)
        try manager.createDirectory(at: outsideDirectory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
        let linkedDirectory = root.appendingPathComponent("linked", isDirectory: true)
        try manager.createSymbolicLink(at: linkedDirectory, withDestinationURL: outsideDirectory)
        let directoryStore = ConfigurationStore(url: linkedDirectory.appendingPathComponent("nested/configuration.json"))
        rejectsStorage("Load refuses symlink directory ancestors", .unsafeLocation) { _ = try directoryStore.load() }
        rejectsStorage("Save refuses symlink directory ancestors", .unsafeLocation) { try directoryStore.save(configuration) }
        check("Symlink refusal neither writes nor chmods outside directory") {
            try manager.contentsOfDirectory(atPath: outsideDirectory.path).isEmpty && permissions(outsideDirectory) == 0o755
        }
        let traversal = ConfigurationStore(url: URL(fileURLWithPath: root.path + "/linked/../traversal.json"))
        rejectsStorage("Store does not normalize away unsafe traversal components", .unsafeLocation) {
            try traversal.save(configuration)
        }
        let fifo = root.appendingPathComponent("fifo.json")
        guard mkfifo(fifo.path, mode_t(0o600)) == 0 else { throw CheckError.setupFailed }
        rejectsStorage("Load refuses a FIFO without blocking", .unsafeLocation) {
            _ = try ConfigurationStore(url: fifo).load()
        }
        let hardLink = root.appendingPathComponent("hardlink.json")
        try manager.linkItem(at: outside, to: hardLink)
        rejectsStorage("Save refuses multiply-linked files", .unsafeLocation) {
            try ConfigurationStore(url: hardLink).save(configuration)
        }
        let replacement = AppConfiguration()
        try store.save(replacement)
        check("Atomic replacement round-trips the new configuration") { try store.load() == replacement }
        check("Atomic replacement cleans up its temporary files") {
            try manager.contentsOfDirectory(atPath: store.url.deletingLastPathComponent().path) == ["configuration.json"]
        }
        let tooMany = AppConfiguration(proxies: (0..<1_025).map { ProxyEndpoint(name: "proxy-\($0)", host: "proxy.example.com") })
        rejectsStorage("Store bounds collection counts before policy validation", .tooManyEntries) { try store.save(tooMany) }
        let manyRules = (0..<10_000).map { index in
            RoutingRule(name: "rule-\(index)", priority: index,
                        match: RuleMatch(kind: .domain, value: "host\(index).example.com"))
        }
        let tooLarge = AppConfiguration(profiles: [NetworkProfile(name: "Large", rules: manyRules)])
        rejectsStorage("Encoded save is bounded to 2 MiB", .dataTooLarge) { try store.save(tooLarge) }
        check("Chinese localized storage errors are available") { ConfigurationStoreError.invalidData.localizedDescription.contains("配置") }
    }

    private func permissions(_ url: URL) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let number = attributes[.posixPermissions] as? NSNumber else { throw CheckError.setupFailed }
        return number.intValue & 0o777
    }

    private func runtimeChecks() async {
        let configuration = fixture()
        let profile = configuration.profiles[0]
        let driver = SimulationDriver()
        let coordinator = SwitchCoordinator(driver: driver)
        let success = await coordinator.switchProfile(to: profile, proxies: configuration.proxies, context: .office)
        check("Simulation commits a valid profile") { success.success && success.activeProfileID == profile.id }
        check("Successful switch reports all lifecycle phases in order") {
            let phases = success.events.map(\.phase)
            return phases.first == .preparing && phases.contains(.validating) && phases.contains(.applying)
                && phases.contains(.checking) && phases.last == .committed
        }
        let unknown = await coordinator.switchProfile(to: profile, proxies: configuration.proxies, context: .unknown)
        check("Unknown network is refused without explicit manual override") { !unknown.success }
        check("Unknown-network refusal never reaches apply or rollback") {
            !unknown.events.contains { $0.phase == .applying || $0.phase == .rollingBack }
        }
        check("Unknown-network refusal preserves known-good profile") { unknown.activeProfileID == profile.id }
        var alternate = profile
        alternate.id = UUID()
        alternate.name = "Alternate office"
        await driver.setHealthCheckFailure(true)
        let rollback = await coordinator.switchProfile(to: alternate, proxies: configuration.proxies, context: .office)
        check("Health-check failure rolls back instead of committing") {
            !rollback.success && rollback.activeProfileID == profile.id
                && rollback.events.contains { $0.phase == .checking }
                && rollback.events.contains { $0.phase == .rollingBack }
                && rollback.events.last?.phase == .failed
        }
        do {
            let state = try await driver.snapshot()
            check("Rollback restores the complete prior driver state") {
                guard case .applied(let restoredProfile, let restoredConfiguration) = state else { return false }
                return try restoredProfile == profile
                    && restoredConfiguration == ConfigurationCompiler.compile(profile: profile, proxies: configuration.proxies)
            }
        } catch { fail("Inspect restored simulation state", error) }
        let coordinatorID = await coordinator.currentProfileID()
        check("Coordinator confirms previous active profile after rollback") { coordinatorID == profile.id }
        await driver.setHealthCheckFailure(false)
        let manual = await coordinator.switchProfile(to: alternate, proxies: configuration.proxies,
                                                     context: .unknown, allowManualOverride: true)
        check("Explicit manual override permits an otherwise unknown network") {
            manual.success && manual.activeProfileID == alternate.id
        }
        let freshDriver = SimulationDriver()
        await freshDriver.setHealthCheckFailure(true)
        let fresh = SwitchCoordinator(driver: freshDriver)
        let failedFirst = await fresh.switchProfile(to: profile, proxies: configuration.proxies, context: .office)
        check("Failed first switch has no falsely confirmed active profile") { !failedFirst.success && failedFirst.activeProfileID == nil }
        do {
            let state = try await freshDriver.snapshot()
            check("Failed first switch restores inactive driver state") {
                if case .inactive = state { return true }
                return false
            }
        } catch { fail("Inspect inactive simulation state", error) }
    }
}

private enum CheckError: Error, LocalizedError {
    case assertionFailed, expectedRejection, setupFailed

    var errorDescription: String? {
        switch self {
        case .assertionFailed: "Assertion returned false."
        case .expectedRejection: "Operation unexpectedly succeeded."
        case .setupFailed: "Temporary test fixture could not be prepared."
        }
    }
}
