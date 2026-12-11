import CryptoKit
import Darwin
import Foundation
import NetworkImport
import NetworkPolicy
import NetworkRuntime
import NetworkStorage

/// Explicit product checks only. Every store has its own canonical temporary path and
/// injected memory vault. This entry point never starts services, engines, or node probes.
@MainActor
enum ProductAppChecks {
    static func run() async throws -> Int {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        var checks = Assertions()
        if let iconFile = Bundle.main.object(forInfoDictionaryKey: "CFBundleIconFile") as? String {
            try checks.check(iconFile == "VeyraAppIcon.icns" && VeyraIcons.app(proxyEnabled: false)?.isValid == true,
                             "the window branding loads the same bundled artwork declared to macOS")
            try checks.check(VeyraIcons.app(proxyEnabled: true)?.isValid == true &&
                             VeyraIcons.app(proxyEnabled: true) !== VeyraIcons.app(proxyEnabled: false),
                             "the system proxy uses a distinct bundled Dock icon")
            for enabled in [false, true] {
                let icon = VeyraIcons.menuBar(proxyEnabled: enabled)
                try checks.check(icon?.isTemplate == false && icon?.size.width == 18 &&
                                 icon?.representations.map(\.pixelsWide).sorted() == [18, 36],
                                 "each menu state preserves original colour at standard and Retina scale")
            }
        }
        checks.count += try AppScenePresentationChecks.run()
        let trafficGroups = try TrafficHistoryChecks.run()
        try checks.check(trafficGroups == 5, "memory-only traffic history passes all five edge-case groups")
        try checkWiFiAutomationAndSupportLog(root: root, checks: &checks)
        try checkOfficeWiFiAndRuleTargets(root: root, checks: &checks)
        try checkDefaultRulePlacement(root: root, checks: &checks)
        try checkDomainWildcardRules(root: root, checks: &checks)
        try checkMonitoringPresentation(root: root, checks: &checks)
        try await checkReleaseUpdates(checks: &checks)
        try checkFirstRunAndDrafts(root: root, checks: &checks)
        try await checkDemoAndPaste(root: root, checks: &checks)
        try await checkFocusedImportDiagnostics(root: root, checks: &checks)
        try checkReferences(root: root, checks: &checks)
        try await checkSubscriptionMerging(root: root, checks: &checks)
        try await checkModernCredentialFlows(root: root, checks: &checks)
        try await checkLoopbackSubscription(root: root, checks: &checks)
        try await checkFormatSubscriptionDiagnostics(root: root, checks: &checks)
        try await checkRecoveryAndReadOnly(root: root, checks: &checks)
        try await checkSubscriptionInputBoundary(root: root, checks: &checks)
        try await checkClashMigration(root: root, checks: &checks)
        try await checkClashFallbackInProduction(root: root, checks: &checks)
        try checkNodeTestVersion(root: root, checks: &checks)
        try await checkConnectionVerification(root: root, checks: &checks)
        try await checkConnectionVerificationRetries(root: root, checks: &checks)
        try await checkConnectionCancellationAndCleanup(root: root, checks: &checks)
        try await checkSelectedNodeFlow(root: root, checks: &checks)
        try await checkSelectionProofRollback(root: root, checks: &checks)
        try await checkConnectionRouteProjection(root: root, checks: &checks)
        try await checkSelectionIntentRevision(root: root, checks: &checks)
        checks.count += try await SystemCaptureAppChecks.run(root: root)
        print("PASS product app checks: \(checks.count) assertions; private temporary files + MemoryVault only; no engine start")
        return checks.count
    }

    private static func checkWiFiAutomationAndSupportLog(root: URL, checks: inout Assertions) throws {
        let privateSSID = "PrivateTestOffice"
        let privateHost = "private-support.example.invalid"
        let privateToken = "private-support-token"
        let office = NetworkProfile(name: "PrivateTestScene")
        let away = NetworkProfile(name: "Away")
        let rules: [AutomationRule] = [
            .init(name: "At work", profileID: office.id, conditions: .init(conditions: [.ssid(privateSSID)])),
            .init(name: "Elsewhere", profileID: away.id, conditions: .init(conditions: [.otherSSID(privateSSID)]))
        ]
        let proxy = ProxyEndpoint(name: "PrivateTestNode", host: privateHost, credentialReference: privateToken)
        let configuration = AppConfiguration(proxies: [proxy], profiles: [office, away], automations: rules)
        let restored = try JSONDecoder().decode(AppConfiguration.self, from: JSONEncoder().encode(configuration))
        try checks.check(restored.automations == rules, "the two SSID conditions survive a saved workspace round trip")

        func selection(_ facts: NetworkFacts) -> AutomationSelection {
            AutomationMatcher.select(rules: restored.automations, profiles: restored.profiles, facts: facts)
        }
        try checks.check(selection(.init(interface: .wifi, ssid: privateSSID)).profileID == office.id,
                         "joining the office Wi-Fi selects the office scene")
        let unfinished = AutomationRule(name: "Unfinished", context: .external, profileID: away.id)
        try checks.check(AutomationMatcher.select(rules: [rules[0], unfinished], profiles: [office, away],
                                                  facts: .init(interface: .wifi, ssid: privateSSID)).profileID == office.id,
                         "an unconfigured legacy rule does not delay a known Wi-Fi match")
        try checks.check(selection(.init(interface: .wifi, ssid: "Home")).profileID == away.id,
                         "joining the home Wi-Fi selects the away scene")
        try checks.check(selection(.init(interface: .wifi, ssid: privateSSID.lowercased())).profileID == away.id,
                         "Wi-Fi matching preserves exact case")
        try checks.check(selection(.init(interface: .wifi)).state == .unknown &&
                         selection(.init(interface: .offline, ssid: privateSSID)).state == .unknown &&
                         selection(.init(interface: .wired)).state == .unknown,
                         "an unreadable SSID, disconnected path, or wired-only connection cannot trigger Wi-Fi rules")

        let store = makeStore("wifi-support-log", root: root, vault: MemoryVault(), initial: restored)
        try checks.check(!store.configuration.preferences.automationEnabled, "permission tests start with automation disabled")
        store.factsMonitor.onWiFiChange?(.init(permission: .allowed, name: privateSSID))
        try checks.check(store.wifiObservation == .init(permission: .allowed, name: privateSSID) &&
                         store.networkFacts.ssid == nil, "permission observation updates immediately without an automation monitor")
        store.runtimeEvents = [.init(phase: .failed, message: "https://\(privateHost)/sub?token=\(privateToken)")]
        store.recordSupportEvent(.configurationFailed, engineError: .portUnavailable)
        let log = String(decoding: try store.supportLogData(), as: UTF8.self)
        try checks.check(["wifiPermission", "allowed", "wifiNameAvailable", "portUnavailable", "failed"].allSatisfy(log.contains),
                         "the support export contains permission state and actionable event codes")
        try checks.check([privateSSID, privateHost, privateToken, office.name, proxy.name, office.id.uuidString, root.path]
            .allSatisfy { !log.contains($0) }, "the support export excludes identifiers, raw event messages, and secrets")
        store.factsMonitor.onWiFiChange?(.init(permission: .denied))
        try checks.check(store.wifiObservation == .init(permission: .denied),
                         "permission denial clears the visible SSID without switching tabs")
        try assertDormant(store, checks: &checks)
    }

    private static func checkReleaseUpdates(checks: inout Assertions) async throws {
        let key = Curve25519.Signing.PrivateKey()
        let repository = "test/veyra"
        let version = "0.6.10"
        let digest = String(repeating: "a", count: 64)
        let bytes = 40
        let manifestURL = "https://github.com/\(repository)/releases/download/v\(version)/veyra-update.json"
        let packageURL = "https://github.com/\(repository)/releases/download/v\(version)/Veyra-\(version).pkg"
        guard let channel = ReleaseUpdater.Channel(repository: repository, publicKey: key.publicKey.rawRepresentation.base64EncodedString()) else {
            throw CheckFailure(label: "valid update channel accepts fixture public key")
        }
        let updater = ReleaseUpdater(channel: channel, installedVersion: "0.6.9")
        let release = Data("""
        {"tag_name":"v\(version)","draft":false,"prerelease":false,"assets":[
            {"name":"veyra-update.json","browser_download_url":"\(manifestURL)"},
            {"name":"Veyra-\(version).pkg","browser_download_url":"\(packageURL)"}
        ]}
        """.utf8)
        let unsigned = ReleaseUpdater.Manifest(version: version, sha256: digest, bytes: bytes, signature: "")
        let signature = try key.signature(for: unsigned.signedBytes).base64EncodedString()
        let manifest = ReleaseUpdater.Manifest(version: version, sha256: digest, bytes: bytes, signature: signature)
        let manifestData = try JSONEncoder().encode(manifest)
        let candidate = try await updater.candidate(releaseData: release) { url in
            guard url.absoluteString == manifestURL else { throw CheckFailure(label: "wrong manifest path") }
            return manifestData
        }
        try checks.check(candidate?.url.absoluteString == packageURL && candidate?.manifest.version == version,
                         "a newer release with a signed manifest becomes an installable candidate")
        let state = candidate.map(ReleaseUpdateState.available)
        try checks.check(state?.candidate?.manifest.version == version && state?.busy == false,
                         "the update UI exposes an install action when a release is available")
        let current = ReleaseUpdater(channel: channel, installedVersion: version)
        let noUpdate = try await current.candidate(releaseData: release) { _ in throw CheckFailure(label: "current release should not fetch its manifest") }
        try checks.check(noUpdate == nil, "equal versions do not offer installation")
        let tampered = try JSONEncoder().encode(ReleaseUpdater.Manifest(version: version, sha256: digest, bytes: bytes + 1, signature: signature))
        do {
            _ = try await updater.candidate(releaseData: release) { _ in tampered }
            throw CheckFailure(label: "tampered update size was accepted")
        } catch ReleaseUpdater.UpdateError.untrustedPackage {
            try checks.check(true, "a tampered manifest cannot enable the install action")
        }
        let wrongPackage = Data(String(decoding: release, as: UTF8.self)
            .replacingOccurrences(of: packageURL, with: "https://example.invalid/unsafe.pkg").utf8)
        do {
            _ = try await updater.candidate(releaseData: wrongPackage) { _ in manifestData }
            throw CheckFailure(label: "a package outside the trusted GitHub path was accepted")
        } catch ReleaseUpdater.UpdateError.invalidRelease {
            try checks.check(true, "an asset outside the configured repository cannot be installed")
        }
    }

    private static func checkMonitoringPresentation(root: URL, checks: inout Assertions) throws {
        let app = MonitorApplication.resolve("/Applications/Browser Test.app/Contents/MacOS/Browser Test")
        let worker = MonitorApplication.resolve("/Applications/Browser Test.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper")
        try checks.check(app == worker && app.name == "Browser Test" && app.bundlePath == "/Applications/Browser Test.app",
                         "nested helpers display under the owning application with a short name")
        let node = ProxyEndpoint(name: "Readable name", host: "fixture.invalid")
        let store = makeStore("monitoring-labels", root: root, vault: MemoryVault(), initial: .init(proxies: [node]))
        let presentation = MonitorPresentation(store: store)
        let route = presentation.route(["proxy-" + node.id.uuidString, "automatic-group"])
        try checks.check(route.title == node.name && route.action == .proxy && presentation.route(["DIRECT"]).action == .direct,
                         "monitor route labels preserve the real node or direct outcome")
        let bindings = LoopbackPortConflict.lsofBindings("""
        p101
        cfixture owner
        f6
        n127.0.0.1:7890
        p102
        caccepted client
        f7
        n127.0.0.1:7890->127.0.0.1:65000
        f8
        n127.0.0.1:65001->127.0.0.1:7890
        p103
        cnot-loopback
        f9
        n192.0.2.1:7890
        """, ports: [7890])
        try checks.check(bindings.count == 1 && bindings.first?.pid == 101,
                         "only the local bound socket can nominate a process to stop")
    }

    private static func checkOfficeWiFiAndRuleTargets(root: URL, checks: inout Assertions) throws {
        let office = NetworkProfile(name: "Office")
        let away = NetworkProfile(name: "Away")
        var arrival = AutomationRule(name: "Existing office rule", profileID: office.id,
                                     conditions: .init(conditions: [.ssid("Office Test")]))
        arrival.context = .office
        let departure = AutomationRule(name: "Existing departure rule", context: .external, profileID: away.id)
        let custom = AutomationRule(name: "Wired only", profileID: office.id,
                                    conditions: .init(conditions: [.interface(.wired)]))
        let initial = AppConfiguration(profiles: [office, away], automations: [arrival, departure, custom])
        let store = makeStore("office-wifi-setup", root: root, vault: MemoryVault(), initial: initial)
        defer {
            store.factsMonitor.stop()
            store.automationDebounce?.cancel()
        }
        try checks.check(store.officeWiFiName == "Office Test", "the office setup reuses an existing Wi-Fi name")
        try checks.check(!store.saveOfficeWiFi("New Office", atOffice: office.id, away: office.id) && store.configuration.automations == initial.automations,
                         "office and away must link to distinct scenes")
        try checks.check(store.saveOfficeWiFi("New Office", atOffice: office.id, away: away.id) &&
                         store.configuration.preferences.automationEnabled, "one save enables the paired Wi-Fi setup")
        let saved = store.configuration.automations
        try checks.check(saved.map(\.id) == initial.automations.map(\.id) && saved.last == custom,
                         "quick setup updates the existing pair while preserving unrelated automation")
        let fromDisk = try ConfigurationStore(url: store.configurationStore.url).load()?.automations ?? []
        for (ssid, chosenScene) in [("New Office", office.id), ("Home Test", away.id), ("Mobile hotspot", away.id)] {
            let selected = AutomationMatcher.select(rules: fromDisk, profiles: [office, away], facts: .init(interface: .wifi, ssid: ssid))
            try checks.check(selected.profileID == chosenScene, "saved office pair handles the exact office and any other identified Wi-Fi")
        }
        let disconnected = AutomationMatcher.select(rules: fromDisk, profiles: [office, away], facts: .init(interface: .offline))
        try checks.check(disconnected.profileID == nil, "a disconnected Mac holds its scene")
        try checks.check(RuleTarget(.domain) == .domain && RuleTarget(.domainSuffix) == .domain && RuleTarget(.domainWildcard) == .domain &&
                         RuleTarget(.application) == .application && RuleTarget(.ipCIDR) == .ip,
                         "the rule categories group exact domains and suffix rules while keeping app and IP entries distinct")
        try checks.check(RuleEditor.ipRange("192.0.2.8") == "192.0.2.8/32" &&
                         RuleEditor.ipRange("2001:db8::7") == "2001:db8::7/128" &&
                         RuleEditor.ipRange("192.0.2.0/24") == "192.0.2.0/24",
                         "single IPs compile as one-host ranges while explicit ranges retain their prefix")
        try checks.check(RuleEditor.ipRange("192.168.0.0") == "192.168.0.0/24" &&
                         RuleEditor.ipRange("192.168.0.*") == "192.168.0.0/24" &&
                         RuleEditor.ipRange("192.168.*.*") == "192.168.0.0/16" &&
                         RuleEditor.ipRange("192.168.0.0/32") == "192.168.0.0/32" &&
                         RuleEditor.ipRange("192.*.0.*") == "192.*.0.*",
                         "IPv4 network shorthand expands to CIDR, keeps explicit masks and rejects non-contiguous wildcards")
    }

    private static func checkDefaultRulePlacement(root: URL, checks: inout Assertions) throws {
        let app = RoutingRule(name: "Existing app", priority: 10, match: .init(kind: .application,
            value: "org.example.existing", applicationBundlePath: "/Applications/Existing.app"))
        let domain = RoutingRule(name: "Imported hostname", priority: 11,
            match: .init(kind: .domainSuffix, value: "example.test"), action: .block)
        let fallback = RoutingRule(name: "Imported fallback", priority: 12, match: .init(kind: .all, value: "*"))
        let scene = NetworkProfile(name: "Imported scene", rules: [app, domain, fallback])
        let store = makeStore("rule-placement", root: root, vault: MemoryVault(),
                              initial: .init(profiles: [scene], selectedProfileID: scene.id))
        store.newRule(kind: .application)
        guard var draft = store.ruleToEdit else { throw CheckFailure(label: "missing application draft") }
        draft.name = "New app"
        draft.match = .init(kind: .application, value: "org.example.new", applicationBundlePath: "/Applications/New.app")
        try checks.check(store.saveRule(draft, placeByDefault: true) &&
                         store.sortedRules.map(\.id) == [app.id, draft.id, domain.id, fallback.id],
                         "new application rule precedes imported domain and catch-all even when priorities are consecutive")
        guard let savedProfile = store.profile else { throw CheckFailure(label: "missing saved scene") }
        let result = PolicyMatcher.evaluate(request: .init(domain: "api.example.test", application: "org.example.new"), profile: savedProfile)
        try checks.check(result.ruleID == draft.id && result.action == .direct,
                         "new application exception hits before a domain rule that would otherwise block it")
        store.newRule(kind: .domain)
        guard var domainDraft = store.ruleToEdit else { throw CheckFailure(label: "missing domain draft") }
        domainDraft.name = "New hostname"
        domainDraft.match.value = "new.example.invalid"
        try checks.check(store.saveRule(domainDraft, placeByDefault: true) &&
                         store.sortedRules.map(\.id) == [app.id, draft.id, domain.id, domainDraft.id, fallback.id],
                         "ordinary rules are inserted just before an existing catch-all")
        var manual = RoutingRule(name: "Manual priority", priority: 999, match: .init(kind: .domain, value: "manual.example.invalid"))
        try checks.check(store.saveRule(manual) && store.sortedRules.last?.priority == 999,
                         "explicit priority remains available")
        manual.priority = 1
        try checks.check(store.saveRule(manual, placeByDefault: true) && store.sortedRules.first?.id == manual.id,
                         "edits keep the chosen priority without reordering other entries")
        let priorOrder = store.sortedRules.map(\.id)
        try checks.check(!store.moveRule(draft.id, relativeTo: fallback.id, after: true, in: UUID()) &&
                         store.sortedRules.map(\.id) == priorOrder, "a stale drag from a different scene cannot reorder the current scene")
        try checks.check(store.moveRule(draft.id, relativeTo: fallback.id, after: true, in: scene.id) &&
                         store.sortedRules.map(\.id) == priorOrder.filter { $0 != draft.id } + [draft.id],
                         "dropping after a nonadjacent rule moves one item and preserves the others")
        try checks.check(store.moveRule(draft.id, relativeTo: priorOrder[0], after: false, in: scene.id) &&
                         store.sortedRules.first?.id == draft.id, "dropping before the first item makes it the first match")
        let persisted = try ConfigurationStore(url: store.configurationStore.url).load()
        try checks.check(persisted?.profiles.first?.rules.map(\.id) == store.sortedRules.map(\.id),
                         "the drag order survives reopening the scene")
    }

    private static func checkDomainWildcardRules(root: URL, checks: inout Assertions) throws {
        let rule = RoutingRule(name: "Subdomains only", priority: 10,
                               match: .init(kind: .domainWildcard, value: "*.Example.Com."), action: .block)
        let numbered = RoutingRule(name: "One character", priority: 20,
                                   match: .init(kind: .domainWildcard, value: "api?.other.test"), action: .block)
        let profile = NetworkProfile(name: "Wildcards", rules: [rule, numbered])
        let compiled = try ConfigurationCompiler.compile(profile: profile, proxies: [])
        try checks.check(compiled.mihomo.contains("DOMAIN-WILDCARD,*.example.com,REJECT") &&
                         compiled.mihomo.contains("DOMAIN-WILDCARD,api?.other.test,REJECT"),
                         "compiler normalizes wildcard patterns and emits native routing rules")
        for (host, shouldBlock) in [("www.example.com", true), ("node.eu.example.com", true), ("example.com", false),
                                    ("nonexample.com", false), ("api7.other.test", true), ("api77.other.test", false)] {
            try checks.check((PolicyMatcher.evaluate(request: .init(domain: host), profile: profile).action == .block) == shouldBlock,
                             "local wildcard matching agrees with the configured target for \(host)")
        }
        let fixture = makeStore("wildcard-rules", root: root, vault: MemoryVault(),
                                initial: .init(profiles: [NetworkProfile(id: profile.id, name: profile.name)], selectedProfileID: profile.id))
        try checks.check(fixture.saveRule(rule) &&
                         (try ConfigurationStore(url: fixture.configurationStore.url).load()?.profiles.first?.rules.first?.match) == rule.match,
                         "wildcard rule saves and loads through the normal workspace")
        var invalid = rule
        invalid.match.value = "*.example.com,REJECT"
        try checks.check(!fixture.saveRule(invalid), "wildcard validation rejects rule delimiters")
        let imported = try ClashMigrationParser.preview(text: "rules: ['DOMAIN-WILDCARD,*.example.invalid,DIRECT', 'MATCH,DIRECT']")
        try checks.check(imported.rules.first?.match?.kind == .domainWildcard && imported.rules.first?.issue == nil,
                         "Clash migration preserves wildcard routing")
    }

    private static func checkSubscriptionInputBoundary(root: URL, checks: inout Assertions) async throws {
        let vault = MemoryVault()
        let store = makeStore("subscription-input-boundary", root: root, vault: vault)
        let baseline = store.configuration
        let cases: [(String, String, SubscriptionInputError)] = [
            ("https://private-input.example.invalid/sub?token=PRIVATE-INPUT-TOKEN", "", .urlInName),
            ("普通订阅名称", "", .missingURL),
            ("普通订阅名称", "https://private-user:PRIVATE-INPUT-PASSWORD@private-input.example.invalid/sub", .invalidURL),
            ("bad\u{0001}name", "https://private-input.example.invalid/sub?token=PRIVATE-INPUT-TOKEN", .invalidName)
        ]
        for (name, address, failure) in cases {
            let fetched = await store.fetchSubscription(name: name, url: address)
            try checks.check(!fetched && store.importError == failure.localizedDescription, "subscription invalid input returns fixed input-stage validation message")
            try checks.check(store.pendingFetchTask == nil && store.pendingFetchID == nil && !store.importBusy, "invalid subscription input starts no request task")
            try checks.check(store.configuration == baseline && store.pendingNodeImport == nil && store.pendingSubscriptionURL == nil, "invalid subscription input preserves workspace and preview snapshots")
            try checks.check(vault.events.isEmpty && !FileManager.default.fileExists(atPath: store.configurationStore.url.path), "invalid subscription input touches neither vault nor configuration file")
            try checks.check(!["PRIVATE-INPUT-TOKEN", "PRIVATE-INPUT-PASSWORD", "private-input.example.invalid"].contains(where: { (store.importError ?? "").contains($0) }), "input validation error never copies private address, credentials or token")
        }
        try assertDormant(store, checks: &checks)
    }

    private static func checkClashFallbackInProduction(root: URL, checks: inout Assertions) async throws {
        let proxy = ProxyEndpoint(name: "Global default", host: "default.example.invalid")
        var configuration = AppConfiguration(proxies: [proxy])
        configuration.preferences.defaultProxySelection = .node(proxy.id)
        let store = AppStore(demoMode: false, configurationURL: path("production-clash-fallback", root: root),
                             initialConfiguration: configuration, credentials: MemoryVault(), managesSystemProxy: true)
        let preview = try ClashMigrationParser.preview(text: "rules: [ 'DOMAIN,local.example.invalid,DIRECT' ]")
        var review = ClashMigrationReview()
        review.acknowledgeDNSChange = true
        review.acknowledgeDefaultBlock = true
        let success = await store.commitClashMigration(preview, review: review, profileName: "Imported",
                                                       dnsResolvers: DNSPreset.ali.addresses, expectedBaseline: store.configuration)
        try checks.check(success, "production migration can import rules without a source MATCH")
        guard let imported = store.configuration.profiles.last else { throw CheckFailure(label: "missing production migration scene") }
        let effective = store.runtimeProfile(imported)
        try checks.check(PolicyMatcher.evaluate(request: .init(domain: "local.example.invalid"), profile: effective).action == .direct &&
                         PolicyMatcher.evaluate(request: .init(domain: "other.example.invalid"), profile: effective).action == .block,
                         "migration preserves an explicitly confirmed fallback with the global default proxy enabled")
        try assertDormant(store, checks: &checks)
    }

    private static func checkClashMigration(root: URL, checks: inout Assertions) async throws {
        let auth = "MIGRATION-APP-PRIVATE-AUTH"
        let obfs = "MIGRATION-APP-PRIVATE-OBFS"
        let text = """
        proxies:
          - {name: MigrationHY2, type: hysteria2, server: migration-hy2.example.invalid, port: 443, password: '\(auth)', obfs: salamander, obfs-password: '\(obfs)'}
        proxy-groups:
          - {name: Selected, type: select, proxies: [MigrationHY2, DIRECT]}
        dns: {nameserver: ['https://source-dns.example.invalid/query']}
        tun: {enable: true}
        rules:
          - DOMAIN,migration-private.example.invalid,Selected
          - IP-CIDR,10.0.0.0/8,DIRECT
          - MATCH,REJECT
        """
        let preview = try ClashMigrationParser.preview(text: text)
        let vault = MemoryVault()
        let store = makeStore("clash-migration", root: root, vault: vault)
        try checks.check(createProfile(store, name: "保留的原场景"), "migration integration starts with a real persisted original profile")
        guard let imported = preview.nodes.first?.imported else { throw CheckFailure(label: "migration HY2 fixture must decode") }
        var existing = imported.proxy
        existing.sourceID = nil
        existing.sourceIdentity = imported.identityKey // Reproduces a manual-import refresh identity collision.
        existing.credentialReference = "migration-old-auth"
        existing.obfsPasswordReference = "migration-old-obfs"
        var setup = store.configuration
        setup.proxies = [existing]
        let source = SubscriptionSource(name: "保留的订阅", displayHost: "source.example.invalid", urlReference: "migration-old-source")
        setup.subscriptions = [source]
        setup.automations = [.init(name: "保留的停用自动化", enabled: false, context: .external, profileID: setup.profiles[0].id)]
        setup.preferences.appearance = "dark"
        setup.preferences.manualProfileLockID = setup.profiles[0].id
        let prepared = await store.commitBulk(setup, newSecrets: ["migration-old-auth": "OLD-MIGRATION-AUTH", "migration-old-obfs": "OLD-MIGRATION-OBFS", "migration-old-source": "https://source.example.invalid/sub?token=OLD-MIGRATION-URL"])
        try checks.check(prepared, "migration fixture persists old manual-node refs, source, preferences and automation")
        let baseline = store.configuration
        let originalValues = vault.values
        let originalBytes = try Data(contentsOf: store.configurationStore.url)
        store.appliedProfile = baseline.profiles[0]
        store.appliedProxies = baseline.proxies
        store.appliedListeners = baseline.preferences.listeners
        let snapshotProfile = store.appliedProfile
        let snapshotNodes = store.appliedProxies
        let snapshotListeners = store.appliedListeners
        let previewEvents = vault.events.count
        try checks.check(preview.rules.count == 3 && preview.groups.count == 1 && preview.nodes.count == 1, "migration parses full nodes/groups/ordered-rule preview")
        try checks.check(store.configuration == baseline && vault.events.count == previewEvents && (try Data(contentsOf: store.configurationStore.url)) == originalBytes, "migration preview does not persist or access credentials")
        var review = ClashMigrationReview()
        review.acknowledgeDNSChange = true
        store.showClashMigration = true
        let unresolved = await store.commitClashMigration(preview, review: review, profileName: "迁移的新场景", dnsResolvers: ["tls://1.1.1.1"], expectedBaseline: baseline)
        try checks.check(!unresolved && store.configuration == baseline && vault.events.count == previewEvents && store.showClashMigration, "unknown select mapping blocks real app commit and keeps migration open before vault access")
        review.groupSelections[preview.groups[0].id] = preview.groups[0].members[0].id
        let committed = await store.commitClashMigration(preview, review: review, profileName: "迁移的新场景", dnsResolvers: ["tls://1.1.1.1"], expectedBaseline: baseline)
        try checks.check(committed && !store.showClashMigration && store.configuration.profiles.count == baseline.profiles.count + 1 && store.configuration.proxies.count == baseline.proxies.count + 1, "one explicit app confirmation appends fresh scene and node")
        let migrated = store.configuration.proxies.last!
        let profile = store.configuration.profiles.last!
        try checks.check(store.configuration.proxies[0] == existing && migrated.id != existing.id, "migration does not merge with or rotate same-identity existing manual node")
        try checks.check(migrated.sourceID == nil && migrated.sourceIdentity == nil && migrated.secretReferences.isDisjoint(with: existing.secretReferences), "fresh migrated nodes do not participate in future manual refresh identity matching")
        try checks.check(migrated.credentialReference != migrated.obfsPasswordReference && migrated.secretReferences.count == 2, "migration assigns independent fresh refs for both HY2 roles")
        try checks.check(migrated.credentialReference.flatMap { vault.values[$0] } == auth && migrated.obfsPasswordReference.flatMap { vault.values[$0] } == obfs, "migration bulk transaction stores both correct credential roles")
        try checks.check(originalValues.allSatisfy { vault.values[$0.key] == $0.value } && vault.values.count == originalValues.count + 2, "all old node and source secrets remain untouched")
        try checks.check(store.configuration.selectedProfileID == baseline.selectedProfileID && store.configuration.preferences == baseline.preferences && store.configuration.automations == baseline.automations && store.configuration.subscriptions == baseline.subscriptions, "migration preserves selection, preferences, automations and subscriptions exactly")
        try checks.check(store.configuration.profiles.dropLast() == baseline.profiles[...] && profile.defaultAction == .block && profile.dnsPolicies[0].publicResolvers == ["tls://1.1.1.1"], "old scenes are unchanged and only explicitly reviewed DNS belongs to new scene")
        try checks.check(profile.rules.map(\.priority) == [1, 2, 3] && profile.rules[0].proxyID == migrated.id && profile.rules[1].match.noResolve == false && profile.rules[2].match.kind == .all, "real migration commits original order, resolved fresh target, explicit false noResolve and MATCH")
        try checks.check(store.appliedProfile == snapshotProfile && store.appliedProxies == snapshotNodes && store.appliedListeners == snapshotListeners && store.runtimeStatus == nil, "migration never applies, switches or changes any runtime snapshot")
        let encoded = String(decoding: try Data(contentsOf: store.configurationStore.url), as: UTF8.self)
        try checks.check(!encoded.contains(auth) && !encoded.contains(obfs) && !preview.safeDiagnosticText.contains("migration-private"), "migration credentials stay out of persisted JSON and source rule values out of diagnostics")
        try checks.check(try ConfigurationStore(url: store.configurationStore.url).load() == store.configuration, "migration scene and refs round-trip through actual repository file")
        try assertDormant(store, checks: &checks)

        let beforeFailure = store.configuration
        let beforeFailureBytes = try Data(contentsOf: store.configurationStore.url)
        let beforeFailureValues = vault.values
        let beforeFailureEvents = vault.events.count
        vault.failOnSetAttempt(2)
        store.showClashMigration = true
        let failed = await store.commitClashMigration(preview, review: review, profileName: "不会保存的迁移场景", dnsResolvers: ["tls://1.1.1.1"], expectedBaseline: beforeFailure)
        let writes = Array(vault.events.dropFirst(beforeFailureEvents)).filter { $0 != "read" }
        try checks.check(!failed && writes == ["set", "set", "remove"], "migration second-secret failure compensates first successful fresh write")
        try checks.check(store.configuration == beforeFailure && vault.values == beforeFailureValues && (try Data(contentsOf: store.configurationStore.url)) == beforeFailureBytes, "migration failure preserves exact original bytes, workspace and all prior secrets")
        try checks.check(store.showClashMigration && !store.bulkCommitInFlight && store.bulkCommitTask == nil && ![auth, obfs].contains(where: { (store.saveError ?? "").contains($0) }), "failed migration leaves review open, clears tasks and redacts secret errors")
        try checks.check(store.appliedProfile == snapshotProfile && store.appliedProxies == snapshotNodes && store.appliedListeners == snapshotListeners, "failed migration does not disturb applied snapshots")
        vault.failOnSetAttempt(nil)
        var changedPreferences = store.configuration.preferences
        changedPreferences.showMenuBar.toggle()
        try checks.check(store.commitPreferences(changedPreferences), "stale migration fixture changes current configuration after preview")
        let current = store.configuration
        let staleEvents = vault.events.count
        let currentBytes = try Data(contentsOf: store.configurationStore.url)
        let stale = await store.commitClashMigration(preview, review: review, profileName: "过期迁移", dnsResolvers: ["tls://1.1.1.1"], expectedBaseline: beforeFailure)
        try checks.check(!stale && store.configuration == current && vault.events.count == staleEvents && (try Data(contentsOf: store.configurationStore.url)) == currentBytes, "stale migration baseline is rejected before vault operations or configuration overwrite")
        let staleBulk = await store.commitBulk(beforeFailure, newSecrets: ["must-not-write-stale-secret": auth], expectedBaseline: beforeFailure)
        try checks.check(!staleBulk && vault.events.count == staleEvents && store.bulkCommitTask == nil && !store.bulkCommitInFlight, "commitBulk itself compares baseline at entry before detached tasks and vault writes")
        try assertDormant(store, checks: &checks)

        let exclusionsVault = MemoryVault()
        let exclusionsStore = makeStore("clash-migration-exclusions", root: root, vault: exclusionsVault)
        let exclusions = try ClashMigrationParser.preview(text: "rules: ['NOT,((DOMAIN,private.example.invalid)),REJECT', 'MATCH,DIRECT']")
        var exclusionsReview = ClashMigrationReview()
        exclusionsReview.acknowledgeDNSChange = true
        exclusionsReview.excludedRuleIDs = [exclusions.rules[0].id]
        let unacknowledged = await exclusionsStore.commitClashMigration(exclusions, review: exclusionsReview, profileName: "排除复核场景", dnsResolvers: ["tls://1.1.1.1"], expectedBaseline: AppConfiguration())
        try checks.check(!unacknowledged && exclusionsVault.events.isEmpty && !FileManager.default.fileExists(atPath: exclusionsStore.configurationStore.url.path), "explicit exclusion without routing-change acknowledgement cannot persist even a secretless migration")
        exclusionsReview.acknowledgeRoutingChanges = true
        let acknowledged = await exclusionsStore.commitClashMigration(exclusions, review: exclusionsReview, profileName: "排除复核场景", dnsResolvers: ["tls://1.1.1.1"], expectedBaseline: AppConfiguration())
        try checks.check(acknowledged && exclusionsStore.configuration.profiles[0].rules.count == 1 && exclusionsStore.configuration.profiles[0].rules[0].enabled && exclusionsStore.configuration.profiles[0].rules[0].priority == 2, "reviewed unsupported exclusion creates only the kept enabled ordered rule")
        try checks.check(exclusionsStore.configuration.selectedProfileID == exclusionsStore.configuration.profiles[0].id &&
                         exclusionsVault.events.isEmpty, "first migration selects its initial scene and never accesses the vault for direct-only rules")
        try assertDormant(exclusionsStore, checks: &checks)
    }

    private static func checkNodeTestVersion(root: URL, checks: inout Assertions) throws {
        let store = makeStore("node-test-version", root: root, vault: MemoryVault())
        let old = ProxyEndpoint(name: "version fixture", host: "127.0.0.1", port: 18080, credentialReference: "old-local-reference")
        store.configuration = AppConfiguration(proxies: [old])
        store.appliedProxies = [old]
        store.runtimeStatus = EngineRuntimeStatus(state: .running)
        try checks.check(store.canReuseRunningProxy(old), "matching running node can be reused for its test")
        var changed = old
        changed.credentialReference = "new-local-reference"
        try checks.check(!store.canReuseRunningProxy(changed), "same-ID rotated credential must not test the old running snapshot")
        store.nodeTests[old.id] = NodeTestPresentation(testing: false, milliseconds: 23, testedProxy: old)
        try checks.check(store.nodeStatusText(old.id) == "23 ms", "test results identify their exact proxy configuration")
        store.configuration.proxies[0] = changed
        try checks.check(store.nodeStatusText(old.id) == "未测试", "changed node never displays stale measured latency")
        store.runtimeStatus = EngineRuntimeStatus(state: .stopped)
        try checks.check(!store.canReuseRunningProxy(old), "stopped runtime cannot supply a live node test")

        let hy2 = ProxyEndpoint(name: "HY2 version fixture", kind: .hysteria2, host: "version.example.invalid", port: 443,
                                credentialReference: "unchanged-auth-reference", options: ProxyOptions(hysteria2Obfs: .salamander),
                                obfsPasswordReference: "applied-obfs-reference")
        store.configuration.proxies = [hy2]
        store.appliedProxies = [hy2]
        store.runtimeStatus = EngineRuntimeStatus(state: .running)
        try checks.check(store.canReuseRunningProxy(hy2), "matching HY2 running snapshot can be reused without starting an engine")
        var changedObfs = hy2
        changedObfs.obfsPasswordReference = "rotated-obfs-reference"
        try checks.check(changedObfs.credentialReference == hy2.credentialReference && !store.canReuseRunningProxy(changedObfs), "same-ID obfs-only rotation cannot reuse applied node despite unchanged primary reference")
        store.nodeTests[hy2.id] = NodeTestPresentation(testing: false, milliseconds: 31, testedProxy: hy2)
        try checks.check(store.nodeStatusText(hy2.id) == "31 ms", "HY2 result belongs to the exact tested obfs reference")
        store.configuration.proxies[0] = changedObfs
        try checks.check(store.nodeStatusText(hy2.id) == "未测试", "obfs-only changes hide stale measured latency")
        store.runtimeStatus = EngineRuntimeStatus(state: .stopped)
        try assertDormant(store, checks: &checks)
    }

    /// Deliberately ignores cancellation until released, modelling bounded request/host cleanup.
    @MainActor
    private final class ConnectionGate {
        var arrivals = 0
        private var continuations: [CheckedContinuation<Void, Never>] = []
        func wait() async {
            arrivals += 1
            await withCheckedContinuation { continuations.append($0) }
        }
        func release() {
            let waiting = continuations
            continuations.removeAll()
            waiting.forEach { $0.resume() }
        }
    }

    private static func waitForConnection(_ label: String, _ predicate: () -> Bool) async throws {
        for _ in 0..<1_000 {
            if predicate() { return }
            try await Task.sleep(for: .milliseconds(1))
        }
        throw CheckFailure(label: "connection fixture timed out: " + label)
    }

    private static func connectionFixture(_ name: String, root: URL) -> AppStore {
        let node = ProxyEndpoint(name: "private connection fixture", host: "127.0.0.1", port: 18081,
                                 username: "fixture", credentialReference: "fixture-credential")
        let dns = DNSPolicy(name: "fixture DNS", domains: ["."], mode: .publicOnly, publicResolvers: ["tls://1.1.1.1"])
        let scene = NetworkProfile(name: "private connection scene", defaultAction: .proxy, defaultProxyID: node.id, dnsPolicies: [dns])
        let config = AppConfiguration(proxies: [node], profiles: [scene], selectedProfileID: scene.id)
        let store = makeStore(name, root: root, vault: MemoryVault(), initial: config)
        store.appliedProfile = scene
        store.appliedProxies = [node]
        store.appliedListeners = store.effectiveListeners
        store.runtimeStatus = EngineRuntimeStatus(state: .running, profileID: scene.id, generationID: UUID(), listeners: store.effectiveListeners)
        return store
    }

    private static func checkConnectionVerification(root: URL, checks: inout Assertions) async throws {
        let store = connectionFixture("connection-phases", root: root)
        let proxyGate = ConnectionGate(), routeGate = ConnectionGate()
        let date = Date(timeIntervalSince1970: 1_800_000_000)
        var targetAndNodeMatched = false
        var listenerMatched = false
        store.networkVerificationServices = NetworkVerificationServices(testProxy: { snapshot, proxy, url in
            targetAndNodeMatched = snapshot.profile == store.appliedProfile && snapshot.proxies == store.appliedProxies &&
                proxy.id == store.appliedProfile?.defaultProxyID && url.absoluteString == "https://www.google.com/generate_204"
            await proxyGate.wait()
            return 23
        }, verifyRoute: { port, url in
            listenerMatched = port == store.appliedListeners?.mixedPort && url.absoluteString == "https://www.google.com/generate_204"
            await routeGate.wait()
            return ProxyRouteVerification(latencyMilliseconds: 41, verifiedAt: date)
        })
        try checks.check(store.networkAccess.phase == .inactive && store.networkVerificationTask == nil, "launch never assumes local engine readiness is Internet connectivity")
        store.beginNetworkVerification()
        let verification = store.networkVerificationTask
        try checks.check(store.networkAccess.phase == .localReady && store.networkAccess.verifiedAt == nil, "explicit verification first publishes unverified local readiness")
        try await waitForConnection("proxy phase") { proxyGate.arrivals == 1 }
        try checks.check(store.networkAccess.phase == .verifyingProxy && store.networkAccess.isVerifying && targetAndNodeMatched, "proxy phase tests exact applied default proxy and Google target")
        proxyGate.release()
        try await waitForConnection("route phase") { routeGate.arrivals == 1 }
        try checks.check(store.networkAccess.phase == .verifyingRoute && store.networkAccess.verifiedAt == nil && listenerMatched, "proxy delay alone cannot mark connection verified; route uses applied mixed listener")
        routeGate.release()
        await verification?.value
        try checks.check(store.networkAccess.phase == .verifiedLocal && store.networkAccess.verifiedAt == date && store.networkAccess.proxyID == store.appliedProfile?.defaultProxyID, "only both real-request seam proofs publish timestamped local verification")
        try checks.check(store.networkAccess.title == "代理链路已验证" && store.networkAccess.detail.contains("浏览器") && store.networkAccess.detail.contains("系统网络未被接管"), "concise verified title retains explicit browser/system scope in its detail")
        try checks.check(store.nodeStatusText(store.appliedProxies[0].id) == "23 ms" && !store.hasPendingConnectionCleanup, "exact node receives measured nonzero delay and completed verification leaves no pending cleanup")
        store.configuration.preferences.appearance = "dark"
        try checks.check(store.networkAccess.phase == .verifiedLocal && store.networkAccess.verifiedAt == date, "appearance-only changes do not invalidate unchanged applied route evidence")
        try checks.check(AppStore.byteText(0) == "0 B" && AppStore.rateText(0) == "0 B/s", "real zero traffic uses numeric formatting rather than Zero KB text")
        try assertDormant(store, checks: &checks)

        for (index, error) in [ProxyRouteVerificationError.connectionFailed, .unexpectedResponse, .timedOut, .invalidTarget].enumerated() {
            let failed = connectionFixture("connection-failure-\(index)", root: root)
            let applied = failed.appliedProfile, listeners = failed.appliedListeners
            failed.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 29 }, verifyRoute: { _, _ in throw error })
            failed.beginNetworkVerification()
            await failed.networkVerificationTask?.value
            try checks.check(failed.networkAccess.phase == .failed && failed.networkAccess.verifiedAt == nil, "every closed route error fails connectivity proof")
            try checks.check(failed.runtimeStatus?.state == .running && failed.appliedProfile == applied && failed.appliedListeners == listeners, "Internet proof failure retains local core readiness and applied snapshot")
            try checks.check(failed.networkAccess.detail.contains("本地服务与已应用快照已保留") && failed.networkAccess.title != "已连接", "failed proof has fixed human explanation rather than fabricated connected state")
            try assertDormant(failed, checks: &checks)
        }
        let zero = connectionFixture("connection-zero-delay", root: root)
        var routeCalls = 0
        zero.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 0 }, verifyRoute: { _, _ in
            routeCalls += 1
            return ProxyRouteVerification(latencyMilliseconds: 1, verifiedAt: date)
        })
        zero.beginNetworkVerification()
        await zero.networkVerificationTask?.value
        try checks.check(zero.networkAccess.phase == .failed && routeCalls == 0 && zero.nodeTests.isEmpty, "zero is not invented as successful node latency")

        let direct = connectionFixture("connection-direct", root: root)
        direct.configuration.profiles[0].defaultAction = .direct
        direct.appliedProfile = direct.profile
        direct.appliedProxies = []
        direct.networkVerificationServices = zero.networkVerificationServices
        direct.beginNetworkVerification()
        try checks.check(direct.networkAccess.phase == .localReady && direct.networkVerificationTask == nil && direct.networkAccess.proxyID == nil, "default direct scene cannot publish proxy verification or start a probe")
        try checks.check(direct.networkAccess.detail.contains("默认直连") && direct.networkAccess.detail.contains("未验证代理链路"), "direct scene explicitly explains direct-only readiness")
        try assertDormant(direct, checks: &checks)
    }

    private static func checkConnectionVerificationRetries(root: URL, checks: inout Assertions) async throws {
        let recovering = connectionFixture("connection-retries", root: root)
        recovering.systemProxyEnabled = true
        let firstRetry = ConnectionGate()
        let generation = recovering.runtimeStatus?.generationID
        let scene = recovering.appliedProfile
        let verifiedAt = Date(timeIntervalSince1970: 1_800_000_000)
        var nodeCalls = 0, routeCalls = 0
        var delays: [Duration] = []
        recovering.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in
            nodeCalls += 1
            if nodeCalls == 1 { throw EngineRuntimeError.proxyProbeTimedOut }
            return 25
        }, verifyRoute: { _, _ in
            routeCalls += 1
            if routeCalls < 5 { throw ProxyRouteVerificationError.timedOut }
            return ProxyRouteVerification(latencyMilliseconds: 32, verifiedAt: verifiedAt)
        }, waitBeforeRetry: { delay in
            delays.append(delay)
            if delays.count == 1 { await firstRetry.wait() }
        })
        recovering.beginNetworkVerification(automaticallyRetry: true)
        defer { firstRetry.release(); recovering.networkVerificationTask?.cancel() }
        let verification = recovering.networkVerificationTask
        try await waitForConnection("retry after node timeout") { firstRetry.arrivals == 1 }
        try checks.check(recovering.networkAccess.phase == .retrying && recovering.networkAccess.verifiedAt == nil &&
                         routeCalls == 0, "a failed node check publishes retry status and does not fabricate route proof")
        firstRetry.release()
        await verification?.value
        try checks.check(delays == [.seconds(2), .seconds(5), .seconds(15), .seconds(60), .seconds(60)] &&
                         nodeCalls == 6 && routeCalls == 5, "automatic verification retries both layers with paced backoff capped at one minute")
        try checks.check(recovering.networkAccess.phase == .verifiedLocal && recovering.networkAccess.verifiedAt == verifiedAt &&
                         !recovering.hasPendingConnectionCleanup, "successful retry clears retry status and stops polling")
        try checks.check(recovering.systemProxyEnabled && recovering.runtimeStatus?.generationID == generation &&
                         recovering.appliedProfile == scene && recovering.runtimeTask == nil,
                         "retry keeps the existing system proxy, engine generation and applied scene")

        let canceled = connectionFixture("connection-retry-canceled", root: root)
        canceled.systemProxyEnabled = true
        let pendingRetry = ConnectionGate()
        var attempts = 0
        canceled.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 15 }, verifyRoute: { _, _ in
            attempts += 1
            throw ProxyRouteVerificationError.connectionFailed
        }, waitBeforeRetry: { _ in await pendingRetry.wait() })
        canceled.beginNetworkVerification(automaticallyRetry: true)
        defer { pendingRetry.release(); canceled.networkVerificationTask?.cancel() }
        let oldVerification = canceled.networkVerificationTask
        try await waitForConnection("pending retry before scene change") { pendingRetry.arrivals == 1 }
        canceled.invalidateNetworkVerification()
        pendingRetry.release()
        await oldVerification?.value
        try checks.check(attempts == 1 && canceled.networkAccess.phase == .localReady &&
                         canceled.networkAccess.verifiedAt == nil && !canceled.hasPendingConnectionCleanup,
                         "changing the applied context cancels its pending retry without restoring stale status")
    }

    private static func checkConnectionCancellationAndCleanup(root: URL, checks: inout Assertions) async throws {
        for variant in 0..<5 {
            let store = connectionFixture("connection-stale-\(variant)", root: root)
            let gate = ConnectionGate()
            var routeCalls = 0
            store.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in
                await gate.wait(); return 17
            }, verifyRoute: { _, _ in
                routeCalls += 1
                return ProxyRouteVerification(latencyMilliseconds: 19, verifiedAt: Date())
            })
            store.beginNetworkVerification()
            let old = store.networkVerificationTask
            try await waitForConnection("stale proxy entered") { gate.arrivals == 1 }
            switch variant {
            case 0: store.configuration.proxies[0].host = "127.0.0.2"
            case 1: store.configuration.proxies[0].credentialReference = "rotated-reference"
            case 2:
                try store.credentialVault.setPassword("private-memory-only-replacement", for: "fixture-credential")
                store.configurationCredentialsDidChange(references: ["fixture-credential"])
            case 3:
                let original = store.configuration
                store.configuration.proxies[0].port += 1
                store.configuration = original // Even an edit then revert must invalidate the old task.
            default: store.appliedRuntimeRevision = UUID()
            }
            gate.release()
            await old?.value
            try checks.check(store.networkAccess.phase != .verifiedLocal && store.networkAccess.verifiedAt == nil && routeCalls == 0, "same-ID node/credential/reverted-edit/applied-revision changes reject canceled old result")
            try checks.check(store.nodeTests.isEmpty && store.runtimeStatus?.state == .running, "stale node results cannot overwrite measured status or stop local core")
            _ = await store.cancelAndAwaitConnectionChecks()
        }

        let canceled = connectionFixture("connection-explicit-cancel", root: root)
        let cancelGate = ConnectionGate()
        canceled.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 31 }, verifyRoute: { _, _ in
            await cancelGate.wait(); return ProxyRouteVerification(latencyMilliseconds: 37, verifiedAt: Date())
        })
        canceled.startOrApply() // Identical applied configuration: reverify, never relaunch engines.
        try await waitForConnection("stable profile route") { cancelGate.arrivals == 1 }
        try checks.check(canceled.runtimeTask == nil && canceled.managedDriver == nil && canceled.networkAccess.phase == .verifyingRoute, "stable running Connect only reverifies and creates no engine operation")
        canceled.cancelRuntimeOperation()
        let cancelTask = canceled.connectionCancellationTask
        try checks.check(cancelTask != nil && canceled.hasPendingConnectionCleanup, "cancel retains cleanup ownership until request finishes")
        cancelGate.release()
        await cancelTask?.value
        try checks.check(canceled.networkAccess.phase == .localReady && canceled.networkAccess.verifiedAt == nil && canceled.runtimeStatus?.state == .running && !canceled.hasPendingConnectionCleanup, "explicit cancellation awaits request cleanup without fabricating proof or stopping core")

        let stopped = connectionFixture("connection-stop-waits", root: root)
        let stopGate = ConnectionGate()
        stopped.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 7 }, verifyRoute: { _, _ in
            await stopGate.wait(); return ProxyRouteVerification(latencyMilliseconds: 9, verifiedAt: Date())
        })
        stopped.beginNetworkVerification()
        try await waitForConnection("stop route entered") { stopGate.arrivals == 1 }
        stopped.stopManagedRuntime()
        let stop = stopped.runtimeTask
        try await waitForConnection("stop cancellation requested") { stopped.networkAccess.phase == .localReady }
        try checks.check(stopped.runtimeOperation && stopped.appliedProfile != nil && stopped.appliedListeners != nil, "stop cannot discard applied ownership before verification cleanup completes")
        stopGate.release()
        await stop?.value
        try checks.check(stopped.appliedProfile == nil && stopped.appliedListeners == nil && stopped.networkAccess.phase == .inactive && !stopped.hasPendingConnectionCleanup, "stop awaits verification and clears listener snapshot plus verified state")

        let quit = connectionFixture("connection-quit-waits", root: root)
        let route = ConnectionGate(), probe = ConnectionGate(), commit = ConnectionGate()
        quit.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 11 }, verifyRoute: { _, _ in
            await route.wait(); return ProxyRouteVerification(latencyMilliseconds: 13, verifiedAt: Date())
        })
        quit.beginNetworkVerification()
        try await waitForConnection("quit route entered") { route.arrivals == 1 }
        quit.nodeTestTasks[UUID()] = Task { await probe.wait() }
        quit.bulkCommitInFlight = true
        quit.bulkCommitTask = Task {
            await commit.wait()
            quit.bulkCommitInFlight = false
            return ConfigurationCommitResult()
        }
        let shutdown = Task { await quit.shutdownManagedRuntime() }
        try await waitForConnection("quit pending cleanup") { quit.shutdownInProgress && probe.arrivals == 1 && commit.arrivals == 1 }
        try checks.check(quit.appliedProfile != nil && quit.appliedListeners != nil && quit.hasPendingConnectionCleanup, "quit holds old applied ownership while verification and temporary-node cleanup are pending")
        route.release()
        await Task.yield()
        try checks.check(quit.appliedProfile != nil, "quit does not pass pending temporary-node cleanup")
        probe.release()
        await Task.yield()
        try checks.check(quit.appliedProfile != nil && quit.bulkCommitInFlight, "quit joins in-flight repository commit before clearing ownership")
        commit.release()
        let success = await shutdown.value
        try checks.check(success && quit.appliedProfile == nil && quit.appliedListeners == nil && quit.networkAccess.phase == .inactive && quit.networkAccess.verifiedAt == nil, "quit clears old connection evidence only after all cleanup has joined")
        try checks.check(!quit.hasPendingConnectionCleanup && quit.nodeTestTasks.isEmpty, "quit leaves no pending verification or temporary-node task")
    }

    private static func checkSelectedNodeFlow(root: URL, checks: inout Assertions) async throws {
        let store = connectionFixture("selected-node-flow", root: root)
        store.runtimeStatus = EngineRuntimeStatus(state: .stopped)
        store.appliedProfile = nil; store.appliedProxies = []; store.appliedListeners = nil
        let http = ProxyEndpoint(name: "selected HTTP fixture", kind: .http, host: "127.0.0.1", port: 18082)
        let explicit = RoutingRule(name: "explicit route stays fixed", priority: 10, match: RuleMatch(value: "private.example.invalid"), action: .proxy, proxyID: store.configuration.proxies[0].id)
        store.configuration.proxies.append(http)
        store.configuration.profiles[0].rules = [explicit]
        try checks.check(store.chooseProxyAndConnect(http.id), "stopped node selection commits selected default proxy")
        try checks.check(store.profile?.defaultProxyID == http.id && store.profile?.defaultProxyTCPOnly == true && store.profile?.rules == [explicit], "node selection updates only current default and HTTP TCP setting, not explicit rule routes")
        try checks.check(store.networkVerificationTask == nil && store.networkAccess.phase == .inactive, "selecting a node while disconnected starts no automatic probe")
        try assertDormant(store, checks: &checks)
        let saved = store.configuration
        let bytes = try Data(contentsOf: store.configurationStore.url)
        store.newProfile()
        try checks.check(store.profileToEdit?.defaultProxyID == http.id && store.profileToEdit?.defaultAction == .proxy && store.profileToEdit?.defaultProxyTCPOnly == true, "new scene draft inherits the single current selected-node source")
        try checks.check(store.configuration == saved && (try Data(contentsOf: store.configurationStore.url)) == bytes && store.networkVerificationTask == nil, "new scene inheritance remains a draft and does not save or connect")
        store.runtimeOperation = true
        try checks.check(!store.chooseProxyAndConnect(store.configuration.proxies[0].id) && store.configuration == saved, "busy node-selection transaction does not persist a competing selection")
        store.runtimeOperation = false
        store.shutdownInProgress = true
        try checks.check(!store.chooseProxyAndConnect(store.configuration.proxies[0].id), "shutdown blocks new selected-node transaction")
        store.shutdownInProgress = false

        let previous = store.profile!
        try checks.check(store.chooseProxy(store.configuration.proxies[0].id), "failed-apply fixture prepares a different default")
        let candidate = store.configuration
        let candidateSelectionRevision = store.defaultProxySelectionRevision
        store.restoreDefaultProxyAfterFailedApply(previous: previous, expectedCandidate: candidate,
                                                 expectedSelectionRevision: candidateSelectionRevision)
        try checks.check(store.profile?.defaultProxyID == previous.defaultProxyID && store.profile?.rules == [explicit], "failed-apply compensation restores only previous default fields")
        try checks.check(store.chooseProxy(store.configuration.proxies[0].id), "stale compensation fixture prepares a new candidate")
        let stale = store.configuration
        let staleSelectionRevision = store.defaultProxySelectionRevision
        store.configuration.profiles[0].name = "concurrent edit must survive"
        let edited = store.configuration
        store.restoreDefaultProxyAfterFailedApply(previous: previous, expectedCandidate: stale,
                                                 expectedSelectionRevision: staleSelectionRevision)
        try checks.check(store.configuration == edited && store.notice.contains("当前编辑内容未被覆盖"), "failed switch never overwrites concurrent workspace edits with an old snapshot")
        try assertDormant(store, checks: &checks)
    }

    private static func checkSelectionProofRollback(root: URL, checks: inout Assertions) async throws {
        for variant in 0..<3 {
            let store = connectionFixture("selection-proof-rollback-\(variant)", root: root)
            let oldProfile = store.appliedProfile!, oldProxies = store.appliedProxies, oldListeners = store.appliedListeners!
            let token = ManagedEngineToken(hostSessionID: UUID(), generationID: UUID())
            let frozen = MemoryCredentialVault()
            try frozen.setPassword("old-private-memory-value", for: "fixture-credential")
            let previous = NetworkAppliedSnapshot(engine: .managed(token), profile: oldProfile, proxies: oldProxies,
                                                   listeners: oldListeners, credentials: frozen, credentialRevision: store.appliedCredentialRevision)
            let replacement = ProxyEndpoint(name: "unreachable replacement fixture", host: "127.0.0.2", port: 18083)
            store.configuration.proxies.append(replacement)
            try checks.check(store.chooseProxy(replacement.id), "proof rollback fixture saves a replacement default without starting engines")
            let request = NetworkSelectionRollbackRequest(previousSelection: oldProfile, expectedCandidate: store.configuration,
                                                        expectedSelectionRevision: store.defaultProxySelectionRevision)
            store.appliedProfile = store.profile
            store.appliedProxies = [replacement]
            store.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 43 }, verifyRoute: { _, _ in throw ProxyRouteVerificationError.connectionFailed })
            store.beginNetworkVerification()
            await store.networkVerificationTask?.value
            try checks.check(store.networkAccess.phase == .failed, "replacement-node fixture actually reaches failed route proof")
            var exactToken = false
            store.networkSnapshotRestore = { snapshot in
                if case .managed(let received) = snapshot {
                    exactToken = received.hostSessionID == token.hostSessionID && received.generationID == token.generationID
                }
                if variant == 2 { throw EngineRuntimeError.snapshotUnavailable }
            }
            if variant == 1 { store.configuration.profiles[0].name = "concurrent edited name survives rollback" }
            let edited = store.configuration
            let restored = await store.restoreConnectionAfterFailedSelection(previous, request: request, driver: nil)
            try checks.check(exactToken, "Internet-failure rollback uses frozen generation token rather than recompiling/rereading credentials")
            if variant == 2 {
                try checks.check(!restored && store.networkAccess.phase == .failed && store.appliedProxies == [replacement], "unconfirmed runtime restore cannot claim old snapshot is active")
                try checks.check(store.errorMessage?.contains("未宣称节点切换已完整回滚") == true && store.configuration == edited, "restore failure retains explicit diagnostic failure and never falsely compensates saved selection")
            } else {
                try checks.check(restored && store.appliedProfile == oldProfile && store.appliedProxies == oldProxies && store.appliedListeners == oldListeners, "proof failure restores the entire old app applied snapshot after runtime acknowledgement")
                try checks.check(store.appliedCredentialVault === frozen && (try store.appliedCredentialVault?.password(for: "fixture-credential")) == "old-private-memory-value", "rollback retains original credential snapshot without accessing current vault")
                try checks.check(store.networkAccess.phase == .localReady && store.networkAccess.verifiedAt == nil && store.networkAccess.detail.contains("原出口尚未重新验证"), "restored generation never inherits stale old Internet verification")
                if variant == 0 {
                    try checks.check(store.profile?.defaultProxyID == oldProfile.defaultProxyID, "failed replacement proof compensates unchanged saved default selection")
                } else {
                    try checks.check(store.configuration == edited && store.profile?.defaultProxyID == replacement.id, "runtime rollback preserves concurrent editing changes and exposes unapplied selection")
                }
            }
            try assertDormant(store, checks: &checks)
        }
    }

    private static func checkConnectionRouteProjection(root: URL, checks: inout Assertions) async throws {
        for variant in 0..<5 {
            let store = connectionFixture("route-projection-cosmetic-\(variant)", root: root)
            let unrelated = NetworkProfile(name: "unrelated scene", defaultAction: .direct)
            store.configuration.profiles.append(unrelated)
            store.configuration.proxies.append(ProxyEndpoint(name: "unrelated endpoint", host: "127.0.0.7"))
            store.configuration.profiles[0].rules = [RoutingRule(name: "rule display name", priority: 1, match: RuleMatch(value: "fixture.invalid"))]
            store.appliedProfile = store.profile
            let gate = ConnectionGate()
            store.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 7 }, verifyRoute: { _, _ in
                await gate.wait()
                return ProxyRouteVerification(latencyMilliseconds: 11, verifiedAt: Date())
            })
            store.beginNetworkVerification()
            let proof = store.networkVerificationTask
            try await waitForConnection("cosmetic proof suspended") { gate.arrivals == 1 }
            let revision = store.configurationRevision
            switch variant {
            case 0:
                store.configuration.profiles[0].name = "new display name"
                store.configuration.profiles[0].icon = "leaf"
                store.configuration.profiles[0].tint = "green"
            case 1:
                store.configuration.profiles[0].rules[0].name = "renamed rule"
                store.configuration.profiles[0].dnsPolicies[0].name = "renamed DNS"
            case 2:
                store.configuration.profiles[1].defaultAction = .block
                store.configuration.proxies[1].host = "127.0.0.8"
                store.configuration.proxies[1].credentialReference = "unrelated-fixture-reference"
                store.configurationCredentialsDidChange(references: ["unrelated-fixture-reference"])
                store.configuration.proxies.reverse()
            case 3:
                store.configuration.proxies[0].name = "renamed node"
                store.configuration.proxies[0].sourceID = UUID()
                store.configuration.proxies[0].sourceIdentity = "display-source-identity"
            default: store.configuration.preferences.appearance = "dark"
            }
            try checks.check(store.configurationRevision == revision && store.networkAccess.phase == .verifyingRoute, "cosmetic/unrelated edits do not cancel relevant suspended route proof")
            gate.release()
            await proof?.value
            try checks.check(store.networkAccess.phase == .verifiedLocal, "cosmetic projection preserves valid in-flight Internet proof")
        }
        for variant in 0..<4 {
            let store = connectionFixture("route-projection-relevant-\(variant)", root: root)
            store.configuration.profiles[0].rules = [RoutingRule(name: "route", priority: 1, match: RuleMatch(value: "fixture.invalid"))]
            store.appliedProfile = store.profile
            let gate = ConnectionGate()
            store.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 13 }, verifyRoute: { _, _ in
                await gate.wait()
                return ProxyRouteVerification(latencyMilliseconds: 17, verifiedAt: Date())
            })
            store.beginNetworkVerification()
            let proof = store.networkVerificationTask
            try await waitForConnection("relevant proof suspended") { gate.arrivals == 1 }
            let revision = store.configurationRevision
            switch variant {
            case 0: store.configuration.profiles[0].rules[0].match.value = "changed.fixture.invalid"
            case 1: store.configuration.profiles[0].dnsPolicies[0].publicResolvers = ["tls://8.8.8.8"]
            case 2: store.configuration.profiles[0].defaultProxyTCPOnly.toggle()
            default: store.configuration.preferences.listeners.mixedPort += 1
            }
            try checks.check(store.configurationRevision != revision && store.networkAccess.phase == .localReady, "actual rules/DNS/default/listener edits invalidate relevant proof")
            gate.release()
            await proof?.value
            try checks.check(store.networkAccess.phase != .verifiedLocal && store.networkAccess.verifiedAt == nil, "relevant route changes reject a formerly suspended proof result")
        }
    }

    private static func checkSelectionIntentRevision(root: URL, checks: inout Assertions) async throws {
        for variant in 0..<2 {
            let store = connectionFixture("selection-intent-revision-\(variant)", root: root)
            let original = store.appliedProfile!, originalProxies = store.appliedProxies
            let replacement = ProxyEndpoint(name: "candidate node", host: "127.0.0.9")
            store.configuration.proxies.append(replacement)
            try checks.check(store.chooseProxy(replacement.id), "selection intent fixture saves candidate")
            let request = NetworkSelectionRollbackRequest(previousSelection: original, expectedCandidate: store.configuration,
                                                         expectedSelectionRevision: store.defaultProxySelectionRevision)
            let old = NetworkAppliedSnapshot(engine: .managed(ManagedEngineToken(hostSessionID: UUID(), generationID: UUID())),
                                             profile: original, proxies: originalProxies, listeners: store.appliedListeners!,
                                             credentials: nil, credentialRevision: store.appliedCredentialRevision)
            store.appliedProfile = store.profile
            store.appliedProxies = [replacement]
            let gate = ConnectionGate()
            store.networkVerificationServices = NetworkVerificationServices(testProxy: { _, _, _ in 19 }, verifyRoute: { _, _ in
                await gate.wait(); throw ProxyRouteVerificationError.connectionFailed
            })
            store.beginNetworkVerification()
            let proof = store.networkVerificationTask
            try await waitForConnection("selection intent proof suspended") { gate.arrivals == 1 }
            if variant == 0 {
                try checks.check(store.chooseProxy(original.defaultProxyID!) && store.chooseProxy(replacement.id), "default edit then revert returns candidate values while proof is suspended")
            } else {
                try checks.check(store.chooseProxy(replacement.id), "same-candidate explicit acceptance succeeds without a configuration-value change")
            }
            try checks.check(store.configuration == request.expectedCandidate && store.defaultProxySelectionRevision != request.expectedSelectionRevision, "selection revision detects ABA and explicit same-value acceptance despite equal candidate values")
            gate.release()
            await proof?.value
            store.networkSnapshotRestore = { _ in }
            let restored = await store.restoreConnectionAfterFailedSelection(old, request: request, driver: nil)
            try checks.check(restored && store.appliedProfile == original && store.profile?.defaultProxyID == replacement.id, "old runtime snapshot may restore but compensation cannot overwrite newer explicit candidate selection")
            try checks.check(store.notice.contains("当前编辑内容未被覆盖"), "selection-token mismatch explains preserved newer intent")

            let revision = store.defaultProxySelectionRevision
            let originalFile = store.configurationStore.url.deletingLastPathComponent().appendingPathComponent("intent-original.json")
            try FileManager.default.moveItem(at: store.configurationStore.url, to: originalFile)
            try FileManager.default.createSymbolicLink(at: store.configurationStore.url, withDestinationURL: originalFile)
            try checks.check(!store.chooseProxy(original.defaultProxyID!) && store.defaultProxySelectionRevision == revision, "failed selection save does not record accepted selection intent")
            try FileManager.default.removeItem(at: store.configurationStore.url)
            try FileManager.default.moveItem(at: originalFile, to: store.configurationStore.url)
        }
    }

    private struct CheckFailure: Error, LocalizedError {
        var label: String
        var errorDescription: String? { "Product app check failed: " + label }
    }

    private struct Assertions {
        var count = 0
        mutating func check(_ value: @autoclosure () throws -> Bool, _ label: String) throws {
            guard try value() else { throw CheckFailure(label: label) }
            count += 1
        }
    }

    private final class MemoryVault: CredentialVault, @unchecked Sendable {
        private let lock = NSLock()
        private var storage: [String: String] = [:]
        private var operations: [String] = []
        private var rejectWrites = false
        private var rejectedSetAttempt: Int?
        private var setAttempts = 0
        var values: [String: String] { lock.withLock { storage } }
        var events: [String] { lock.withLock { operations } }
        func failWrites(_ value: Bool) { lock.withLock { rejectWrites = value } }
        func failOnSetAttempt(_ attempt: Int?) {
            lock.withLock { rejectedSetAttempt = attempt; setAttempts = 0 }
        }
        func password(for reference: String) throws -> String? {
            lock.withLock { operations.append("read"); return storage[reference] }
        }
        func setPassword(_ password: String, for reference: String) throws {
            try lock.withLock {
                operations.append("set")
                setAttempts += 1
                guard !rejectWrites, rejectedSetAttempt != setAttempts else { throw CheckFailure(label: "injected vault write failure") }
                storage[reference] = password
            }
        }
        func removePassword(for reference: String) throws {
            lock.withLock { operations.append("remove"); storage[reference] = nil }
        }
    }

    private static func temporaryRoot() throws -> URL {
        guard let canonical = realpath(FileManager.default.temporaryDirectory.path, nil) else {
            throw CheckFailure(label: "POSIX realpath for temporary directory")
        }
        defer { free(canonical) }
        let root = URL(fileURLWithPath: String(cString: canonical), isDirectory: true)
            .appendingPathComponent("VeyraProductChecks-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        return root
    }

    private static func path(_ name: String, root: URL) -> URL {
        root.appendingPathComponent(name, isDirectory: true).appendingPathComponent("configuration.json")
    }

    private static func makeStore(_ name: String, root: URL, vault: MemoryVault,
                                  demo: Bool = false, initial: AppConfiguration? = nil) -> AppStore {
        AppStore(demoMode: demo, configurationURL: path(name, root: root), initialConfiguration: initial, credentials: vault)
    }

    private static func createProfile(_ store: AppStore, name: String = "自由命名的私人场景") -> Bool {
        store.createInitialProfile(name: name, icon: "network", proxy: nil, password: "", dnsResolvers: ["tls://1.1.1.1"])
    }

    private static func assertDormant(_ store: AppStore, checks: inout Assertions) throws {
        try checks.check(store.managedDriver == nil && store.runtimeTask == nil && store.runtimeMonitor == nil, "no managed engine task was created")
        try checks.check(!store.servicesStarted && store.subscriptionMonitor == nil && store.automationDebounce == nil, "no background services or automation were started")
    }

    private static func checkFirstRunAndDrafts(root: URL, checks: inout Assertions) throws {
        let vault = MemoryVault()
        let store = makeStore("first-run", root: root, vault: vault)
        try checks.check(store.configuration == AppConfiguration(), "first run is empty, not example data")
        try checks.check(store.needsSetup && !store.isReadOnly && !store.isSampleWorkspace, "first run exposes writable setup")
        try checks.check(!FileManager.default.fileExists(atPath: store.configurationStore.url.path) && vault.events.isEmpty, "first run writes neither configuration nor vault")
        try checks.check(createProfile(store, name: "  我的自定义场景 · 旅行  "), "createInitialProfile accepts an arbitrary name")
        try checks.check(store.profile?.name == "我的自定义场景 · 旅行" && store.configuration.profiles.count == 1, "custom initial profile is selected and trimmed")
        try checks.check(try ConfigurationStore(url: store.configurationStore.url).load() == store.configuration, "initial profile is persisted")
        try checks.check(vault.events.isEmpty, "direct initial profile does not access credentials")
        let baseline = store.configuration
        let baselineBytes = try Data(contentsOf: store.configurationStore.url)
        var draft = store.profile!
        draft.name = "尚未保存的场景草稿"
        store.profileToEdit = draft
        // Replace only this test-owned destination with an unsafe entry to force a real save failure.
        let original = store.configurationStore.url.deletingLastPathComponent().appendingPathComponent("original.json")
        try FileManager.default.moveItem(at: store.configurationStore.url, to: original)
        try FileManager.default.createSymbolicLink(at: store.configurationStore.url, withDestinationURL: original)
        try checks.check(!store.saveProfile(draft), "unsafe destination makes profile save fail")
        try checks.check(store.configuration == baseline && store.profileToEdit == draft && store.saveError != nil, "failed profile save preserves workspace and editor draft")
        try checks.check(try Data(contentsOf: original) == baselineBytes, "failed profile save preserves original bytes")
        var prefs = baseline.preferences
        prefs.appearance = "dark"
        try checks.check(!store.commitPreferences(prefs) && store.configuration.preferences == baseline.preferences && store.appearance == baseline.preferences.appearance, "failed preferences save preserves live and persisted preferences")
        try checks.check(vault.events.isEmpty, "file save failure without secret changes does not access vault")
        try FileManager.default.removeItem(at: store.configurationStore.url)
        try FileManager.default.moveItem(at: original, to: store.configurationStore.url)
        try assertDormant(store, checks: &checks)
    }

    private static func checkDemoAndPaste(root: URL, checks: inout Assertions) async throws {
        let demoVault = MemoryVault()
        let demo = makeStore("demo", root: root, vault: demoVault, demo: true, initial: AppConfiguration())
        var prefs = demo.configuration.preferences
        prefs.appearance = "dark"
        prefs.showMenuBar = false
        try checks.check(demo.commitPreferences(prefs) && demo.appearance == "dark", "demo preferences update only the sample workspace")
        let node = ProxyEndpoint(name: "sample node", host: "node.example.invalid")
        try checks.check(demo.saveProxy(node, password: "demo-private-password"), "demo node password is accepted in sample memory")
        try checks.check(demoVault.events.isEmpty && !demo.sampleSecrets.isEmpty, "demo does not read or write injected vault")
        try checks.check(!FileManager.default.fileExists(atPath: demo.configurationStore.url.path), "demo does not write configuration")
        demo.startOrApply()
        try checks.check(demo.errorMessage != nil, "demo runtime start is refused")
        try assertDormant(demo, checks: &checks)

        let vault = MemoryVault()
        let store = makeStore("paste", root: root, vault: vault)
        let secret = "paste-only-private-password"
        let text = "trojan://\(secret)@node.example.invalid:443?security=tls&sni=node.example.invalid#Pasted"
        store.previewNodeText(text)
        let previewID = store.pendingNodeImport?.id
        try checks.check(previewID != nil && store.pendingNodeImport?.nodes.count == 1 && store.importError == nil, "paste creates a node preview")
        try checks.check(store.configuration == AppConfiguration() && vault.events.isEmpty, "preview does not commit workspace or secrets")
        let failedName = await store.confirmNodeImport(profileName: "", dnsResolvers: ["tls://1.1.1.1"])
        try checks.check(!failedName && store.pendingNodeImport?.id == previewID && store.configuration == AppConfiguration(), "missing initial profile name keeps preview and empty workspace")
        vault.failWrites(true)
        let failedSave = await store.confirmNodeImport(profileName: "粘贴建立的场景", dnsResolvers: ["tls://1.1.1.1"])
        try checks.check(!failedSave && store.pendingNodeImport?.id == previewID && store.configuration == AppConfiguration(), "failed async import keeps preview draft and workspace")
        try checks.check(vault.values.isEmpty && !FileManager.default.fileExists(atPath: store.configurationStore.url.path), "failed async import leaves no secrets or config")
        vault.failWrites(false)
        let imported = await store.confirmNodeImport(profileName: "粘贴建立的场景", dnsResolvers: ["tls://1.1.1.1"])
        try checks.check(imported && store.pendingNodeImport == nil && store.configuration.proxies.count == 1, "async confirmation commits nodes and clears preview")
        try checks.check(store.profile?.name == "粘贴建立的场景" && store.profile?.defaultProxyID == store.configuration.proxies.first?.id, "paste import creates selected proxy profile")
        let reference = store.configuration.proxies.first?.credentialReference
        try checks.check(reference != nil && reference.flatMap { vault.values[$0] } == secret, "node secret is stored only by opaque vault reference")
        let bytes = try Data(contentsOf: store.configurationStore.url)
        try checks.check(!String(decoding: bytes, as: UTF8.self).contains(secret), "node secret is absent from JSON")
        try checks.check(try ConfigurationStore(url: store.configurationStore.url).load() == store.configuration, "async imported workspace round trips")
        try checks.check(!store.importBusy && !store.bulkCommitInFlight, "async import clears busy flags")
        try assertDormant(store, checks: &checks)
    }

    private enum ImportDiagnosticFixture {
        static let uuid = "12345678-1234-4234-8234-123456789ABC"
        static let password = "diagnostic-private-password"
        static let server = "diagnostic-node.example.invalid"
        static let name = "DiagnosticPrivateNodeName"
        static let fullURL = "https://diagnostic-source.example.invalid/sub?token=diagnostic-private-url-token"
        static let rejectedYAML = """
        proxies:
          - {name: \(name), type: vless, server: \(server), port: 443, uuid: \(uuid), tls: true, spx: '\(fullURL)'}
          - {name: 'password=\(password)', type: trojan, server: \(server), port: 443, password: \(password), skip-cert-verify: true}
        """
        static let goodYAML = """
        proxies:
          - {name: PersistentOptions, type: vless, server: options-node.example.invalid, port: 443, uuid: \(uuid), tls: true, udp: false, flow: ''}
        """
        static let sensitiveMarkers = [uuid, password, server, name, fullURL, "diagnostic-private-url-token"]
    }

    private static func checkFocusedImportDiagnostics(root: URL, checks: inout Assertions) async throws {
        let fixtures: [(String, NodeImportDiagnosticKind)] = [
            (ImportDiagnosticFixture.rejectedYAML, .nodes), ("ss://bad", .nodes),
            ("", .emptyResponse), ("<html><title>Login</title>diagnostic-private-url-token</html>", .htmlResponse)
        ]
        for (index, fixture) in fixtures.enumerated() {
            let vault = MemoryVault()
            let store = makeStore("rejected-paste-\(index)", root: root, vault: vault)
            let files = try FileManager.default.subpathsOfDirectory(atPath: root.path).sorted()
            store.previewNodeText(fixture.0)
            guard let preview = store.pendingNodeImport else { throw CheckFailure(label: "bad paste retains a diagnostic preview rather than discarding all rejections") }
            try checks.check(!preview.canImport && preview.nodes.isEmpty && preview.diagnosticKind == fixture.1, "bad paste is a visible noncommittable preview")
            if index == 0 {
                try checks.check(preview.candidateCount == 2 && preview.rejectedCount == 2 && preview.issues.count == 2, "all-rejected store preview retains full candidate/rejection counts and issues")
                try checks.check(preview.safeDiagnosticText.contains("spx") && preview.safeDiagnosticText.contains("insecure"), "store preview retains specific static rejection reasons")
                for marker in ImportDiagnosticFixture.sensitiveMarkers {
                    try checks.check(!preview.safeDiagnosticText.contains(marker) && !preview.summary.contains(marker), "copyable store diagnostics omit UUID/password/URL/server/node-name fixture values")
                }
            }
            try checks.check(store.configuration == AppConfiguration() && vault.events.isEmpty, "bad paste preview does not create workspace data or access credentials")
            let confirmed = await store.confirmNodeImport(profileName: "不得创建的场景", dnsResolvers: ["tls://1.1.1.1"])
            try checks.check(!confirmed && store.pendingNodeImport?.id == preview.id && store.importError == preview.summary, "noncommittable confirmation fails with fixed summary and retains review")
            try checks.check(store.configuration.profiles.isEmpty && store.configuration.proxies.isEmpty && store.configuration.subscriptions.isEmpty && store.configuration.selectedProfileID == nil, "rejected confirmation creates no profile/node/subscription or selection")
            try checks.check(vault.events.isEmpty && vault.values.isEmpty && !FileManager.default.fileExists(atPath: store.configurationStore.url.path), "rejected confirmation neither writes vault nor creates configuration")
            try checks.check(try FileManager.default.subpathsOfDirectory(atPath: root.path).sorted() == files, "rejected confirmation leaves the entire test-owned file tree unchanged")
            try checks.check(!store.importBusy && !store.bulkCommitInFlight, "rejected confirmation does not leave busy state")
            try assertDormant(store, checks: &checks)
        }

        let vault = MemoryVault()
        let store = makeStore("option-paste", root: root, vault: vault)
        store.previewNodeText(ImportDiagnosticFixture.goodYAML)
        try checks.check(store.pendingNodeImport?.canImport == true && store.pendingNodeImport?.nodes.first?.proxy.options?.udp == false && store.pendingNodeImport?.nodes.first?.proxy.options?.flow == nil, "paste preview preserves explicit UDP false and normalizes exact empty flow")
        let imported = await store.confirmNodeImport(profileName: "选项持久化场景", dnsResolvers: ["tls://1.1.1.1"])
        try checks.check(imported && store.configuration.proxies.count == 1 && store.configuration.proxies[0].options?.udp == false && store.configuration.proxies[0].options?.flow == nil, "confirmed import preserves UDP false and nil flow in live configuration")
        let persisted = try ConfigurationStore(url: store.configurationStore.url).load()
        try checks.check(persisted == store.configuration && persisted?.proxies.first?.options?.udp == false && persisted?.proxies.first?.options?.flow == nil, "saved and reloaded workspace preserves UDP false without invalid empty flow")
        let reference = store.configuration.proxies.first?.credentialReference
        try checks.check(reference.flatMap { vault.values[$0] } == ImportDiagnosticFixture.uuid, "option fixture UUID is committed only to injected memory vault")
        let encoded = String(decoding: try Data(contentsOf: store.configurationStore.url), as: UTF8.self)
        try checks.check(!encoded.contains(ImportDiagnosticFixture.uuid), "option fixture UUID is absent from persisted JSON")
        try assertDormant(store, checks: &checks)
    }

    private static func checkReferences(root: URL, checks: inout Assertions) throws {
        let vault = MemoryVault()
        let store = makeStore("references", root: root, vault: vault)
        try checks.check(createProfile(store), "reference fixture profile created")
        let node = ProxyEndpoint(name: "referenced node", host: "node.example.invalid")
        try checks.check(store.saveProxy(node, password: "reference-fixture-secret") && store.chooseProxy(node.id), "reference fixture node is selected")
        let baseline = store.configuration
        try checks.check(!store.deleteProxy(node.id) && store.configuration == baseline && store.saveError != nil, "default-route reference protects node deletion")
        let dns = store.profile!.dnsPolicies[0]
        let rule = RoutingRule(name: "disabled reference", enabled: false, priority: 10, match: RuleMatch(value: "internal.example.invalid"), action: .proxy, proxyID: node.id, dnsPolicyID: dns.id)
        try checks.check(store.saveRule(rule), "disabled reference rule saved")
        try checks.check(store.updateProfile { $0.defaultAction = .direct; $0.defaultProxyID = nil }, "default reference can be explicitly removed")
        let withRule = store.configuration
        try checks.check(!store.deleteProxy(node.id) && store.configuration == withRule, "disabled rule still protects node reference")
        try checks.check(!store.deleteDNS(dns.id) && store.configuration == withRule, "rule protects referenced DNS deletion")
        try checks.check(store.deleteRule(rule.id) && store.deleteProxy(node.id), "node can be deleted after all references are removed")
        try checks.check(vault.values.isEmpty, "deleted unreferenced node secret is cleaned up")
        try assertDormant(store, checks: &checks)
    }

    private static func checkSubscriptionMerging(root: URL, checks: inout Assertions) async throws {
        let vault = MemoryVault()
        let store = makeStore("source-merge", root: root, vault: vault)
        try checks.check(createProfile(store), "subscription merge fixture profile created")
        let source = SubscriptionSource(name: "local fixture", displayHost: "127.0.0.1", urlReference: "fixture-subscription-url")
        let secretURL = "http://127.0.0.1:1/subscription?token=fixture-url-secret"
        let secret = "subscription-node-secret"
        let body = "trojan://\(secret)@source-node.example.invalid:443?security=tls#SourceNode"
        let preview = try NodeImporter.preview(text: body)
        var merge = try await store.mergeImported(preview, source: source, base: store.configuration)
        merge.configuration.subscriptions.append(source)
        var secrets = merge.secrets
        secrets[source.urlReference!] = secretURL
        let committed = await store.commitBulk(merge.configuration, newSecrets: secrets)
        try checks.check(committed, "subscription metadata + node + URL secrets commit together")
        let original = store.configuration
        let originalNode = original.proxies[0]
        let repeated = try await store.mergeImported(NodeImporter.preview(text: body), source: source, base: original)
        try checks.check(repeated.nodes[0].id == originalNode.id && repeated.nodes[0].credentialReference == originalNode.credentialReference && repeated.secrets.isEmpty, "same-source refresh merge preserves node ID and unchanged secret reference")
        let changed = try await store.mergeImported(NodeImporter.preview(text: body.replacingOccurrences(of: secret, with: "rotated-source-secret")), source: source, base: original)
        try checks.check(changed.nodes[0].id == originalNode.id && changed.nodes[0].credentialReference != originalNode.credentialReference && changed.secrets.count == 1, "credential rotation preserves node ID and uses fresh secret reference")
        try checks.check(store.chooseProxy(originalNode.id), "source node can be referenced by selected profile")
        let referenced = store.configuration
        try checks.check(!store.removeSubscription(source.id) && store.configuration == referenced, "referenced subscription cannot be deleted")
        let other = try NodeImporter.preview(text: "trojan://other-secret@other.example.invalid:443?security=tls#Replacement")
        let retained = try await store.mergeImported(other, source: source, base: referenced)
        try checks.check(retained.retainedOldCount == 1 && retained.configuration.proxies.contains { $0.id == originalNode.id }, "refresh omission retains a referenced old node")
        let beforeFailure = store.configuration
        // A missing memory-vault URL exercises the real refresh failure path without any request.
        try vault.removePassword(for: source.urlReference!)
        let failed = await store.refreshSubscription(source)
        try checks.check(!failed && store.configuration.proxies == beforeFailure.proxies && store.configuration.profiles == beforeFailure.profiles, "failed subscription refresh preserves last nodes and profile references")
        try checks.check(store.configuration.subscriptions.first?.lastError != nil && store.refreshingSourceIDs.isEmpty, "failed refresh reports a safe error and clears busy state")
        let encoded = String(decoding: try Data(contentsOf: store.configurationStore.url), as: UTF8.self)
        try checks.check(!encoded.contains(secret) && !encoded.contains("fixture-url-secret") && !encoded.contains(secretURL), "subscription URL and node secrets are absent from JSON")
        try checks.check(store.updateProfile { $0.defaultAction = .direct; $0.defaultProxyID = nil }, "source reference can be explicitly removed")
        try checks.check(store.removeSubscription(source.id) && store.configuration.subscriptions.isEmpty && store.configuration.proxies.isEmpty, "unreferenced source and owned nodes can be removed")
        try checks.check(vault.values.isEmpty, "source deletion cleans its URL/node references")
        try assertDormant(store, checks: &checks)
    }

    private enum ModernCredentialFixture {
        static let auth = "PLANTED-APP-HY2-AUTH-8D3F"
        static let obfs = "PLANTED-APP-HY2-OBFS-2A7C"
        static let anyTLS = "PLANTED-APP-ANYTLS-AUTH-9B4E"
        static let rotatedAuth = "PLANTED-APP-HY2-AUTH-ROTATED-6C1A"
        static let rotatedObfs = "PLANTED-APP-HY2-OBFS-ROTATED-5F2D"
        static let failedAuth = "PLANTED-APP-HY2-AUTH-UNCOMMITTED-7E9B"
        static let failedObfs = "PLANTED-APP-HY2-OBFS-UNCOMMITTED-4A8D"
        static let markers = [auth, obfs, anyTLS, rotatedAuth, rotatedObfs, failedAuth, failedObfs]

        static func body(auth: String = ModernCredentialFixture.auth, obfs: String = ModernCredentialFixture.obfs) -> String {
            """
            proxies:
              - {name: HY2AppFixture, type: hysteria2, server: hy2-app.example.invalid, port: 443, password: '\(auth)', obfs: salamander, obfs-password: '\(obfs)', sni: hy2-app.example.invalid, alpn: [h3]}
              - {name: AnyTLSAppFixture, type: anytls, server: anytls-app.example.invalid, port: 443, password: '\(anyTLS)', sni: anytls-app.example.invalid, idle-session-timeout: 60, disable-reuse: false}
            """
        }
    }

    private static func checkModernPrivacy(_ store: AppStore, extraMarkers: [String] = [], checks: inout Assertions) throws {
        let encoded = String(decoding: try Data(contentsOf: store.configurationStore.url), as: UTF8.self)
        let exported = String(decoding: try ConfigurationStore.exportRedacted(store.configuration), as: UTF8.self)
        let markers = ModernCredentialFixture.markers + extraMarkers
        try checks.check(markers.allSatisfy { !encoded.contains($0) && !exported.contains($0) }, "modern primary/obfs/AnyTLS values and subscription URL never reach JSON or export")
        let references = store.secretReferences(in: store.configuration)
        try checks.check(references.allSatisfy { reference in !reference.contains("://") && markers.allSatisfy { !reference.contains($0) } }, "every modern credential reference is opaque and contains no planted value")
        try checks.check(references.allSatisfy { !exported.contains($0) } && ["credentialReference", "obfsPasswordReference", "urlReference", "username"].allSatisfy { !exported.contains($0) }, "modern export omits every primary/obfs/URL reference and username key")
        try checks.check(try store.repository.load()?.configuration == store.configuration, "modern workspace and both credential references survive actual local JSON round trip")
    }

    private static func checkModernCredentialFlows(root: URL, checks: inout Assertions) async throws {
        let vault = MemoryVault()
        let store = makeStore("modern-source-credentials", root: root, vault: vault)
        try checks.check(createProfile(store), "modern source fixture creates a direct profile without services")
        let source = SubscriptionSource(name: "synthetic modern source", displayHost: "127.0.0.1", urlReference: "modern-synthetic-url-ref")
        let secretURL = "http://127.0.0.1:1/fixture?token=PLANTED-APP-MODERN-URL-SECRET"
        let preview = try NodeImporter.preview(text: ModernCredentialFixture.body())
        try checks.check(preview.canImport && preview.nodes.count == 2 && preview.protocolCounts == ["hysteria2": 1, "anytls": 1], "modern import preview contains HY2 salamander and AnyTLS")
        try checks.check(vault.values.isEmpty, "modern preview keeps both credentials out of vault until commit")
        var merged = try await store.mergeImported(preview, source: source, base: store.configuration)
        merged.configuration.subscriptions.append(source)
        var newSecrets = merged.secrets
        newSecrets[source.urlReference!] = secretURL
        try checks.check(merged.secrets.count == 3, "modern merge prepares separate HY2 primary/obfs and AnyTLS values")
        let imported = await store.commitBulk(merged.configuration, newSecrets: newSecrets)
        try checks.check(imported && store.configuration.proxies.count == 2, "actual AppStore bulk import commits both modern protocols")
        guard let initialHY2 = store.configuration.proxies.first(where: { $0.kind == .hysteria2 }),
              let initialAnyTLS = store.configuration.proxies.first(where: { $0.kind == .anytls }),
              let initialAuthRef = initialHY2.credentialReference, let initialObfsRef = initialHY2.obfsPasswordReference,
              let anyTLSRef = initialAnyTLS.credentialReference else { throw CheckFailure(label: "modern import must assign all three opaque references") }
        try checks.check(initialHY2.options?.hysteria2Obfs == .salamander && initialAuthRef != initialObfsRef && vault.values[initialAuthRef] == ModernCredentialFixture.auth && vault.values[initialObfsRef] == ModernCredentialFixture.obfs, "HY2 primary and salamander values use distinct correct memory-vault entries")
        try checks.check(initialAnyTLS.obfsPasswordReference == nil && vault.values[anyTLSRef] == ModernCredentialFixture.anyTLS, "AnyTLS has only its own primary credential")
        try checks.check(store.secretReferences(in: store.configuration) == Set([initialAuthRef, initialObfsRef, anyTLSRef, source.urlReference!]), "AppStore reference set includes URL, both HY2 slots and AnyTLS")
        try checkModernPrivacy(store, extraMarkers: [secretURL, "PLANTED-APP-MODERN-URL-SECRET"], checks: &checks)
        let originalValues = vault.values
        let repeated = try await store.mergeImported(preview, source: source, base: store.configuration)
        try checks.check(repeated.nodes == store.configuration.proxies && repeated.secrets.isEmpty, "identical modern import preserves both node IDs and both HY2 references with zero new secrets")
        try checks.check(vault.values == originalValues, "identical modern merge does not overwrite either vault credential")

        for rotateObfs in [false, true] {
            let before = store.configuration
            let oldHY2 = before.proxies.first { $0.id == initialHY2.id }!
            let body = ModernCredentialFixture.body(auth: ModernCredentialFixture.rotatedAuth, obfs: rotateObfs ? ModernCredentialFixture.rotatedObfs : ModernCredentialFixture.obfs)
            let rotated = try await store.mergeImported(NodeImporter.preview(text: body), source: source, base: before)
            let nextHY2 = rotated.nodes.first { $0.id == initialHY2.id }!
            let oldRef = (rotateObfs ? oldHY2.obfsPasswordReference : oldHY2.credentialReference)!
            let newRef = (rotateObfs ? nextHY2.obfsPasswordReference : nextHY2.credentialReference)!
            let preservedRef = (rotateObfs ? oldHY2.credentialReference : oldHY2.obfsPasswordReference)!
            let expectedValue = rotateObfs ? ModernCredentialFixture.rotatedObfs : ModernCredentialFixture.rotatedAuth
            try checks.check(newRef != oldRef && rotated.secrets == [newRef: expectedValue] && nextHY2.secretReferences.contains(preservedRef), "modern import rotates exactly the changed auth or obfs slot and preserves the other")
            try checks.check(rotated.nodes.first { $0.id == initialAnyTLS.id } == initialAnyTLS, "HY2 credential rotation preserves AnyTLS ID, options and primary reference")
            let committed = await store.commitBulk(rotated.configuration, newSecrets: rotated.secrets)
            try checks.check(committed && vault.values[oldRef] == nil && vault.values[newRef] == expectedValue && vault.values[preservedRef] != nil, "modern import commit cleans only the superseded credential")
            try checks.check(vault.values.count == 4 && vault.values[anyTLSRef] == ModernCredentialFixture.anyTLS && vault.values[source.urlReference!] == secretURL, "independent rotation preserves AnyTLS and subscription URL entries")
        }

        let baseline = store.configuration
        let baselineBytes = try Data(contentsOf: store.configurationStore.url)
        let baselineValues = vault.values
        let failureMerge = try await store.mergeImported(NodeImporter.preview(text: ModernCredentialFixture.body(auth: ModernCredentialFixture.failedAuth, obfs: ModernCredentialFixture.failedObfs)), source: source, base: baseline)
        try checks.check(failureMerge.secrets.count == 2, "dual rotation failure fixture changes exactly the two HY2 secrets")
        vault.failOnSetAttempt(2)
        let beforeFailureEvents = vault.events.count
        let failed = await store.commitBulk(failureMerge.configuration, newSecrets: failureMerge.secrets)
        let failureWrites = Array(vault.events.dropFirst(beforeFailureEvents)).filter { $0 != "read" }
        try checks.check(!failed && failureWrites == ["set", "set", "remove"], "actual AppStore second-secret write failure compensates only its first successful fresh write")
        try checks.check(store.configuration == baseline && vault.values == baselineValues && (try Data(contentsOf: store.configurationStore.url)) == baselineBytes, "second-secret write failure preserves both old HY2 values, other secrets and exact configuration bytes")
        try checks.check(!store.bulkCommitInFlight && store.bulkCommitTask == nil && ModernCredentialFixture.markers.allSatisfy { !(store.saveError ?? "").contains($0) }, "failed modern bulk import clears activity and emits no planted secret diagnostics")
        vault.failOnSetAttempt(nil)

        let saved = store.configurationStore.url.deletingLastPathComponent().appendingPathComponent("original-modern.json")
        try FileManager.default.moveItem(at: store.configurationStore.url, to: saved)
        try FileManager.default.createSymbolicLink(at: store.configurationStore.url, withDestinationURL: saved)
        let unsafeEvents = vault.events.count
        let unsafe = await store.commitBulk(failureMerge.configuration, newSecrets: failureMerge.secrets)
        try checks.check(!unsafe && store.configuration == baseline && vault.values == baselineValues, "unsafe modern destination preserves workspace and both old HY2 credentials")
        try checks.check(vault.events.count == unsafeEvents && (try Data(contentsOf: saved)) == baselineBytes, "unsafe-path rejection happens before any secret write and preserves exact owned original bytes")
        try FileManager.default.removeItem(at: store.configurationStore.url)
        try FileManager.default.moveItem(at: saved, to: store.configurationStore.url)
        try checkModernPrivacy(store, extraMarkers: [secretURL], checks: &checks)
        try checks.check(store.removeSubscription(source.id), "unreferenced modern source can be explicitly removed")
        try checks.check(store.configuration.proxies.isEmpty && store.configuration.subscriptions.isEmpty && vault.values.isEmpty && store.secretReferences(in: store.configuration).isEmpty, "modern source removal cleans URL, both HY2 credentials and AnyTLS credential")
        try assertDormant(store, checks: &checks)
        try checkModernProxyEditing(root: root, checks: &checks)
    }

    private static func checkModernProxyEditing(root: URL, checks: inout Assertions) throws {
        let vault = MemoryVault()
        let store = makeStore("modern-proxy-editor", root: root, vault: vault)
        try checks.check(createProfile(store), "modern editor fixture creates a direct profile")
        let node = ProxyEndpoint(name: "editable HY2", kind: .hysteria2, host: "edit-hy2.example.invalid", port: 443,
                                 options: ProxyOptions(hysteria2Obfs: .salamander))
        try checks.check(store.saveProxy(node, password: ModernCredentialFixture.auth, obfsPassword: ModernCredentialFixture.obfs), "saveProxy writes independent initial HY2 primary and obfs secrets")
        var saved = store.configuration.proxies[0]
        let primary = saved.credentialReference!
        let obfs = saved.obfsPasswordReference!
        try checks.check(primary != obfs && vault.values[primary] == ModernCredentialFixture.auth && vault.values[obfs] == ModernCredentialFixture.obfs, "editor-created refs resolve to separate planted values")
        var draft = saved
        draft.name = "renamed without replacing credentials"
        draft.credentialReference = nil
        draft.obfsPasswordReference = nil
        let events = vault.events.count
        try checks.check(store.saveProxy(draft, password: ""), "blank primary and obfs fields preserve saved credentials even if draft references are absent")
        saved = store.configuration.proxies[0]
        try checks.check(saved.credentialReference == primary && saved.obfsPasswordReference == obfs && vault.events.count == events, "blank edit preserves both refs with no vault reads, writes or deletions")
        try checks.check(store.saveProxy(saved, password: ModernCredentialFixture.rotatedAuth), "editor can replace primary independently")
        saved = store.configuration.proxies[0]
        let rotatedPrimary = saved.credentialReference!
        try checks.check(rotatedPrimary != primary && saved.obfsPasswordReference == obfs && vault.values[primary] == nil && vault.values[obfs] == ModernCredentialFixture.obfs, "editor primary rotation cleans only old primary and preserves obfs")
        try checks.check(store.saveProxy(saved, password: "", obfsPassword: ModernCredentialFixture.rotatedObfs), "editor can replace obfs independently")
        saved = store.configuration.proxies[0]
        let rotatedObfs = saved.obfsPasswordReference!
        try checks.check(saved.credentialReference == rotatedPrimary && rotatedObfs != obfs && vault.values[obfs] == nil && vault.values[rotatedPrimary] == ModernCredentialFixture.rotatedAuth, "editor obfs rotation cleans only old obfs and preserves primary")
        try checks.check(store.saveProxy(saved, password: "", clearObfsPassword: true), "editor can explicitly clear salamander password")
        saved = store.configuration.proxies[0]
        try checks.check(saved.obfsPasswordReference == nil && saved.options?.hysteria2Obfs == nil && saved.credentialReference == rotatedPrimary && vault.values[rotatedObfs] == nil, "clearing obfs removes mode and reference together without clearing primary")
        saved.options?.hysteria2Obfs = .salamander
        try checks.check(store.saveProxy(saved, password: "", obfsPassword: ModernCredentialFixture.obfs), "editor can deliberately re-enable salamander with a fresh obfs credential")
        saved = store.configuration.proxies[0]
        let restoredObfs = saved.obfsPasswordReference!
        try checks.check(restoredObfs != rotatedObfs && store.saveProxy(saved, password: "", clearPassword: true), "editor primary clear does not require clearing independent obfs")
        saved = store.configuration.proxies[0]
        try checks.check(saved.credentialReference == nil && saved.obfsPasswordReference == restoredObfs && saved.options?.hysteria2Obfs == .salamander && vault.values[rotatedPrimary] == nil && vault.values[restoredObfs] == ModernCredentialFixture.obfs, "primary clear cleans old primary only and preserves live obfs mode/value")
        try checks.check(store.saveProxy(saved, password: ModernCredentialFixture.auth), "editor restores primary using a fresh reference")
        saved = store.configuration.proxies[0]
        let restoredPrimary = saved.credentialReference!
        var noMode = saved
        noMode.options?.hysteria2Obfs = nil
        try checks.check(store.saveProxy(noMode, password: ""), "disabling obfs mode strips its existing secondary reference")
        saved = store.configuration.proxies[0]
        try checks.check(saved.obfsPasswordReference == nil && saved.credentialReference == restoredPrimary && vault.values[restoredObfs] == nil, "mode removal cleans only orphaned secondary credential")
        saved.options?.hysteria2Obfs = .salamander
        try checks.check(store.saveProxy(saved, password: "", obfsPassword: ModernCredentialFixture.rotatedObfs), "kind-change fixture restores a live secondary credential")
        saved = store.configuration.proxies[0]
        let beforeKindChangeObfs = saved.obfsPasswordReference!
        // An inert actor with nonexistent, test-owned executable paths models the guard's
        // managed-session presence only. No driver methods, host, process or engine run.
        let inert = root.appendingPathComponent("never-start-modern-runtime", isDirectory: true)
        store.managedDriver = ManagedEngineDriver(locations: EngineLocations(hostURL: inert.appendingPathComponent("no-host"), mihomoURL: inert.appendingPathComponent("no-mihomo"), coreDNSURL: inert.appendingPathComponent("no-coredns")), runtimeRoot: inert)
        store.appliedProxies = [saved]
        store.runtimeStatus = EngineRuntimeStatus(state: .running)
        for changeKind in [false, true] {
            var protectedDraft = saved
            if changeKind {
                protectedDraft.kind = .anytls
                protectedDraft.options = ProxyOptions(tls: true, serverName: "edit-hy2.example.invalid")
            } else { protectedDraft.options?.hysteria2Obfs = nil }
            let baseline = store.configuration
            let values = vault.values
            let beforeEvents = vault.events.count
            let bytes = try Data(contentsOf: store.configurationStore.url)
            try checks.check(!store.saveProxy(protectedDraft, password: "", clearPassword: false, obfsPassword: "", clearObfsPassword: false), "running snapshot blocks implicit obfs removal from mode-off or kind-change despite both clear flags being false")
            try checks.check(store.configuration == baseline && vault.values == values && vault.events.count == beforeEvents && (try Data(contentsOf: store.configurationStore.url)) == bytes, "runtime-protected implicit clear preserves draft baseline, both secrets and exact bytes without vault calls")
        }
        store.runtimeStatus = EngineRuntimeStatus(state: .stopped)
        store.managedDriver = nil
        store.appliedProxies = []
        saved.kind = .anytls
        saved.options = ProxyOptions(tls: true, serverName: "edit-hy2.example.invalid")
        try checks.check(store.saveProxy(saved, password: ""), "changing HY2 to AnyTLS strips the draft secondary reference")
        saved = store.configuration.proxies[0]
        try checks.check(saved.kind == .anytls && saved.obfsPasswordReference == nil && saved.credentialReference == restoredPrimary && vault.values[beforeKindChangeObfs] == nil && vault.values.count == 1, "kind change cleans obsolete obfs but keeps unchanged primary")
        for kind in [ProxyKind.anytls, .hysteria2] {
            var orphan = saved
            orphan.kind = kind
            let baseline = store.configuration
            let values = vault.values
            let before = vault.events.count
            try checks.check(!store.saveProxy(orphan, password: "", obfsPassword: ModernCredentialFixture.failedObfs), "new obfs value is rejected for non-HY2 or HY2 without salamander mode")
            try checks.check(store.configuration == baseline && vault.values == values && vault.events.count == before && store.saveError != nil, "orphan-obfs rejection does not persist draft or touch any vault item")
        }
        try checkModernPrivacy(store, checks: &checks)
        try checks.check(store.deleteProxy(saved.id) && vault.values.isEmpty, "deleting final unreferenced edited node removes its remaining primary")
        try assertDormant(store, checks: &checks)
    }

    /// Serves synthetic subscription text from an ephemeral IPv4 loopback socket only.
    /// It never opens an outbound connection, spawns a process, or retains request URLs.
    private final class LoopbackSubscription: @unchecked Sendable {
        let port: Int
        private let descriptor: Int32
        private let lock = NSLock()
        private let group = DispatchGroup()
        private var stopped = false
        private var body: String
        private var status = 200
        private var requests = 0
        private var mihomoBody: String?
        private var mihomoRequests = 0
        var requestCount: Int { lock.withLock { requests } }
        var mihomoRequestCount: Int { lock.withLock { mihomoRequests } }

        init(body: String) throws {
            self.body = body
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw CheckFailure(label: "create local HTTP fixture socket") }
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = 0
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let bound = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            guard bound == 0 else { Darwin.close(fd); throw CheckFailure(label: "bind local HTTP fixture to 127.0.0.1") }
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let inspected = withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
            }
            guard inspected == 0, Darwin.listen(fd, 8) == 0 else {
                Darwin.close(fd); throw CheckFailure(label: "listen on local HTTP fixture")
            }
            descriptor = fd
            port = Int(UInt16(bigEndian: address.sin_port))
            group.enter()
            DispatchQueue.global(qos: .utility).async { [self] in
                defer { group.leave() }
                while !lock.withLock({ stopped }) {
                    var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
                    guard poll(&ready, 1, 100) > 0 else { continue }
                    let client = Darwin.accept(descriptor, nil, nil)
                    guard client >= 0 else { continue }
                    serve(client)
                    Darwin.close(client)
                }
            }
        }

        func respond(body: String, status: Int = 200) {
            lock.withLock { self.body = body; self.status = status; self.mihomoBody = nil }
        }

        func negotiateMihomo(body: String, otherwise fallback: String) {
            lock.withLock { self.mihomoBody = body; self.body = fallback; self.status = 200 }
        }

        func stop() {
            let wasRunning = lock.withLock { () -> Bool in
                guard !stopped else { return false }
                stopped = true
                return true
            }
            guard wasRunning else { return }
            group.wait()
            Darwin.close(descriptor)
        }

        private func serve(_ client: Int32) {
            var noSignal: Int32 = 1
            var timeout = timeval(tv_sec: 2, tv_usec: 0)
            _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            var request = Data()
            var buffer = [UInt8](repeating: 0, count: 2_048)
            while request.count <= 16_384 {
                let count = buffer.withUnsafeMutableBytes { Darwin.recv(client, $0.baseAddress, $0.count, 0) }
                guard count > 0 else { return }
                request.append(contentsOf: buffer.prefix(count))
                if request.range(of: Data("\r\n\r\n".utf8)) != nil { break }
            }
            let requestText = String(decoding: request, as: UTF8.self)
            guard request.count <= 16_384, requestText.hasPrefix("GET /fixture?") else { return }
            // Retain only a format-marker count, never the raw headers, path or URL token.
            let mihomo = requestText.components(separatedBy: "\r\n").dropFirst().contains {
                $0.lowercased().hasPrefix("user-agent:") && $0.contains("Mihomo-compatible")
            }
            let response = lock.withLock { () -> (String, Int) in
                requests += 1
                if mihomo { mihomoRequests += 1 }
                return (mihomo ? (mihomoBody ?? body) : body, status)
            }
            let bytes = Data(response.0.utf8)
            var result = Data("HTTP/1.1 \(response.1) \(response.1 == 200 ? "OK" : "Unavailable")\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(bytes.count)\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n".utf8)
            result.append(bytes)
            result.withUnsafeBytes { raw in
                var offset = 0
                while offset < raw.count {
                    let sent = Darwin.send(client, raw.baseAddress!.advanced(by: offset), raw.count - offset, 0)
                    guard sent > 0 else { return }
                    offset += sent
                }
            }
        }
    }

    private static func checkLoopbackSubscription(root: URL, checks: inout Assertions) async throws {
        let firstSecret = "loopback-node-private-secret"
        let body = "trojan://\(firstSecret)@fixture-node.example.invalid:443?security=tls#Loopback"
        let fixture = try LoopbackSubscription(body: body)
        defer { fixture.stop() }
        let url = "http://127.0.0.1:\(fixture.port)/fixture?token=loopback-private-url-token"
        let vault = MemoryVault()
        let store = makeStore("loopback-subscription", root: root, vault: vault)
        let fetched = await store.fetchSubscription(name: "本机订阅夹具", url: url)
        try checks.check(fetched && fixture.requestCount == 1 && store.pendingNodeImport?.nodes.count == 1, "local HTTP subscription is fetched into preview")
        try checks.check(store.configuration == AppConfiguration() && vault.values.isEmpty, "subscription fetch does not persist URL or preview secrets")
        let imported = await store.confirmNodeImport(profileName: "订阅创建的场景", dnsResolvers: ["tls://1.1.1.1"])
        try checks.check(imported && store.configuration.subscriptions.count == 1 && store.configuration.proxies.count == 1, "subscription preview is asynchronously committed")
        let source = store.configuration.subscriptions[0]
        let node = store.configuration.proxies[0]
        let profile = store.profile!
        let urlReference = source.urlReference!
        let nodeReference = node.credentialReference!
        try checks.check(vault.values[urlReference] == url && vault.values[nodeReference] == firstSecret, "subscription URL and node secret are separate vault items")
        try checks.check(source.displayHost == "127.0.0.1" && node.sourceID == source.id && node.sourceIdentity != nil, "subscription persists safe host and stable source identity")
        let repeated = await store.refreshSubscription(source)
        try checks.check(repeated && fixture.requestCount == 2, "real loopback subscription refresh succeeds")
        try checks.check(store.configuration.proxies[0].id == node.id && store.configuration.proxies[0].credentialReference == nodeReference, "identical HTTP refresh preserves node ID and credential reference")
        try checks.check(store.configuration.subscriptions[0].id == source.id && store.configuration.subscriptions[0].urlReference == urlReference && store.profile == profile, "HTTP refresh preserves source identity, URL reference and profile")
        let rotatedSecret = "loopback-rotated-node-secret"
        fixture.respond(body: body.replacingOccurrences(of: firstSecret, with: rotatedSecret))
        let rotated = await store.refreshSubscription(source)
        let updatedNode = store.configuration.proxies.first { $0.id == node.id }
        try checks.check(rotated && updatedNode != nil && updatedNode?.credentialReference != nodeReference, "credential-changing HTTP refresh preserves node ID and rotates secret reference")
        try checks.check(vault.values[nodeReference] == nil && updatedNode?.credentialReference.flatMap { vault.values[$0] } == rotatedSecret, "rotation cleans old node secret only after commit")
        fixture.respond(body: "trojan://replacement-secret@replacement.example.invalid:443?security=tls#Replacement")
        let replaced = await store.refreshSubscription(source)
        try checks.check(replaced && store.configuration.proxies.count == 2 && store.configuration.proxies.contains { $0.id == node.id }, "HTTP refresh retains missing node still referenced by profile")
        try checks.check(store.configuration.subscriptions[0].lastError != nil && !store.removeSubscription(source.id), "retained-reference warning is visible and protects source deletion")
        let lastGood = store.configuration
        fixture.respond(body: "temporary fixture failure", status: 503)
        let failed = await store.refreshSubscription(source)
        try checks.check(!failed && store.configuration.proxies == lastGood.proxies && store.configuration.profiles == lastGood.profiles, "HTTP failure preserves last-known-good nodes and profiles")
        try checks.check(store.configuration.subscriptions[0].updatedAt == lastGood.subscriptions[0].updatedAt && store.configuration.selectedProfileID == lastGood.selectedProfileID, "HTTP failure preserves last successful update time and selection")
        try checks.check(store.refreshingSourceIDs.isEmpty && store.configuration.subscriptions[0].lastError != nil, "HTTP failure clears refresh activity and records safe error")
        let bytes = String(decoding: try Data(contentsOf: store.configurationStore.url), as: UTF8.self)
        try checks.check(!bytes.contains(url) && !bytes.contains("loopback-private-url-token") && !bytes.contains(firstSecret) && !bytes.contains(rotatedSecret) && !bytes.contains("replacement-secret"), "URL and every imported/rotated node secret are absent from JSON")
        try checks.check(try store.repository.load()?.configuration == store.configuration, "refreshed subscription workspace round trips")
        try checks.check(store.updateProfile { $0.defaultAction = .direct; $0.defaultProxyID = nil } && store.removeSubscription(source.id), "unreferenced HTTP source can be explicitly deleted")
        try checks.check(store.configuration.subscriptions.isEmpty && store.configuration.proxies.isEmpty && vault.values.isEmpty, "HTTP source deletion cleans metadata, owned nodes and all vault items")
        try assertDormant(store, checks: &checks)
    }

    private static func checkFormatSubscriptionDiagnostics(root: URL, checks: inout Assertions) async throws {
        let html = "<!doctype html><html><title>Verification</title>diagnostic-private-url-token</html>"
        let fixture = try LoopbackSubscription(body: html)
        defer { fixture.stop() }
        fixture.negotiateMihomo(body: ImportDiagnosticFixture.rejectedYAML, otherwise: html)
        let url = "http://127.0.0.1:\(fixture.port)/fixture?token=format-private-url-token"
        let sourceName = "FormatSensitiveSourceName"
        let sensitive = ImportDiagnosticFixture.sensitiveMarkers + [url, "format-private-url-token", sourceName]
        let vault = MemoryVault()
        let store = makeStore("format-subscription-diagnostics", root: root, vault: vault)

        for format in [SubscriptionFormat.automatic, .mihomo] {
            let originalFiles = try FileManager.default.subpathsOfDirectory(atPath: root.path).sorted()
            let requestCount = fixture.requestCount
            let fetched = await store.fetchSubscription(name: sourceName, url: url, format: format)
            guard let preview = store.pendingNodeImport else { throw CheckFailure(label: "non-node HTTP subscription must retain diagnostic preview") }
            try checks.check(fetched && fixture.requestCount == requestCount + 1 && !preview.canImport, "HTML/all-rejected subscription fetch retains preview without retries")
            try checks.check(preview.diagnosticKind == (format == .automatic ? .htmlResponse : .nodes), "local subscription selects HTML versus rejected nodes by explicit format UA")
            try checks.check(store.pendingSubscriptionURL?.absoluteString == url && store.pendingSubscriptionFormat == format, "unconfirmed URL and format remain only in pending memory")
            try checks.check(store.configuration == AppConfiguration() && vault.events.isEmpty && vault.values.isEmpty, "noncommittable subscription fetch creates no workspace or vault entry")
            let confirmed = await store.confirmNodeImport(profileName: "不能由错误订阅建立", dnsResolvers: ["tls://1.1.1.1"])
            try checks.check(!confirmed && store.pendingNodeImport?.id == preview.id && store.importError == preview.summary, "noncommittable fetched subscription confirmation fails safely and keeps diagnostic preview")
            try checks.check(store.configuration.profiles.isEmpty && store.configuration.proxies.isEmpty && store.configuration.subscriptions.isEmpty, "HTML/all-rejected confirmation creates no profile/node/source")
            try checks.check(vault.events.isEmpty && !FileManager.default.fileExists(atPath: store.configurationStore.url.path), "subscription URL is not saved before valid confirmation")
            try checks.check(try FileManager.default.subpathsOfDirectory(atPath: root.path).sorted() == originalFiles, "noncommittable fetched subscription leaves test file tree unchanged")
            try checks.check(sensitive.allSatisfy { !preview.safeDiagnosticText.contains($0) && !preview.summary.contains($0) }, "fetched invalid diagnostics omit injected credentials/full URL/server/node and source names")
            store.cancelNodeImport()
            try checks.check(store.pendingNodeImport == nil && store.pendingSubscriptionURL == nil && store.pendingSubscriptionFormat == .automatic, "cancel clears uncommitted URL and format preference")
        }

        fixture.negotiateMihomo(body: ImportDiagnosticFixture.goodYAML, otherwise: html)
        let fetched = await store.fetchSubscription(name: sourceName, url: url, format: .mihomo)
        try checks.check(fetched && store.pendingNodeImport?.canImport == true && store.pendingSubscriptionFormat == .mihomo, "explicit Mihomo fetch negotiates good YAML into pending preview")
        try checks.check(vault.events.isEmpty && !FileManager.default.fileExists(atPath: store.configurationStore.url.path), "successful fetch still does not save URL before confirmation")
        let imported = await store.confirmNodeImport(profileName: "格式偏好集成场景", dnsResolvers: ["tls://1.1.1.1"])
        try checks.check(imported && store.configuration.subscriptions.count == 1 && store.configuration.proxies.count == 1, "explicit-format preview commits source and one node")
        let source = store.configuration.subscriptions[0]
        let node = store.configuration.proxies[0]
        let profile = store.profile
        try checks.check(source.formatPreference == .mihomo && source.updatedAt != nil && node.options?.udp == false && node.options?.flow == nil, "source stores explicit format and imported UDP false/nil flow")
        try checks.check(source.urlReference.flatMap { vault.values[$0] } == url && node.credentialReference.flatMap { vault.values[$0] } == ImportDiagnosticFixture.uuid, "valid confirmation alone writes URL and UUID to injected vault")
        let persisted = try ConfigurationStore(url: store.configurationStore.url).load()
        try checks.check(persisted?.subscriptions.first?.formatPreference == .mihomo && persisted?.proxies.first?.options?.udp == false && persisted?.proxies.first?.options?.flow == nil, "format and node options survive actual JSON round trip")
        let sourceValues = vault.values
        let requests = fixture.requestCount
        let mihomoRequests = fixture.mihomoRequestCount
        let refreshed = await store.refreshSubscription(source)
        try checks.check(refreshed && fixture.requestCount == requests + 1 && fixture.mihomoRequestCount == mihomoRequests + 1, "refresh reuses persisted Mihomo-compatible header in a single request")
        try checks.check(store.configuration.proxies.count == 1 && store.configuration.proxies[0].id == node.id && store.configuration.proxies[0].credentialReference == node.credentialReference, "format-aware refresh keeps stable node ID and unchanged secret reference")
        try checks.check(store.configuration.subscriptions[0].id == source.id && store.configuration.subscriptions[0].urlReference == source.urlReference && store.configuration.subscriptions[0].formatPreference == .mihomo && store.profile == profile, "format-aware refresh preserves source identity/preference and profile references")
        try checks.check(vault.values == sourceValues, "unchanged format-aware refresh does not rotate or overwrite secrets")

        for body in ["", "proxies: []", html, ImportDiagnosticFixture.rejectedYAML] {
            let before = store.configuration
            let beforeValues = vault.values
            let beforeWrites = vault.events.filter { $0 != "read" }
            let beforeRequests = fixture.requestCount
            let beforeMihomo = fixture.mihomoRequestCount
            let diagnostic = try NodeImporter.preview(text: body)
            fixture.respond(body: body)
            let succeeded = await store.refreshSubscription(source)
            try checks.check(!succeeded && fixture.requestCount == beforeRequests + 1 && fixture.mihomoRequestCount == beforeMihomo + 1, "empty/HTML/all-rejected refresh fails without retries and retains format header")
            try checks.check(store.configuration.proxies == before.proxies && store.configuration.profiles == before.profiles && store.configuration.selectedProfileID == before.selectedProfileID, "noncommittable refresh preserves all nodes/profiles and selection")
            let afterSource = store.configuration.subscriptions[0]
            try checks.check(afterSource.updatedAt == before.subscriptions[0].updatedAt && afterSource.formatPreference == .mihomo, "noncommittable refresh preserves last successful update time and format")
            let expectedError = "订阅更新未包含可导入节点，已保留原节点。" + diagnostic.summary
            try checks.check(afterSource.lastError == expectedError, "noncommittable refresh records only fixed classification summary")
            var expected = before
            expected.subscriptions[0].lastError = expectedError
            try checks.check(store.configuration == expected, "failed content refresh changes only safe source lastError")
            try checks.check(sensitive.allSatisfy { !(afterSource.lastError ?? "").contains($0) }, "refresh error omits UUID/password/full URL/server/node and source names")
            try checks.check(vault.values == beforeValues && vault.events.filter { $0 != "read" } == beforeWrites, "failed content refresh reads only its URL, with no vault writes/removals")
            try checks.check(store.refreshingSourceIDs.isEmpty && !store.importBusy && !store.bulkCommitInFlight, "noncommittable refresh clears all activity flags")
            try checks.check(try ConfigurationStore(url: store.configurationStore.url).load() == expected, "failed-refresh safe error persists while original nodes/profile/update time round trip")
            let encoded = String(decoding: try Data(contentsOf: store.configurationStore.url), as: UTF8.self)
            try checks.check(!encoded.contains(url) && !encoded.contains("format-private-url-token") && !encoded.contains(ImportDiagnosticFixture.uuid) && !encoded.contains(ImportDiagnosticFixture.password), "failed-refresh JSON contains no full URL, URL token, UUID or password")
        }
        try assertDormant(store, checks: &checks)
    }

    private static func checkRecoveryAndReadOnly(root: URL, checks: inout Assertions) async throws {
        let vault = MemoryVault()
        let url = path("recovery", root: root)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let corrupt = Data(" \n{broken product fixture}\n".utf8)
        try corrupt.write(to: url)
        let store = makeStore("recovery", root: root, vault: vault)
        try checks.check(store.loadFailed && store.isReadOnly && !store.needsSetup && store.configuration == AppConfiguration(), "corrupt file enters read-only recovery instead of initial setup")
        try checks.check(try Data(contentsOf: url) == corrupt && vault.events.isEmpty, "corrupt load preserves original bytes without vault access")
        try checks.check(!createProfile(store), "read-only recovery rejects initial profile creation")
        var prefs = store.configuration.preferences
        prefs.appearance = "dark"
        try checks.check(!store.commitPreferences(prefs) && store.appearance == "system", "read-only recovery rejects preference writes")
        try checks.check(!store.saveProxy(ProxyEndpoint(name: "blocked", host: "blocked.example.invalid"), password: "blocked-secret"), "read-only recovery rejects node/secret writes")
        store.previewNodeText("http://blocked.example.invalid:80#Blocked")
        try checks.check(store.pendingNodeImport == nil && store.importError != nil, "read-only recovery refuses paste preview")
        let readOnlyImport = await store.confirmNodeImport(profileName: "Blocked", dnsResolvers: ["tls://1.1.1.1"])
        try checks.check(!readOnlyImport, "read-only recovery refuses async import confirmation")
        store.startOrApply()
        try checks.check(store.errorMessage != nil, "read-only recovery refuses runtime start")
        try checks.check(try Data(contentsOf: url) == corrupt && vault.events.isEmpty, "read-only actions preserve file/vault")
        try assertDormant(store, checks: &checks)
        store.recoverWithNewWorkspace()
        try checks.check(!store.loadFailed && !store.isReadOnly && store.needsSetup, "explicit recovery creates a writable empty workspace")
        let backups = try FileManager.default.contentsOfDirectory(at: url.deletingLastPathComponent(), includingPropertiesForKeys: nil).filter { $0.pathExtension == "backup" }
        try checks.check(backups.count == 1 && (try Data(contentsOf: backups[0])) == corrupt, "explicit recovery privately backs up exact original bytes")
        let mode = try FileManager.default.attributesOfItem(atPath: backups[0].path)[.posixPermissions] as? NSNumber
        try checks.check(mode.map { $0.intValue & 0o777 } == 0o600, "explicit recovery backup has mode 0600")
        try checks.check(try ConfigurationStore(url: url).load() == AppConfiguration() && vault.events.isEmpty, "recovery saves empty config without touching credentials")
        let futureURL = path("future", root: root)
        try FileManager.default.createDirectory(at: futureURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let future = Data("{\"schemaVersion\":99,\"futureMeaning\":true}".utf8)
        try future.write(to: futureURL)
        let futureStore = makeStore("future", root: root, vault: vault)
        try checks.check(futureStore.isReadOnly, "unknown future schema enters read-only recovery")
        futureStore.recoverWithNewWorkspace()
        try checks.check(futureStore.isReadOnly && futureStore.saveError != nil && (try Data(contentsOf: futureURL)) == future, "explicit recovery cannot overwrite unknown future schema")
        try assertDormant(futureStore, checks: &checks)
    }
}
