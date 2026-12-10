import AppKit
import Foundation
import NetworkPolicy
import NetworkRuntime
import QuartzCore
import SystemConfiguration
import NetworkStorage

@MainActor
enum DevelopmentChecks {
    private static var snapshotStarted = false

    static func selfCheckIfRequested() {
        if SystemServiceInspection.startIfRequested() { return }
        #if DEBUG
        if PhysicalSystemTrialCheck.startIfRequested() { return }
        if checkSubscriptionIfRequested() { return }
        if checkDefaultProxyIfRequested() { return }
        if checkPortConflictIfRequested() { return }
        if checkLivePolicyIfRequested() { return }
        if checkBridgeIfRequested() { return }
        if startSystemProxyCheckIfRequested() { return }
        #endif
        if CommandLine.arguments.contains("--quit-runtime-check") {
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 25) {
                FileHandle.standardError.write(Data("FAIL native runtime termination deadline exceeded\n".utf8))
                exit(2)
            }
            Task { @MainActor in
                do {
                    let store = try await NativeQuitChecks.prepare()
                    AppDelegate.runtimeStore = store
                    DispatchQueue.main.async { NSApplication.shared.terminate(nil) }
                } catch { print("FAIL native runtime termination setup: \(error)"); exit(1) }
            }
            return
        }
        if let index = CommandLine.arguments.firstIndex(of: "--design-previews"), CommandLine.arguments.indices.contains(index + 1) {
            let directory = URL(fileURLWithPath: CommandLine.arguments[index + 1], isDirectory: true)
            Task { @MainActor in
                do {
                    let count = try await NativeDesignPreviews.write(store: AppStore(demoMode: true), directory: directory)
                    print("PASS \(count) SwiftUI content layout previews; not full-window screen captures")
                    exit(0)
                } catch { print("FAIL native content layout previews: \(error)"); exit(1) }
            }
            return
        }
        if CommandLine.arguments.contains("--product-checks") {
            Task { @MainActor in
                do {
                    let count = try await ProductAppChecks.run()
                    print("PASS \(count) application workflow assertions; isolated files, memory credentials and loopback only")
                    exit(0)
                } catch {
                    print("FAIL application workflow checks: \(error)")
                    exit(1)
                }
            }
            return
        }
        guard CommandLine.arguments.contains("--self-check") else { return }
        let configuration = AppConfiguration.example
        let errors = PolicyValidator.validate(configuration: configuration).filter { $0.severity == .error }
        guard errors.isEmpty else {
            for error in errors { print("FAIL sample validation: \(error.message)") }
            exit(1)
        }
        do {
            for profile in configuration.profiles {
                let compiled = try ConfigurationCompiler.compile(profile: profile, proxies: configuration.proxies)
                guard compiled.mihomo.contains("enable: false"), compiled.coreDNS.contains("bind 127.0.0.1") else {
                    print("FAIL unsafe preview for \(profile.name)")
                    exit(1)
                }
                print("PASS sample configuration: \(profile.name)")
            }
            try checkApplicationState()
            print("PASS application fixtures and editing state; no engine or system network operations")
            exit(0)
        } catch {
            print("FAIL sample compilation: \(error.localizedDescription)")
            exit(1)
        }
    }

    #if DEBUG
    private static func checkLivePolicyIfRequested() -> Bool {
        let args = CommandLine.arguments
        guard let index = args.firstIndex(of: "--live-policy-check"), args.indices.contains(index + 2),
              let targetPort = Int(args[index + 2]) else { return false }
        let directory = URL(fileURLWithPath: args[index + 1], isDirectory: true)
        Task { @MainActor in
            var started: ManagedEngineDriver?
            var held: Process?
            do {
                let unused = ProxyEndpoint(name: "isolated", kind: .socks5, host: "127.0.0.1", port: 11964, username: "")
                let rule = RoutingRule(name: "fixture direct", priority: 0, match: RuleMatch(kind: .all, value: ""), action: .direct)
                let scene = NetworkProfile(name: "fixture", defaultAction: .proxy, defaultProxyID: unused.id,
                    rules: [rule], dnsPolicies: [DNSPolicy(name: "root", domains: ["."], mode: .publicOnly)])
                let inactive = NetworkProfile(name: "inactive", defaultAction: .proxy, defaultProxyID: unused.id,
                                               dnsPolicies: scene.dnsPolicies)
                let ports = try LoopbackListenerAvailability.temporarySettings(for:
                    EngineListenSettings(mixedPort: 31881, mihomoDNSPort: 31882, coreDNSPort: 31883, controllerPort: 31884))
                let config = AppConfiguration(proxies: [unused], profiles: [scene, inactive], selectedProfileID: scene.id,
                    preferences: ProductPreferences(listeners: ports))
                let store = AppStore(demoMode: false, configurationURL: directory.appendingPathComponent("configuration.json"),
                                     initialConfiguration: config, credentials: MemoryCredentialVault(), managesSystemProxy: true)
                try await checkListenerHandoff(store: store, preferred: ports)
                let driver = try store.ensureManagedDriver(listeners: ports)
                started = driver
                let effective = store.runtimeProfile(scene)
                try await driver.apply(profile: effective, proxies: [unused],
                                       configuration: ConfigurationCompiler.compile(profile: effective, proxies: [unused]))
                let before = await driver.status()
                store.runtimeStatus = before
                store.appliedProfile = effective
                store.appliedProxies = [unused]
                store.appliedListeners = ports
                store.preferredListenersAtApply = ports
                // This isolated store only models the UI switch state. No system
                // proxy socket is opened and every request uses the fixture port.
                store.systemProxyEnabled = true
                let base = "http://127.0.0.1:\(targetPort)"
                let proxy = ["--noproxy", "", "--proxy", "http://127.0.0.1:\(ports.mixedPort)"]
                let pipe = Pipe()
                let stream = Process()
                stream.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
                stream.arguments = ["--silent", "--show-error", "--max-time", "12"] + proxy + [base + "/held"]
                stream.standardOutput = pipe
                stream.standardError = FileHandle.nullDevice
                try stream.run()
                held = stream
                let opened = directory.appendingPathComponent("held-ready").path
                for _ in 0..<40 where !FileManager.default.fileExists(atPath: opened) {
                    try await Task.sleep(for: .milliseconds(50))
                }
                guard FileManager.default.fileExists(atPath: opened) else { throw AppCheckFailure(message: "held connection did not open") }
                var blocked = rule
                blocked.action = .block
                guard store.saveRule(blocked) else { throw AppCheckFailure(message: "rule could not be saved") }
                for _ in 0..<80 {
                    if store.appliedProfile?.rules == [blocked] { break }
                    try await Task.sleep(for: .milliseconds(50))
                }
                let after = await driver.status()
                guard store.appliedProfile?.rules == [blocked], after.state == .running,
                      before.generationID != after.generationID, before.mihomoPID == after.mihomoPID,
                      before.coreDNSPID == after.coreDNSPID else {
                    throw AppCheckFailure(message: "saving did not update the rules in the existing engines")
                }
                let code = try await localCurl(proxy + ["--output", "/dev/null", "--write-out", "%{http_code}", base + "/new"])
                guard code == "502" || code == "403" else { throw AppCheckFailure(message: "a new request did not follow the saved block rule") }
                _ = try await localCurl(["--noproxy", "*", base + "/release"])
                let existing = await Task.detached {
                    let data = pipe.fileHandleForReading.readDataToEndOfFile()
                    stream.waitUntilExit()
                    return String(decoding: data, as: UTF8.self)
                }.value
                held = nil
                guard existing == "first\nsecond\n" else { throw AppCheckFailure(message: "the previously opened stream was interrupted") }
                store.selectProfile(inactive.id)
                guard store.saveRule(rule) else { throw AppCheckFailure(message: "inactive profile rule could not be saved") }
                try await Task.sleep(for: .milliseconds(500))
                let afterInactiveEdit = await driver.status()
                guard afterInactiveEdit.generationID == after.generationID else {
                    throw AppCheckFailure(message: "editing another profile changed the live rules")
                }
                guard await store.shutdownManagedRuntime() else { throw AppCheckFailure(message: "fixture did not stop") }
                print("PASS saved rule applied automatically, new request blocked, existing stream and engine PIDs preserved")
                print("PASS editing an inactive profile did not touch the active connection")
                exit(0)
            } catch {
                if held?.isRunning == true { held?.terminate() }
                try? await started?.stop()
                print("FAIL live policy check: \(error.localizedDescription)")
                exit(1)
            }
        }
        return true
    }

    private static func checkListenerHandoff(store: AppStore, preferred: EngineListenSettings) async throws {
        let occupiedDNS = try bindFixturePort(preferred.coreDNSPort)
        let fallback: EngineListenSettings
        do { fallback = try await store.listenersForManagedStart(preferred) }
        catch { close(occupiedDNS); throw error }
        close(occupiedDNS)
        guard fallback.proxyPorts == preferred.proxyPorts, fallback.coreDNSPort != preferred.coreDNSPort else {
            throw AppCheckFailure(message: "an auxiliary conflict moved an available proxy port")
        }
        print("PASS auxiliary conflict preserved the preferred proxy port")

        let delayed = try bindFixturePort(preferred.mixedPort)
        guard listen(delayed, 1) == 0 else {
            close(delayed)
            throw AppCheckFailure(message: "could not start the quitting listener fixture")
        }
        let release = Task {
            defer { close(delayed) }
            try? await Task.sleep(for: .milliseconds(720))
        }
        defer { release.cancel() }
        let selected = try await store.listenersForManagedStart(preferred)
        await release.value
        guard selected == preferred else { throw AppCheckFailure(message: "handoff lost the preferred port even after release") }
        print("PASS quitting listener released the preferred proxy port during the handoff")
    }

    private static func bindFixturePort(_ port: Int) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AppCheckFailure(message: "could not create a port fixture") }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            close(fd)
            throw AppCheckFailure(message: "could not reserve the fixture port")
        }
        return fd
    }

    private static func localCurl(_ arguments: [String]) async throws -> String {
        try await Task.detached {
            let process = Process(), pipe = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            process.arguments = ["--silent", "--max-time", "4"] + arguments
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(decoding: data, as: UTF8.self)
        }.value
    }

    private static func checkBridgeIfRequested() -> Bool {
        guard CommandLine.arguments.contains("--proxybridge-check") else { return false }
        Task { @MainActor in
            let bridge = ApplicationTrafficBridge()
            let id = UUID()
            var rule = RoutingRule(name: "Veyra 网络扩展测试", priority: 0,
                match: .init(kind: .application, value: "org.networkclient.bridge-fixture",
                             applicationBundlePath: "/Applications/VeyraBridgeFixture.app"), action: .proxy, proxyID: id)
            rule.captureAllAppTraffic = true
            var listeners = EngineListenSettings.isolated
            listeners.applicationPorts = [id: 31789]
            do {
                let profile = NetworkProfile(name: "扩展测试", rules: [rule])
                let data = try ApplicationTrafficBridge.configuration(for: [rule], ports: [id: 31789])
                guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      object["dnsEnabled"] as? Bool == false,
                      let rules = object["proxyRules"] as? [[String: Any]],
                      rules.first?["protocol"] as? String == "BOTH",
                      rules.first?["includeLocalhost"] as? Bool == false else {
                    throw AppCheckFailure(message: "profile did not preserve the app-only scope")
                }
                var state = ApplicationTrafficBridge.State.idle
                try bridge.start(profile: profile, listeners: listeners) {
                    state = $0
                    print($0.text ?? "应用全流量关闭")
                    fflush(nil)
                }
                for _ in 0..<120 {
                    if state == .active {
                        await bridge.stop()
                        print("PASS official extension applied one isolated rule and exited cleanly")
                        exit(0)
                    }
                    if case .unavailable = state { break }
                    try await Task.sleep(for: .milliseconds(500))
                }
                await bridge.stop()
                throw AppCheckFailure(message: "official extension did not confirm the test rule")
            } catch {
                print("FAIL ProxyBridge: \(error.localizedDescription)")
                exit(2)
            }
        }
        return true
    }

    private static func checkPortConflictIfRequested() -> Bool {
        guard CommandLine.arguments.contains("--port-conflict-check") else { return false }
        Task { @MainActor in
            do {
                let preferred = try LoopbackListenerAvailability.temporarySettings(for: .isolated)
                let fixture = Process()
                fixture.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
                fixture.arguments = ["-k", "-l", "127.0.0.1", String(preferred.mixedPort)]
                fixture.standardOutput = FileHandle.nullDevice
                fixture.standardError = FileHandle.nullDevice
                try fixture.run()
                defer { if fixture.isRunning { fixture.terminate() } }
                var observed: LoopbackPortConflict?
                for _ in 0..<15 {
                    let conflict = try LoopbackPortConflict.inspect(preferred)
                    if !conflict.ports.isEmpty { observed = conflict; break }
                    try await Task.sleep(for: .milliseconds(100))
                }
                guard let conflict = observed, conflict.ports == [preferred.mixedPort],
                      let owner = conflict.forceStopOwner, owner.pid == fixture.processIdentifier else {
                    throw AppCheckFailure(message: "listener ownership did not match the isolated fixture")
                }
                let temporary = try LoopbackListenerAvailability.temporarySettings(for: preferred)
                guard temporary.mixedPort != preferred.mixedPort,
                      temporary.coreDNSPort == preferred.coreDNSPort, fixture.isRunning else {
                    throw AppCheckFailure(message: "temporary allocation changed unaffected ports or stopped the fixture")
                }
                try LoopbackListenerAvailability.check(temporary)
                try owner.forceStop(ports: conflict.ports, preferred: preferred)
                fixture.waitUntilExit()
                try LoopbackListenerAvailability.check(preferred)
                guard fixture.terminationReason == .uncaughtSignal, fixture.terminationStatus == SIGKILL else {
                    throw AppCheckFailure(message: "confirmed force stop did not target the expected process")
                }
                print("PASS exact listener owner, temporary port with other ports preserved, and confirmed force stop of isolated fixture")
                exit(0)
            } catch {
                print("FAIL port conflict check: \(error.localizedDescription)")
                exit(1)
            }
        }
        return true
    }

    private static func checkDefaultProxyIfRequested() -> Bool {
        let args = CommandLine.arguments
        guard let index = args.firstIndex(of: "--default-proxy-check"), args.indices.contains(index + 1) else { return false }
        let directory = URL(fileURLWithPath: args[index + 1], isDirectory: true)
        Task { @MainActor in
            let url = directory.appendingPathComponent("configuration.json")
            let store = AppStore(demoMode: false, configurationURL: url, managesSystemProxy: true)
            do {
                guard store.configuration.profiles.count >= 2,
                      let source = store.configuration.subscriptions.first,
                      let group = store.subscriptionGroups(source).first, store.chooseAutomaticGroup(group),
                      store.configuration.profiles.allSatisfy({ store.runtimeProfile($0).defaultProxyGroup?.id == group.id &&
                          store.runtimeProfile($0).rules == $0.rules }) else {
                    throw AppCheckFailure(message: "automatic group is not shared by both scenes")
                }
                let nodes = store.configuration.proxies.filter { group.members.contains($0.id) }
                guard let node = nodes.first(where: { $0.kind == .anytls }), store.chooseProxyAndConnect(node.id) else {
                    throw AppCheckFailure(message: "individual default selection failed")
                }
                let reopened = AppStore(demoMode: false, configurationURL: url, managesSystemProxy: true)
                guard reopened.configuration.profiles.allSatisfy({ reopened.runtimeProfile($0).defaultProxyID == node.id &&
                    reopened.runtimeProfile($0).dnsPolicies == $0.dnsPolicies }) else {
                    throw AppCheckFailure(message: "individual selection did not persist across scenes")
                }
                print("PASS automatic group and individual default shared by both scenes; scene rules and DNS unchanged")
                for proxy in nodes {
                    await store.testProxy(proxy)
                    let result = store.nodeTests[proxy.id]
                    print("PROBE \(proxy.kind.rawValue): \(store.nodeStatusText(proxy.id)) \(result?.probeHost ?? "")")
                }
                exit(0)
            } catch {
                print("FAIL global proxy check: \(error.localizedDescription)")
                exit(1)
            }
        }
        return true
    }

    private static func checkSubscriptionIfRequested() -> Bool {
        let args = CommandLine.arguments
        guard let index = args.firstIndex(of: "--subscription-refresh-check"), args.indices.contains(index + 1) else { return false }
        let directory = URL(fileURLWithPath: args[index + 1], isDirectory: true)
        Task { @MainActor in
            let configurationURL = directory.appendingPathComponent("configuration.json")
            let store = AppStore(demoMode: false, configurationURL: configurationURL, managesSystemProxy: true)
            do {
                guard let source = store.configuration.subscriptions.first,
                      await store.refreshSubscription(source),
                      let updated = store.configuration.subscriptions.first,
                      let group = updated.automaticGroups?.first,
                      var profile = store.profile else {
                    throw AppCheckFailure(message: "subscription refresh returned no usable group")
                }
                profile.defaultAction = .proxy
                profile.defaultProxyID = nil
                profile.defaultProxyGroup = group
                profile.defaultProxyTCPOnly = store.configuration.proxies.contains {
                    group.members.contains($0.id) && [.http, .https].contains($0.kind)
                }
                let config = try ConfigurationCompiler.compile(profile: profile, proxies: store.configuration.proxies,
                                                              listeners: store.effectiveListeners)
                guard config.mihomo.contains("type: " + group.strategy.rawValue), config.mihomo.contains("MATCH,automatic-") else {
                    throw AppCheckFailure(message: "group was not emitted as the default route")
                }
                if args.contains("--verify-group") {
                    let listeners = EngineListenSettings(mixedPort: 31789, mihomoDNSPort: 31793, coreDNSPort: 31794)
                    let driver = ManagedEngineDriver(locations: try EngineLocations.discover(),
                        runtimeRoot: directory.appendingPathComponent("GroupCheck", isDirectory: true),
                        credentialProvider: AppKeychainCredentials(vault: store.credentialVault), listeners: listeners)
                    do {
                        let preview = try ConfigurationCompiler.compile(profile: profile, proxies: store.configuration.proxies, listeners: listeners)
                        try await driver.apply(profile: profile, proxies: store.configuration.proxies, configuration: preview)
                        let url = URL(string: "https://www.google.com/generate_204")!
                        _ = try await ProxyRouteVerifier.verify(port: listeners.mixedPort, url: url)
                        try await driver.stop()
                        print("PASS HTTPS through the real automatic group under Mihomo, without changing macOS settings")
                    } catch {
                        try? await driver.stop()
                        throw error
                    }
                }
                print("PASS real subscription refresh, strategy=\(group.strategy.rawValue), members=\(group.members.count)")
                exit(0)
            } catch {
                print("FAIL subscription check: \(error.localizedDescription)")
                exit(1)
            }
        }
        return true
    }

    private static func startSystemProxyCheckIfRequested() -> Bool {
        let flags = CommandLine.arguments
        guard let index = flags.firstIndex(of: "--system-proxy-check"), flags.indices.contains(index + 1) else { return false }
        let directory = URL(fileURLWithPath: flags[index + 1], isDirectory: true)
        Task { @MainActor in
            do {
                let configurationURL = directory.appendingPathComponent("configuration.json")
                guard var config = try ConfigurationStore(url: configurationURL).load() else {
                    throw AppCheckFailure(message: "missing check workspace")
                }
                config.preferences.listeners = .init(mixedPort: 31789, mihomoDNSPort: 31793, coreDNSPort: 31794, controllerPort: 31795)
                config.preferences.connectionMonitoringEnabled = true
                config.preferences.automationEnabled = false
                let store = AppStore(demoMode: false, configurationURL: configurationURL, initialConfiguration: config,
                                     credentials: LocalCredentialVault(configurationURL: configurationURL), managesSystemProxy: true)
                guard let proxy = store.configuration.proxies.first(where: { $0.id == store.selectedProxyID }) else {
                    throw AppCheckFailure(message: "missing selected node")
                }
                await store.testProxy(proxy)
                guard let latency = store.nodeTests[proxy.id]?.milliseconds, latency > 0 else {
                    throw AppCheckFailure(message: "selected node speed check returned no latency")
                }
                print("PASS selected node HTTPS latency: \(latency) ms")
                let original = SCDynamicStoreCopyProxies(nil) as NSDictionary?
                store.setSystemProxy(true)
                await store.runtimeTask?.value
                guard store.systemProxyEnabled else { throw AppCheckFailure(message: store.errorMessage ?? "switch did not enable") }
                if flags.contains("--system-proxy-crash") {
                    print("PASS proxy enabled before simulated process failure")
                    fflush(nil)
                    _ = kill(getpid(), SIGKILL)
                }
                var confirmed = false
                for _ in 0..<20 {
                    if (SCDynamicStoreCopyProxies(nil) as NSDictionary?)?["HTTPPort"] as? Int == 31789 {
                        confirmed = true
                        break
                    }
                    try await Task.sleep(for: .milliseconds(100))
                }
                var request = URLRequest(url: URL(string: "https://www.google.com/generate_204")!)
                request.timeoutInterval = 8
                let (_, response) = try await URLSession(configuration: .ephemeral).data(for: request)
                guard confirmed, (response as? HTTPURLResponse)?.statusCode == 204 else {
                    throw AppCheckFailure(message: "OS proxy or ordinary HTTPS check failed")
                }
                print("PASS macOS system proxy points to Veyra and ordinary HTTPS returns 204")
                store.setSystemProxy(false)
                await store.runtimeTask?.value
                for _ in 0..<30 {
                    let observed = SCDynamicStoreCopyProxies(nil) as NSDictionary?
                    if !store.systemProxyEnabled, observed == original {
                        print("PASS switch restored the exact prior macOS proxy settings")
                        exit(0)
                    }
                    try await Task.sleep(for: .milliseconds(100))
                }
                throw AppCheckFailure(message: "original system proxy settings did not return")
            } catch { print("FAIL system proxy check: \(error.localizedDescription)"); exit(1) }
        }
        return true
    }
    #endif

    private static func checkApplicationState() throws {
        let store = AppStore(demoMode: true)
        func check(_ condition: Bool, _ label: String) throws {
            guard condition else { throw AppCheckFailure(message: label) }
            print("PASS app state: \(label)")
        }
        let originalCount = store.sortedRules.count
        let rule = RoutingRule(name: "自检规则", priority: 100, match: RuleMatch(kind: .domain, value: "check.example"))
        store.saveRule(rule)
        try check(store.sortedRules.count == originalCount + 1, "rule insertion")
        store.toggleRule(rule.id, enabled: false)
        try check(store.sortedRules.first { $0.id == rule.id }?.enabled == false, "rule disable")
        store.moveRule(rule.id, direction: -1)
        try check(store.sortedRules.dropLast().last?.id == rule.id, "rule reordering")
        store.deleteRule(rule.id)
        try check(store.sortedRules.count == originalCount, "rule deletion")
        let dnsCount = store.profile?.dnsPolicies.count ?? 0
        let dns = DNSPolicy(name: "自检解析", domains: ["check.example"], mode: .publicOnly, publicResolvers: ["tls://223.5.5.5"])
        store.saveDNS(dns)
        try check(store.profile?.dnsPolicies.count == dnsCount + 1, "DNS policy insertion")
        store.deleteDNS(dns.id)
        try check(store.profile?.dnsPolicies.count == dnsCount, "DNS policy deletion")
        if let protectedID = store.profile?.rules.compactMap(\.dnsPolicyID).first {
            store.deleteDNS(protectedID)
            try check(store.saveError != nil && store.profile?.dnsPolicies.contains { $0.id == protectedID } == true, "referenced DNS cannot be deleted")
            store.saveError = nil
        }
        let profileCount = store.configuration.profiles.count
        let oldProfile = store.configuration.selectedProfileID!
        store.duplicateProfile()
        try check(store.configuration.profiles.count == profileCount + 1, "profile duplication")
        let copyID = store.configuration.selectedProfileID!
        store.selectProfile(oldProfile)
        store.removeProfile(copyID)
        try check(store.configuration.profiles.count == profileCount, "profile deletion")
        store.testRequest(RequestContext(domain: "status.example.corp"))
        try check(store.diagnostics.first?.decision.ruleName == "公开状态页", "explicit DNS exception routing")
        store.testRequest(RequestContext(domain: "docs.example.net"))
        try check(store.diagnostics.first?.decision.action == .proxy && store.diagnostics.first?.dnsName == "默认解析 · 公网上游", "proxy request retains default DNS policy")
        try check(store.issues.filter { $0.severity == .error }.isEmpty, "edited configuration remains valid")
    }

    private struct AppCheckFailure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    static func captureIfRequested(store: AppStore) {
        guard !snapshotStarted,
              let index = CommandLine.arguments.firstIndex(of: "--snapshot-dir"),
              CommandLine.arguments.indices.contains(index + 1), store.demoMode else { return }
        snapshotStarted = true
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 35) {
            FileHandle.standardError.write(Data("FAIL native snapshot deadline exceeded\n".utf8))
            exit(2)
        }
        let directory = URL(fileURLWithPath: CommandLine.arguments[index + 1], isDirectory: true)
        Task { @MainActor in
            do {
                guard !FileManager.default.fileExists(atPath: directory.path) else {
                    throw SnapshotError.outputExists
                }
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                try await Task.sleep(for: .milliseconds(700))
                guard let window = NSApplication.shared.windows.first(where: { $0.isVisible && $0.canBecomeMain && $0.frame.width > 700 && $0.contentView != nil }) else {
                    throw SnapshotError.noWindow
                }
                window.setContentSize(NSSize(width: 1320, height: 840))
                for section in [AppSection.overview, .runtime, .rules, .dns, .profiles, .automation, .diagnostics, .settings] {
                    store.section = section
                    if section == .runtime { store.executionMode = .isolated }
                    if section == .diagnostics { store.testRequest(RequestContext(domain: "status.example.corp")) }
                    try await Task.sleep(for: .milliseconds(250))
                    try capture(window: window, to: directory.appendingPathComponent("\(section.rawValue).png"))
                }
                store.section = .rules
                store.newRule()
                try await Task.sleep(for: .milliseconds(400))
                guard let ruleSheet = window.attachedSheet else { throw SnapshotError.noWindow }
                try capture(window: ruleSheet, to: directory.appendingPathComponent("rule-editor.png"))
                store.ruleToEdit = nil
                try await Task.sleep(for: .milliseconds(300))
                store.dnsToEdit = store.profile?.dnsPolicies.first
                try await Task.sleep(for: .milliseconds(400))
                guard let dnsSheet = window.attachedSheet else { throw SnapshotError.noWindow }
                try capture(window: dnsSheet, to: directory.appendingPathComponent("dns-editor.png"))
                store.dnsToEdit = nil
                try await Task.sleep(for: .milliseconds(300))
                store.showConfiguration = true
                try await Task.sleep(for: .milliseconds(400))
                guard let previewSheet = window.attachedSheet else { throw SnapshotError.noWindow }
                try capture(window: previewSheet, to: directory.appendingPathComponent("configuration-preview.png"))
                store.showConfiguration = false
                try await Task.sleep(for: .milliseconds(300))
                store.appearance = "dark"
                store.section = .rules
                try await Task.sleep(for: .milliseconds(300))
                try capture(window: window, to: directory.appendingPathComponent("rules-dark.png"))
                print("PASS rendered 12 native view snapshots at \(directory.path)")
                DispatchQueue.main.async { NSApplication.shared.terminate(nil) }
            } catch {
                print("FAIL native snapshot: \(error.localizedDescription)")
                exit(1)
            }
        }
    }

    private static func capture(window: NSWindow, to url: URL) throws {
        guard let contentView = window.contentView else { throw SnapshotError.noWindow }
        let view = contentView.superview ?? contentView
        window.displayIfNeeded()
        view.layoutSubtreeIfNeeded()
        view.displayIfNeeded()
        guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { throw SnapshotError.renderFailed }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        guard let data = bitmap.representation(using: .png, properties: [:]) else { throw SnapshotError.renderFailed }
        try data.write(to: url, options: .withoutOverwriting)
        CATransaction.flush()
        if let layer = view.layer,
           let rendered = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: bitmap.pixelsWide, pixelsHigh: bitmap.pixelsHigh, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
           let context = NSGraphicsContext(bitmapImageRep: rendered)?.cgContext {
            context.scaleBy(x: CGFloat(rendered.pixelsWide) / view.bounds.width, y: CGFloat(rendered.pixelsHigh) / view.bounds.height)
            context.setFillColor(NSColor.windowBackgroundColor.cgColor)
            context.fill(view.bounds)
            layer.render(in: context)
            if let png = rendered.representation(using: .png, properties: [:]) {
                try png.write(to: url.deletingPathExtension().appendingPathExtension("layer.png"), options: .withoutOverwriting)
            }
        }
    }

    private enum SnapshotError: LocalizedError {
        case outputExists, noWindow, renderFailed
        var errorDescription: String? {
            switch self {
            case .outputExists: "Snapshot output directory already exists; use a new directory."
            case .noWindow: "No application-owned window is available."
            case .renderFailed: "Could not render the application's native content view."
            }
        }
    }
}
