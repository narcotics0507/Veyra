import Foundation
import Darwin
import NetworkPolicy
import NetworkSystemAccess
import NetworkSystemFirewall
import CPhysicalHostAuthority
import CSystemTun
import os

@main
struct VeyraSystemServiceMain {
    static func main() async {
        // This executable is never invoked as root on the host by build/test scripts.
        let arguments = Array(CommandLine.arguments.dropFirst())
        do {
            guard let verb = arguments.first else { throw ServiceFailure.usage }
            if verb == "self-check" {
                guard arguments.count == 1, geteuid() != 0 else { throw ServiceFailure.usage }
                try ServiceSelfChecks.run(); print("service-pure-checks-ok"); return
            }
            if verb == "enroll-physical-install" || verb == "install-physical-system-service" {
                let approveReconnect = verb == "install-physical-system-service" &&
                    arguments.count == 3 && arguments[2] == "--approve-one-test-reconnect"
                guard arguments.count == 2 || approveReconnect, let uid = UInt32(arguments[1]) else { throw ServiceFailure.usage }
                umask(0o077)
                let client = try PhysicalHostEnrollment.record(ownerUID: uid)
                if verb == "install-physical-system-service" {
                    guard let codeHash = client.codeHashes.first else { throw ServiceFailure.invalidInput }
                    try await GuestInstaller.install(ownerUID: client.uid, exactCDHash: codeHash)
                    try GuestInstaller.fixedTool(.bootstrapPhysicalWatchdog)
                    try GuestInstaller.fixedTool(.bootstrap)
                    if approveReconnect {
                        guard veyra_host_authorize_one_reconnect() == 0 else { throw ServiceFailure.ioFailure }
                        let report = await DarwinPFFirewall().preflightFreshPhysicalCapture()
                        let incomplete = report.incompleteChecks.joined(separator: ",")
                        let findings = report.findings.map(\.rawValue).joined(separator: ",")
                        Logger(subsystem: "org.networkclient.system", category: "physical-capture")
                            .notice("Physical installation readback. Findings=\(findings, privacy: .public) incomplete=\(incomplete, privacy: .public) policyUnchanged=\(report.policyReadbackUnchanged)")
                    }
                    print("physical-service-installed-idle-watchdog-loaded-capture-not-started")
                } else { print("physical-install-consent-recorded-no-service-or-network-changes") }
                return
            }
            if verb == "provision-marker" {
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                try InstalledManifest.verifyStagedSelf()
                umask(0o077); try GuestAuthority.provisionMarker(); print("guest-authority-provisioned"); return
            }
            try GuestAuthority.require(); umask(0o077)
            switch verb {
            case "install":
                guard arguments.count == 3, let uid = UInt32(arguments[1]), let hash = decodeHex(arguments[2]) else { throw ServiceFailure.usage }
                try await GuestInstaller.install(ownerUID: uid, exactCDHash: hash)
                print("installed-not-started")
            case PhysicalHostTrial.watchdogVerb:
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                try PhysicalHostTrial.runWatchdog()
            case PhysicalHostTrial.recoveryVerb:
                guard arguments.count == 1, try !GuestAuthority.isVirtualMac() else { throw ServiceFailure.usage }
                try await recoverPhysicalTrialIfNeeded()
            case "arm-physical-host-trial":
                guard arguments.count == 2, let seconds = UInt32(arguments[1]), try !GuestAuthority.isVirtualMac() else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify()
                try await provePhysicalTrialCanStart()
                try PhysicalHostTrial.arm(seconds: seconds)
                print("physical-trial-granted-no-capture-implied")
            case "serve":
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify()
                try GuestAuthority.require()
                let store = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: ServicePaths.store))
                let dataPlane = GuestDataPlane()
                let handler = GuestSystemOperationHandler(store: store, dataPlane: dataPlane)
                let coordinator = try SystemLeaseCoordinator(store: store, operationHandler: handler,
                    unlockAuthorizer: AuthorizationServicesSystemUnlockAuthorizer())
                let virtual = try GuestAuthority.isVirtualMac()
                if virtual {
                    let recoveryContext = try? await coordinator.administrativeRecoveryContext()
                    do { try await dataPlane.restoreArmedProtectionOnStartup(context: recoveryContext) }
                    catch { FileHandle.standardError.write(Data("veyra-system-service: startup-protection-unverified-recovery-required\n".utf8)) }
                }
                // Physical service monitors only an explicitly activated session.
                // The independent watchdog recovers stale capture at boot.
                let monitor = virtual ? nil : Task { await dataPlane.monitorPhysicalHealth() }
                defer { monitor?.cancel() }
                let server = try GuestIPCServer(store: store, coordinator: coordinator)
                let signals = GuestSignalMonitor(dataPlane: dataPlane)
                defer { withExtendedLifetime(signals) {} }
                // A plan's existence never executes it. Only Access-minted explicit owner operations can apply.
                try await server.run()
            case "bootstrap":
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify(); try GuestInstaller.fixedTool(.bootstrap); print("service-bootstrapped-no-capture-implied")
            case "bootout":
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify(); try GuestInstaller.fixedTool(.bootout); print("service-booted-out-protection-not-cleared")
            case "provision-topology":
                guard (4...11).contains(arguments.count) else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify()
                try provisionTopology(interface: arguments[1], gateway: arguments[2], resolvers: Array(arguments.dropFirst(3)))
                print("topology-provisioned-not-activated")
            case "offline-recover-keep-protection", "offline-recover-and-unlock":
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify()
                try GuestAuthority.require()
                let store = try await openOfflineRecoveryStore()
                let coordinator = try SystemLeaseCoordinator(store: store)
                let unlock = verb == "offline-recover-and-unlock"
                if unlock {
                    let context = try await coordinator.administrativeRecoveryContext()
                    let evidence: GuestRestorationEvidence
                    if try GuestDataPlaneRecord.load() == nil {
                        evidence = try await GuestRecovery.verifiedNoDataPlaneEvidence(context: context)
                    } else {
                        try await GuestRecovery.restore(unlock: true)
                        evidence = try await GuestRecovery.verifiedRestorationEvidence(requireUnlocked: true)
                    }
                    try GuestAuthority.require()
                    let proof = try store.recordVerifiedAdministrativeRecovery(context: context,
                        baselineDigest: evidence.baselineDigest, observedDigest: evidence.observedDigest)
                    try GuestAuthority.require(); try await coordinator.reconcileAfterAdministrativeRecovery(proof: proof)
                    print("offline-restoration-and-owned-unlock-verified")
                } else {
                    try await GuestRecovery.restore(unlock: false)
                    print("offline-network-restored-protection-retained-access-intent-not-cleared")
                }
            case "uninstall":
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify()
                try GuestAuthority.require()
                let store = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: ServicePaths.store))
                let coordinator = try SystemLeaseCoordinator(store: store)
                try await coordinator.requireIdleForUninstall()
                // Retain this flock through all removal. launchd must already have been booted out.
                try await GuestInstaller.uninstall()
                withExtendedLifetime(coordinator) {}
                withExtendedLifetime(store) {}
                print("binaries-and-job-removed-evidence-account-and-marker-retained")
            case "inspect":
                guard arguments.count == 1 else { throw ServiceFailure.usage }
                _ = try InstalledManifest.verify()
                let record = try GuestDataPlaneRecord.load()
                let pf = try await DarwinPFFirewall().inspect()
                print("data-plane-phase=" + (record?.phase.rawValue ?? "absent"))
                print("pf-phase=" + (pf.journal?.phase.rawValue ?? "absent"))
                print("pf-kernel-readback=" + (pf.kernelPolicyVerified ? "verified" : "unverified"))
                print("traffic-enforcement-proof=unverified")
            default: throw ServiceFailure.usage
            }
        } catch {
            // No OS/compiler/provider descriptions, request payloads, command arguments, credentials or paths.
            let code = (error as? ServiceFailure)?.rawValue ?? (error as? SystemAccessError)?.rawValue ?? "operation-failed"
            FileHandle.standardError.write(Data(("veyra-system-service: " + code + "\n").utf8))
            exit(1)
        }
    }
    private static func openOfflineRecoveryStore() async throws -> RootOwnedSystemStore {
        let deadline = ContinuousClock.now + .seconds(25)
        while true {
            do {
                return try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: ServicePaths.store))
            } catch SystemAccessError.machineBusy where ContinuousClock.now < deadline {
                // launchctl bootout can return while the departing daemon still holds its store.
                try await Task.sleep(for: .milliseconds(100))
            }
        }
    }

    private static func provePhysicalTrialCanStart() async throws {
        let store = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: ServicePaths.store))
        let coordinator = try SystemLeaseCoordinator(store: store)
        try await coordinator.requireIdleForUninstall()
        try await GuestRecovery.requireUninstallable()
        try await DarwinPFFirewall().requireFreshPhysicalCaptureCompatibility()
        withExtendedLifetime(coordinator) {}
        withExtendedLifetime(store) {}
    }

    private static func recoverPhysicalTrialIfNeeded() async throws {
        _ = try InstalledManifest.verify()
        let store = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: ServicePaths.store))
        let coordinator = try SystemLeaseCoordinator(store: store)
        do {
            try await coordinator.requireIdleForUninstall()
            try await GuestRecovery.requireUninstallable()
            print("physical-trial-idle-and-restoration-readback-verified")
            return
        } catch { /* Pending or unreadable state is never treated as an idle success. */ }
        let context = try await coordinator.administrativeRecoveryContext()
        let evidence: GuestRestorationEvidence
        if try GuestDataPlaneRecord.load() == nil {
            evidence = try await GuestRecovery.verifiedNoDataPlaneEvidence(context: context)
        } else {
            try await GuestRecovery.restore(unlock: true)
            evidence = try await GuestRecovery.verifiedRestorationEvidence(requireUnlocked: true)
        }
        let proof = try store.recordVerifiedAdministrativeRecovery(context: context,
            baselineDigest: evidence.baselineDigest, observedDigest: evidence.observedDigest)
        try await coordinator.reconcileAfterAdministrativeRecovery(proof: proof)
        print("physical-trial-restoration-readback-verified")
    }

    private static func decodeHex(_ text: String) -> Data? {
        guard [40, 64].contains(text.utf8.count), text.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        let bytes = Array(text.utf8); var output = Data()
        for offset in stride(from: 0, to: bytes.count, by: 2) {
            guard let byte = UInt8(String(decoding: bytes[offset..<(offset + 2)], as: UTF8.self), radix: 16) else { return nil }
            output.append(byte)
        }
        return output
    }
    private static func provisionTopology(interface: String, gateway: String, resolvers: [String]) throws {
        try GuestAuthority.require()
        let store = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: ServicePaths.store))
        defer { withExtendedLifetime(store) {} }
        if let state = try GuestDataPlaneRecord.load(), ![.unlocked, .restored].contains(state.phase) { throw ServiceFailure.recoveryRequired }
        let dns = DNSPolicy(name: "Guest literal upstreams", domains: ["."], mode: .publicOnly,
                            internalResolvers: [], publicResolvers: resolvers)
        let profile = NetworkProfile(name: "Guest topology template", defaultAction: .direct, dnsPolicies: [dns])
        let plan = TrustedGuestPlan(schemaVersion: 1, labID: "VeyraLab-34qbp4i8", generationID: UUID(), autoStart: false,
            profile: profile, proxies: [], physicalInterface: interface, physicalGatewayIPv4: gateway, dnsUpstreams: resolvers)
        try plan.validate(); _ = try GuestRoutes.physicalDefault(plan: plan)
        let directory = try RootFiles.openDirectory(ServicePaths.base); defer { close(directory) }
        try RootFiles.writeNew(JSONEncoder().encode(plan), directory: directory, name: "guest-plan.json")
    }
}

private enum ServiceSelfChecks {
    struct Tiny: Codable { let n: Int }
    static func run() throws {
        try BoundedHTTPResponse.runPureChecks()
        try GuestTrafficMapping.runPureChecks()
        try PhysicalHostTrial.selfCheck()
        let firstSignal = FirstShutdownSignal()
        guard firstSignal.claim(), !firstSignal.claim(), !firstSignal.claim() else { throw ServiceFailure.invalidInput }
        guard try GuestRecovery.replayingCompletedUnlock(recordedUnlocked: false, phase: .unlocked, unlock: true),
              try GuestRecovery.replayingCompletedUnlock(recordedUnlocked: true, phase: .unlockedPreservingPF, unlock: true),
              try !GuestRecovery.replayingCompletedUnlock(recordedUnlocked: false, phase: .retainedLocked, unlock: true)
        else { throw ServiceFailure.invalidInput }
        for (recordedUnlocked, phase, unlock) in [(true, PFJournalPhase.retainedLocked, true),
                                                   (false, PFJournalPhase.unlocked, false)] {
            do {
                _ = try GuestRecovery.replayingCompletedUnlock(recordedUnlocked: recordedUnlocked, phase: phase, unlock: unlock)
                throw ServiceFailure.invalidInput
            } catch ServiceFailure.recoveryRequired { /* no completion proof */ }
        }
        let fixedProbeID = UUID(uuidString: "A7223302-0179-4EF3-8489-2346D0A44272")!
        guard PrivateEngineControl.Read.appliedDefaultProxyDelay(fixedProbeID).path ==
            "/proxies/proxy-a7223302-0179-4ef3-8489-2346d0a44272/delay?url=https%3A%2F%2Fwww.google.com%2Fgenerate_204&timeout=11000",
              PrivateEngineControl.Read.appliedDefaultProxyDelay(fixedProbeID).timeoutNanoseconds == 12_000_000_000,
              PrivateEngineControl.Read.connections.path == "/connections" else { throw ServiceFailure.invalidInput }
        let valid: Tiny = try StrictJSON.decode(Data("{\"n\":1}".utf8))
        guard valid.n == 1 else { throw ServiceFailure.invalidInput }
        for malformed in ["{\"n\":1,\"n\":2}", "{\"n\":1,\"\\u006e\":2}", "{\"n\":1,\"path\":\"/tmp/x\"}", "{\"n\":true}"] {
            do { let _: Tiny = try StrictJSON.decode(Data(malformed.utf8)); throw ServiceFailure.backendProofUnavailable }
            catch ServiceFailure.backendProofUnavailable { throw ServiceFailure.backendProofUnavailable }
            catch { /* expected rejection */ }
        }
        // These do not open privileged paths, allocate a utun, spawn processes or mutate networking.
        let v4 = try GuestCaptureNetworks.halves(family: AF_INET, bytes: [192, 168, 64, 12], prefix: 24)
        guard Set(v4.map(\.destination)) == ["192.168.64.0", "192.168.64.128"], v4.allSatisfy({ $0.prefix == 25 }) else { throw ServiceFailure.invalidInput }
        var v6 = [UInt8](repeating: 0, count: 16); v6[0] = 0xfd; v6[15] = 1
        let v6Routes = try GuestCaptureNetworks.halves(family: AF_INET6, bytes: v6, prefix: 64)
        guard v6Routes.count == 2, v6Routes.allSatisfy({ $0.prefix == 65 }), Set(v6Routes.map(\.destination)).count == 2 else { throw ServiceFailure.invalidInput }
        var route = OwnedRoute(kind: .capture, family: AF_INET6, destination: "fd00::", prefix: 65,
                               interfaceIndex: 17, gatewayFamily: AF_LINK, gateway: "")
        route.flags = 1; route.phase = .installed
        var native = veyratun_route_identity()
        native.family = AF_INET6; native.prefix_length = 65; native.interface_index = 17
        native.gateway_family = AF_LINK; native.flags = 1
        withUnsafeMutableBytes(of: &native.destination) { $0.copyBytes(from: Array("fd00::".utf8)) }
        guard route.matches(native, includeFlags: true) else { throw ServiceFailure.invalidInput }
        native.flags = 2
        guard !route.matches(native, includeFlags: true), route.matches(native, includeFlags: false) else { throw ServiceFailure.invalidInput }
        do { _ = try EngineLaunchReceipt(veyratun_launch_receipt()).native(); throw ServiceFailure.backendProofUnavailable }
        catch ServiceFailure.backendProofUnavailable { throw ServiceFailure.backendProofUnavailable }
        catch { /* invalid unbound/PID-zero launch receipt rejected */ }
        let secret = "self-check-ephemeral-not-for-output"
        let proxy = ProxyEndpoint(name: "bounded", host: "203.0.113.9", username: "bounded", credentialReference: "check")
        let profile = NetworkProfile(name: "bounded", dnsPolicies: [DNSPolicy(name: "literal", domains: ["."], mode: .publicOnly, publicResolvers: ["192.0.2.53"])])
        let submission = try SystemPolicySubmission(profile: profile, proxies: [proxy], ephemeralCredentials: ["check": secret])
        guard !String(describing: submission).contains(secret), Mirror(reflecting: submission).children.isEmpty else { throw ServiceFailure.invalidInput }
        let modern = ProxyEndpoint(name: "typed modern node", kind: .hysteria2, host: "node.example.invalid",
                                   port: 443, credentialReference: "modern-check")
        let modernProfile = NetworkProfile(name: "typed system scene", defaultAction: .proxy, defaultProxyID: modern.id,
            dnsPolicies: [DNSPolicy(name: "encrypted public", domains: ["."], mode: .publicOnly)])
        try GuestDataPlane.validateSubmission(profile: modernProfile, proxies: [modern])
        let topology = GuestPhysicalTopology(schemaVersion: 1, interface: "en42", gatewayIPv4: "192.0.2.1")
        let derived = topology.plan(generationID: UUID(), profile: modernProfile, proxies: [modern])
        guard derived.profile == modernProfile, derived.proxies == [modern],
              derived.dnsUpstreams == ["223.5.5.5"] else { throw ServiceFailure.invalidInput }
        var badCycle = modern; badCycle.host = "127.0.0.1"; badCycle.port = TrustedGuestPlan.listeners.mixedPort
        var badProfile = modernProfile; badProfile.defaultProxyID = badCycle.id
        do { try GuestDataPlane.validateSubmission(profile: badProfile, proxies: [badCycle]); throw ServiceFailure.backendProofUnavailable }
        catch ServiceFailure.backendProofUnavailable { throw ServiceFailure.backendProofUnavailable }
        catch { /* Compiler still rejects a local control/listener cycle. */ }
        // Metadata-only fixtures check phase semantics; they are NOT kernel enforcement evidence.
        var lockJSON: [String: Any] = ["ownershipID": UUID().uuidString, "bootSessionID": UUID().uuidString,
            "anchor": "com.veyra.networkclient", "phase": "armed", "installedRuleDigest": String(repeating: "0", count: 64),
            "evidence": "guardedGuestKernelReadback", "rulesClaimedByKernelOwner": true,
            "policy": try JSONSerialization.jsonObject(with: JSONEncoder().encode(PFPolicy.retainedLock(maintenance: nil)))]
        let initialLock = try JSONDecoder().decode(PFArmReceipt.self, from: JSONSerialization.data(withJSONObject: lockJSON))
        guard initialLock.lockConfigurationVerified, !initialLock.networkStartAuthorized else { throw ServiceFailure.invalidInput }
        lockJSON["policy"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(
            PFPolicy(engineUID: PFEngineUID(rawValue: 299), tunnelInterface: PFInterface(rawValue: "utun7"))))
        let enginePolicy = try JSONDecoder().decode(PFArmReceipt.self, from: JSONSerialization.data(withJSONObject: lockJSON))
        guard !enginePolicy.lockConfigurationVerified, enginePolicy.networkStartAuthorized else { throw ServiceFailure.invalidInput }
        let manifest = InstalledManifest(schemaVersion: 1, labID: "VeyraLab-34qbp4i8",
            sha256: Dictionary(uniqueKeysWithValues: InstalledManifest.binaries.map { ($0, String(repeating: "0", count: 64)) }))
        try manifest.validate()
        let client = try SystemClientRegistration(uid: 501, codeHashes: [Data(repeating: 3, count: 20)])
        let device = String(repeating: "1", count: 64)
        let hostConsent = PhysicalHostEnrollment(schemaVersion: 1, installationID: UUID(), deviceDigest: device,
                                                client: client, artifactDigests: manifest.sha256)
        let savedConsent: PhysicalHostEnrollment = try StrictJSON.decode(JSONEncoder().encode(hostConsent))
        try savedConsent.validate(device: device, exactClient: client, manifest: manifest)
        let otherClient = try SystemClientRegistration(uid: 501, codeHashes: [Data(repeating: 4, count: 20)])
        var artifacts = manifest.sha256; artifacts["VeyraPFBackend"] = String(repeating: "2", count: 64)
        let otherManifest = InstalledManifest(schemaVersion: manifest.schemaVersion, labID: manifest.labID, sha256: artifacts)
        let helperHash = Data(repeating: 8, count: 20)
        let pins = PhysicalHostEnrollment.ClientPins(schemaVersion: 1, helperCodeHashes: [helperHash], engineDigests: manifest.sha256)
        try pins.validate(daemonCodeHash: helperHash, manifest: manifest)
        do {
            try pins.validate(daemonCodeHash: Data(repeating: 9, count: 20), manifest: manifest)
            throw ServiceFailure.backendProofUnavailable
        } catch ServiceFailure.digestMismatch { /* swapped installer service rejected */ }
        for (binding, candidateClient, candidateManifest) in [(String(repeating: "9", count: 64), client, manifest),
                                                               (device, otherClient, manifest), (device, client, otherManifest)] {
            do {
                try savedConsent.validate(device: binding, exactClient: candidateClient, manifest: candidateManifest)
                throw ServiceFailure.backendProofUnavailable
            } catch ServiceFailure.invalidInput { /* no implicit re-approval */ }
        }
        guard InstalledManifest.binaries.count == 5,
              SystemPolicySubmission.maximumEncodedBytes <= SystemAccessLimits.maximumFrameBytes,
              ServicePaths.socket.utf8.count < 104,
              SystemRuntimeBinding.controllerSocketPath == ServicePaths.control + "/core.sock" else { throw ServiceFailure.invalidInput }
    }
}
