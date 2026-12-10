import Foundation
import Darwin
import NetworkPolicy
import NetworkSystemAccess
import NetworkSystemFirewall
import NetworkSystemNetworking
import CPhysicalHostAuthority
import CSystemTun
import os

struct GuestActivationEvidence: Sendable {
    let generationID: UUID
    let pfReceiptID: UUID
    let routeCount: Int
    let health: PrivateEngineHealth
    // Kernel configuration/identity/readiness are not an end-to-end traffic leak proof.
    var trafficEnforcementProven: Bool { false }
}

struct GuestCheckpoint: Sendable {
    let generationID: UUID
    let generation: PreparedGeneration
    let tunName: String
    let mtu: Int
    let plan: TrustedGuestPlan
}

/// This actor is the ONLY data-plane mutator. The Access coordinator must first persist armed intent
/// and supply an opaque AuthorizedSystemLeaseOperation. Install and startup never call activate.
actor GuestDataPlane {
    private let firewall = DarwinPFFirewall()
    private var dns: DNSSettingsTransactionController?
    private var record: GuestDataPlaneRecord?
    private var tun: Int32 = -1
    private var mihomo: pid_t?
    private var coreDNS: pid_t?
    private var prepared: PreparedGeneration?
    private var identity: EngineIdentity?
    private var busy = false
    private var shutdownRequested = false
    private var monitoringSession: UUID?
    private var ownerRetainedProtection = false
    private var checkpoints: [UUID: GuestCheckpoint] = [:]
    private var checkpointOrder: [UUID] = []
    private var latestEvidence: SystemCaptureEvidence?
    private let readWorker = PrivateEngineReadWorker()
    private var readInFlight = false

    init() {}

    /// Startup restores only an already durable armed intent; never starts engines or capture routes.
    /// Even a cold boot gets a fresh boot-scoped PF token and independently verified locked policy.
    func restoreArmedProtectionOnStartup(context: SystemAdministrativeRecoveryContext?) async throws {
        try GuestAuthority.require()
        let inspection = try await firewall.inspect()
        let accessArmed = context?.protectionID != nil
        guard accessArmed || inspection.journal?.protectionRequested == true else { return }
        let engine = try EngineIdentity.load(); identity = engine
        var saved = try GuestDataPlaneRecord.load()
        if let saved { try await GuestRecovery.terminateRecordedEngines(saved, identity: engine) }
        else { try await GuestRecovery.waitForQuiescence(identity: engine) }
        let receipt: PFArmReceipt
        if inspection.journal?.protectionRequested == true {
            try GuestAuthority.require(); receipt = try await firewall.restoreArmedProtectionOnStartup()
        } else {
            let topology = (try? GuestPhysicalTopology.saved()) ?? (try? GuestPhysicalTopology.resolve())
            let maintenance = topology.flatMap { try? GuestPhysicalFacts.maintenance(interface: $0.interface) }
            // Missing/offline topology can remove maintenance exceptions, never the deny policy.
            try GuestAuthority.require(); _ = try await firewall.prepareOwnedRootHook()
            try GuestAuthority.require(); receipt = try await firewall.arm(policy: .retainedLock(maintenance: maintenance))
        }
        guard receipt.evidence == .guardedGuestKernelReadback, receipt.rulesClaimedByKernelOwner,
              receipt.phase == .armed || receipt.phase == .retainedLocked else { throw ServiceFailure.backendProofUnavailable }
        if saved == nil {
            guard let generation = context?.generationID else { throw ServiceFailure.recoveryRequired }
            saved = GuestDataPlaneRecord(generationID: generation, identity: engine, mtu: 1500, bootSessionID: try GuestAuthority.bootSessionID())
        }
        guard var state = saved else { throw ServiceFailure.recoveryRequired }
        state.pfOwnershipID = receipt.ownershipID; state.phase = .recoveryRequired
        state.firewallUnlocked = false; state.restorationVerified = false
        state.mihomoPID = nil; state.coreDNSPID = nil; state.allChildrenReaped = true
        try state.save(); record = state
    }

    func preflightPhysicalCapture(reconnectConsent: SystemAdministratorAuthorization?) async throws {
        guard !busy, !shutdownRequested, tun < 0, mihomo == nil, coreDNS == nil else {
            throw SystemAccessError.physicalPFUnexpectedOwnership
        }
        // A quick Start after explicit unlock waits for the previous watchdog
        // to retire its grant. Fresh activation cannot reuse a released grant.
        if record?.phase == .unlocked, monitoringSession != nil, try PhysicalHostTrial.hasPendingRecovery() {
            throw SystemAccessError.physicalTrialNotGranted
        }
        if ownerRetainedProtection, try await verifiedRetainedProtection() { return }
        if let previous = try GuestDataPlaneRecord.load(),
           previous.phase != .unlocked || !previous.restorationVerified || !previous.firewallUnlocked {
            throw SystemAccessError.physicalPFUnexpectedOwnership
        }
        do { try await GuestRecovery.requireUninstallable() }
        catch { throw SystemAccessError.physicalPFUnexpectedOwnership }
        _ = try await physicalTrialNeedsReconnect(reconnectConsent: reconnectConsent)
        guard !busy, !shutdownRequested else { throw SystemAccessError.physicalPFUnexpectedOwnership }
    }

    func monitorPhysicalHealth() async {
        while !Task.isCancelled {
            if let monitoringSession, !busy, !shutdownRequested, let record {
                do {
                    switch record.phase {
                    case .active:
                        let verified = try await verifiedCaptureState()
                        guard let checkpoint = checkpoints[verified.generationID] else { break }
                        _ = try GuestRoutes.physicalDefault(plan: checkpoint.plan)
                        try PhysicalHostTrial.reportHealth(.capturing, session: monitoringSession)
                    case .restored:
                        if ownerRetainedProtection, try await verifiedRetainedProtection() {
                            try PhysicalHostTrial.reportHealth(.retainedProtection, session: monitoringSession)
                        }
                    case .unlocked where record.restorationVerified && record.firewallUnlocked:
                        try PhysicalHostTrial.reportHealth(.released, session: monitoringSession)
                    default: break
                    }
                } catch {
                    // An unverified sample never renews the independent grant.
                }
            }
            do { try await Task.sleep(for: .seconds(5)) }
            catch { return }
        }
    }

    private func verifiedRetainedProtection() async throws -> Bool {
        guard let snapshot = record, snapshot.phase == .restored, snapshot.restorationVerified,
              !snapshot.firewallUnlocked, tun < 0, mihomo == nil, coreDNS == nil,
              let ownership = snapshot.pfOwnershipID else { return false }
        let inspection = try await firewall.inspect()
        return record?.phase == .restored && record?.routeReceiptID == snapshot.routeReceiptID &&
            inspection.evidence == .guardedGuestKernelReadback && inspection.kernelPolicyVerified &&
            inspection.journal?.phase == .retainedLocked && inspection.journal?.ownershipID == ownership
    }

    private func physicalTrialNeedsReconnect(reconnectConsent: SystemAdministratorAuthorization? = nil) async throws -> Bool {
        let report = await firewall.preflightFreshPhysicalCapture()
        if report.allowsActivation { return false }
        let reconnectApproved = report.stateTableEmpty == false && veyra_host_reconnect_authorized() == 0
        if report.allowsPreviouslyApprovedConnectionReset {
            if reconnectApproved { return true }
            if let reconnectConsent {
                try reconnectConsent.consumeReconnectConsent()
                guard veyra_host_reauthorize_reconnect() == 0 else {
                    throw SystemAccessError.physicalPFActiveStates
                }
                return true
            }
        }
        let findings = report.findings.map(\.rawValue).joined(separator: ",")
        let incomplete = report.incompleteChecks.joined(separator: ",")
        Logger(subsystem: "org.networkclient.system", category: "physical-capture")
            .notice("Physical capture refused. Findings=\(findings, privacy: .public) incomplete=\(incomplete, privacy: .public) policyUnchanged=\(report.policyReadbackUnchanged) reconnectApproved=\(reconnectApproved)")
        // Active connections are expected during an approved reconnect. Report
        // the independent finding that still prevents the trial from starting.
        let blocker = reconnectApproved
            ? report.findings.first { $0 != .foregroundExistingStates } ?? report.status
            : report.status
        switch blocker {
        case .foregroundExistingStates: throw SystemAccessError.physicalPFActiveStates
        case .foreignPolicy: throw SystemAccessError.physicalPFForeignPolicy
        case .nonLoopbackSkip: throw SystemAccessError.physicalPFUnsafeSkip
        case .unexpectedOwnedState: throw SystemAccessError.physicalPFUnexpectedOwnership
        case .compatible, .unverified: throw SystemAccessError.physicalPFUnverified
        }
    }

    func activate(generationID: UUID, profile: NetworkProfile, proxies: [ProxyEndpoint],
                  credentialProvider: any EngineCredentialProvider,
                  settings: SystemAccessSettings = .init(), checkpoint: GuestCheckpoint? = nil) async throws -> GuestActivationEvidence {
        guard !busy, !shutdownRequested else { throw ServiceFailure.machineBusy }; busy = true; defer { busy = false }
        var currentStep = "authority-and-policy"
        var activated = false
        defer {
            if !activated {
                Logger(subsystem: "org.networkclient.system", category: "physical-capture")
                    .error("System capture stopped at \(currentStep, privacy: .public)")
            }
        }
        try GuestAuthority.requireCapture()
        let physical = try !GuestAuthority.isVirtualMac()
        let resumingProtected = physical && ownerRetainedProtection
        ownerRetainedProtection = false
        if physical { monitoringSession = try PhysicalHostTrial.currentMonitoringSession() }
        try settings.validate()
        guard settings.mode == .systemTunnel, settings.protection == .globalWhileArmed else { throw ServiceFailure.invalidInput }
        _ = try InstalledManifest.verify()
        let engine = try EngineIdentity.load(); identity = engine
        try Self.validateSubmission(profile: profile, proxies: proxies)
        currentStep = "fresh-PF-readback"
        var reconnect = false
        if tun >= 0 {
            // Keep the native FD/interface identity stable so immutable old root configs remain valid.
            // No second engine runs while the old generation's rules/states are being replaced.
            try await stopAndRestore(unlock: false, closeTunnel: false)
        } else {
            guard mihomo == nil, coreDNS == nil, checkpoint == nil else { throw ServiceFailure.recoveryRequired }
            if let old = try GuestDataPlaneRecord.load(), ![.restored, .unlocked].contains(old.phase) { throw ServiceFailure.recoveryRequired }
            if physical {
                if resumingProtected {
                    guard try await verifiedRetainedProtection() else { throw ServiceFailure.recoveryRequired }
                } else {
                    reconnect = try await physicalTrialNeedsReconnect()
                }
                guard !shutdownRequested else { throw ServiceFailure.machineBusy }
                try GuestAuthority.requireCapture()
            }
        }
        // Resolve OS egress after retiring owned capture routes, never from imported interface/path fields.
        currentStep = "physical-route-and-DNS-baseline"
        let topology = try GuestPhysicalTopology.resolve()
        let plan = topology.plan(generationID: generationID, profile: profile, proxies: proxies)
        let captureNetworks = try GuestCaptureNetworks.discover(interface: plan.physicalInterface)
        let scopedEgress = try GuestRoutes.preflight(plan: plan, capture: captureNetworks)
        let maintenance = try GuestPhysicalFacts.maintenance(interface: plan.physicalInterface)
        let retainedMTU = tun >= 0 ? record?.mtu : nil
        var state = GuestDataPlaneRecord(generationID: generationID, identity: engine, mtu: settings.mtu, bootSessionID: try GuestAuthority.bootSessionID())
        let ownership = try await firewall.plannedHookOwnershipID()
        state.pfOwnershipID = ownership
        try state.save(); record = state
        do {
            currentStep = "PF-hook-install"
            try GuestAuthority.require()
            _ = try await firewall.prepareOwnedRootHook(expectedOwnershipID: ownership)
            currentStep = "PF-lock-and-approved-reconnect"
            try GuestAuthority.require()
            let locked = try await firewall.arm(policy: .retainedLock(maintenance: maintenance),
                                               resetPreviouslyApprovedConnections: reconnect)
            guard locked.lockConfigurationVerified else { throw ServiceFailure.backendProofUnavailable }
            state.phase = .locked; try state.save(); record = state

            // PF has been verified locked BEFORE the first interface/address/route/DNS/engine mutation.
            currentStep = "utun-configuration"
            state.phase = .configuring; try state.save(); record = state
            var descriptor: Int32 = -1, name = [CChar](repeating: 0, count: Int(VEYRATUN_IFNAME_SIZE))
            try GuestAuthority.require()
            let createdTunnel = tun < 0
            if createdTunnel {
                guard veyratun_create(0, &descriptor, &name, name.count) == 0 else { throw ServiceFailure.backendProofUnavailable }
                tun = descriptor
            } else {
                guard veyratun_name(tun, &name, name.count) == 0 else { throw ServiceFailure.backendProofUnavailable }
            }
            let interface = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            state.tunName = interface; state.tunInterfaceIndex = if_nametoindex(interface)
            guard state.tunInterfaceIndex != 0 else { throw ServiceFailure.backendProofUnavailable }
            try state.save(); record = state
            try GuestAuthority.require()
            if createdTunnel {
                guard veyratun_configure(tun, UInt32(settings.mtu), "198.18.0.1", 30, "fdfe:7665:7972::1", 126) == 0 else { throw ServiceFailure.backendProofUnavailable }
            } else {
                guard let retainedMTU,
                      veyratun_update_mtu(tun, UInt32(retainedMTU), UInt32(settings.mtu),
                          "198.18.0.1", 30, "fdfe:7665:7972::1", 126) == 0 else { throw ServiceFailure.backendProofUnavailable }
            }
            currentStep = "engine-configuration-and-DNS-receipt"
            let generation: PreparedGeneration
            if let checkpoint {
                guard checkpoint.generationID == generationID, checkpoint.tunName == interface, checkpoint.mtu == settings.mtu,
                      checkpoint.generation.profileID == profile.id else { throw ServiceFailure.backendProofUnavailable }
                generation = checkpoint.generation
            } else {
                let binding = try SystemRuntimeBinding(tunnel: SystemTunConfiguration(interfaceName: interface, mtu: UInt32(settings.mtu), ipv6Address: "fdfe:7665:7972::1/126"), physicalInterface: plan.physicalInterface)
                let material = try await ConfigurationCompiler.runtimeMaterial(profile: profile, proxies: proxies,
                    listeners: TrustedGuestPlan.listeners, credentialProvider: credentialProvider, systemBinding: binding)
                try GuestAuthority.require()
                generation = try material.write(to: URL(fileURLWithPath: ServicePaths.runtime))
            }
            try Self.prepareEngineConfigDescriptors(generation, identity: engine)
            prepared = generation; state.generation = generation.id; try state.save(); record = state
            dns = try DNSSettingsTransactionController.authorizedSystem()
            guard let dns else { throw ServiceFailure.backendProofUnavailable }
            if let previous = try dns.recoveryReceipt() {
                try dns.verifyRestored(receiptID: previous.id)
                try GuestAuthority.require(); try dns.retireRestoredReceipt(receiptID: previous.id)
            }
            try GuestAuthority.require()
            let dnsReceipt = try dns.prepare(virtualDNS: [DNSLiteralAddress(validating: "198.18.0.2")])
            state.dnsReceiptID = dnsReceipt.id; try state.save(); record = state

            // Both approved cores bind every outbound socket to the root-selected physical interface.
            // NO unscoped host escape pins: ordinary apps targeting a DNS/proxy IP still follow TUN policy.
            currentStep = "scoped-physical-egress-routes"
            for route in scopedEgress {
                try GuestRoutes.addScoped(route, record: &state); record = state
            }
            currentStep = "PF-tunnel-and-engine-rules"
            try GuestAuthority.require()
            let permitted = try await firewall.arm(policy: PFPolicy(engineUID: PFEngineUID(rawValue: engine.uid),
                                                                    tunnelInterface: PFInterface(rawValue: interface), maintenance: maintenance))
            guard permitted.networkStartAuthorized else { throw ServiceFailure.backendProofUnavailable }
            currentStep = "CoreDNS-spawn"
            state.phase = .starting; try state.save(); record = state
            try spawn(role: VEYRATUN_ROLE_COREDNS, generation: generation, identity: engine,
                      egressInterface: plan.physicalInterface, state: &state)
            currentStep = "Mihomo-spawn"
            try spawn(role: VEYRATUN_ROLE_MIHOMO, generation: generation, identity: engine,
                      egressInterface: plan.physicalInterface, state: &state)
            currentStep = "engine-readiness-probes"
            let health = try await waitUntilReady(generation: generation, identity: engine)
            guard health.ready else { throw ServiceFailure.backendProofUnavailable }
            try proveChildren(identity: engine)
            try captureProcessReceipts(identity: engine, state: &state)
            currentStep = "capture-routes-and-system-DNS"
            for network in captureNetworks {
                try GuestRoutes.addCapture(network, tun: tun, record: &state); record = state
            }
            try proveChildren(identity: engine)
            try GuestAuthority.require()
            _ = try dns.apply(receiptID: dnsReceipt.id)
            state.phase = .active; try state.save(); record = state
            checkpoints[generationID] = GuestCheckpoint(generationID: generationID, generation: generation,
                                                         tunName: interface, mtu: settings.mtu, plan: plan)
            checkpointOrder.removeAll { $0 == generationID }; checkpointOrder.append(generationID)
            while checkpointOrder.count > 4 { checkpoints.removeValue(forKey: checkpointOrder.removeFirst()) }
            activated = true
            return GuestActivationEvidence(generationID: generationID, pfReceiptID: ownership,
                                           routeCount: state.routes.count, health: health)
        } catch {
            // The latest write-ahead state is authoritative even if a mutator threw before returning.
            record = (try? GuestDataPlaneRecord.load()) ?? state
            do { try await stopAndRestore(unlock: false) }
            catch { if var state = record { state.phase = .recoveryRequired; try? state.save(); record = state } }
            throw ServiceFailure.recoveryRequired
        }
    }

    func restoreGeneration(_ generationID: UUID) async throws -> GuestActivationEvidence {
        guard let checkpoint = checkpoints[generationID], tun >= 0 else { throw SystemAccessError.generationUnavailable }
        return try await activate(generationID: generationID, profile: checkpoint.plan.profile,
            proxies: checkpoint.plan.proxies, credentialProvider: NoStoredCredentials(),
            settings: SystemAccessSettings(mtu: checkpoint.mtu), checkpoint: checkpoint)
    }

    func shutdownKeepingProtection() async throws {
        shutdownRequested = true
        latestEvidence = nil
        let deadline = DispatchTime.now().uptimeNanoseconds + 15_000_000_000
        while busy, DispatchTime.now().uptimeNanoseconds < deadline { try await Task.sleep(for: .milliseconds(50)) }
        guard !busy else { throw ServiceFailure.machineBusy }
        if record == nil { record = try GuestDataPlaneRecord.load() }
        if record == nil { return }
        if record?.phase == .unlocked, mihomo == nil, coreDNS == nil, tun < 0 { return }
        busy = true; defer { busy = false }
        try await stopAndRestore(unlock: false)
    }

    func disconnectKeepingProtection(requestedByOwner: Bool = false) async throws {
        guard !busy, !shutdownRequested else { throw ServiceFailure.machineBusy }; busy = true; defer { busy = false }
        ownerRetainedProtection = false
        try GuestAuthority.require(); try await stopAndRestore(unlock: false)
        ownerRetainedProtection = requestedByOwner
    }
    func explicitUnlock() async throws -> UUID {
        guard !busy, !shutdownRequested else { throw ServiceFailure.machineBusy }; busy = true; defer { busy = false }
        ownerRetainedProtection = false
        try GuestAuthority.require(); try await stopAndRestore(unlock: true)
        guard let record, record.restorationVerified, record.firewallUnlocked, let id = record.pfOwnershipID else { throw ServiceFailure.backendProofUnavailable }
        return id
    }
    func captureEvidence(for operation: AuthorizedSystemLeaseOperation, storedGeneration: StoredSystemGeneration) async throws -> SystemCaptureEvidence {
        let state = try await verifiedCaptureState(reportFailure: true)
        guard state.generationID == operation.targetGenerationID, let name = state.tunName,
              let pf = state.pfOwnershipID, let dnsID = state.dnsReceiptID else { throw ServiceFailure.backendProofUnavailable }
        let evidence = try SystemCaptureEvidence.verified(for: operation, storedGeneration: storedGeneration,
            ownedTunInterface: name, firewallReceiptID: pf, dnsReceiptID: dnsID, routeReceiptID: state.routeReceiptID)
        latestEvidence = evidence
        // Keep only a non-secret typed receipt, never the apply operation/submission credential dictionary.
        return evidence
    }
    func currentCaptureEvidence() async -> SystemCaptureEvidence? {
        guard let evidence = latestEvidence else { return nil }
        do {
            let state = try await verifiedCaptureState()
            guard state.generationID == evidence.generationID, let name = state.tunName,
                  let pf = state.pfOwnershipID, let dnsID = state.dnsReceiptID else { return nil }
            let refreshed = try evidence.revalidated(ownedTunInterface: name, firewallReceiptID: pf,
                dnsReceiptID: dnsID, routeReceiptID: state.routeReceiptID)
            latestEvidence = refreshed; return refreshed
        } catch { return nil }
    }
    private func verifiedCaptureState(reportFailure: Bool = false) async throws -> GuestDataPlaneRecord {
        var check: String? = "service state"
        defer {
            if reportFailure, let check {
                Logger(subsystem: "org.networkclient.system", category: "physical-capture")
                    .error("Capture receipt failed at \(check, privacy: .public)")
            }
        }
        try GuestAuthority.require()
        guard !busy, !shutdownRequested, tun >= 0, let state = record, state.phase == .active,
              let name = state.tunName, let pfID = state.pfOwnershipID,
              let dnsID = state.dnsReceiptID, let dns else { throw ServiceFailure.backendProofUnavailable }
        check = "PF owner and state readback"
        let inspection = try await firewall.inspect()
        guard inspection.evidence == .guardedGuestKernelReadback, inspection.kernelPolicyVerified,
              inspection.journal?.ownershipID == pfID, inspection.journal?.policy?.tunnelInterface?.rawValue == name,
              !busy, !shutdownRequested, record?.routeReceiptID == state.routeReceiptID else { throw ServiceFailure.backendProofUnavailable }
        check = "DNS readback"
        _ = try dns.verifyApplied(receiptID: dnsID)
        check = "engine health"
        guard try health().ready else { throw ServiceFailure.backendProofUnavailable }
        check = "utun identity and capture topology"
        var actual = [CChar](repeating: 0, count: Int(VEYRATUN_IFNAME_SIZE))
        guard veyratun_name(tun, &actual, actual.count) == 0,
              String(decoding: actual.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) == name,
              state.tunInterfaceIndex == if_nametoindex(name),
              let checkpoint = checkpoints[state.generationID] else { throw ServiceFailure.backendProofUnavailable }
        let expectedCaptures = try GuestCaptureNetworks.discover(interface: checkpoint.plan.physicalInterface)
        let installedCaptures = state.routes.filter { $0.kind == .capture }.map {
            GuestCaptureNetwork(family: $0.family, destination: $0.destination, prefix: UInt8($0.prefix))
        }
        guard Set(expectedCaptures) == Set(installedCaptures),
              inspection.journal?.policy?.maintenance == (try GuestPhysicalFacts.maintenance(interface: checkpoint.plan.physicalInterface)) else { throw ServiceFailure.backendProofUnavailable }
        guard try GuestPhysicalFacts.mtu(interface: name) == UInt32(state.mtu) else { throw ServiceFailure.backendProofUnavailable }
        check = "kernel capture routes"
        for route in state.routes {
            guard route.phase == .installed, let snapshot = try route.snapshot(), route.matches(snapshot, includeFlags: true) else { throw ServiceFailure.routeUncertain }
        }
        check = "persisted capture receipt"
        guard !busy, !shutdownRequested, record?.phase == .active, record?.routeReceiptID == state.routeReceiptID,
              let persisted = try GuestDataPlaneRecord.load(), persisted.phase == .active,
              persisted.routeReceiptID == state.routeReceiptID else { throw ServiceFailure.backendProofUnavailable }
        check = nil
        return state
    }

    func trafficSnapshot(for read: AuthorizedSystemTrafficRead) async throws -> SystemTrafficSnapshot {
        try GuestAuthority.require()
        guard !readInFlight else { throw SystemAccessError.operationBusy }
        let binding = try requireReadBinding(generationID: read.generationID, profileID: read.profileID,
            digest: read.generationDigest, instanceID: read.serviceInstanceID, protectionID: read.protectionID, mode: read.mode)
        readInFlight = true; defer { readInFlight = false }
        let parts = try await readWorker.run {
            try GuestTrafficMapping.parse(PrivateEngineControl.read(.connections, child: binding.child, identity: binding.identity))
        }
        try requireSameReadBinding(binding)
        var rows = parts.connections
        while true {
            let snapshot = try SystemTrafficSnapshot(for: read, uploadTotal: parts.uploadTotal, downloadTotal: parts.downloadTotal,
                connections: rows, totalConnectionCount: parts.totalConnectionCount,
                isTruncated: parts.totalConnectionCount > UInt64(rows.count))
            // Reserve frame space for the accompanying status/capture evidence, even when each row's
            // individually valid display fields approach their maximum size. Preserve total/truncation.
            if try JSONEncoder().encode(snapshot).count <= SystemAccessLimits.maximumFrameBytes - 8192 { return snapshot }
            guard !rows.isEmpty else { throw ServiceFailure.controllerUnavailable }; rows.removeLast()
        }
    }
    func verifyDefaultProxy(for probe: AuthorizedSystemProxyProbe) async throws -> SystemProxyProbeReceipt {
        try GuestAuthority.require()
        guard !readInFlight else { throw SystemAccessError.operationBusy }
        let binding = try requireReadBinding(generationID: probe.generationID, profileID: probe.profileID,
            digest: probe.generationDigest, instanceID: probe.serviceInstanceID, protectionID: probe.protectionID, mode: probe.mode)
        guard let checkpoint = checkpoints[probe.generationID], checkpoint.plan.profile.defaultAction == .proxy,
              let selected = checkpoint.plan.profile.defaultProxyID,
              checkpoint.plan.proxies.contains(where: { $0.id == selected }) else { throw SystemAccessError.unsupportedOperation }
        readInFlight = true; defer { readInFlight = false }
        let latency = try await readWorker.run {
            let response = try PrivateEngineControl.read(.appliedDefaultProxyDelay(selected), child: binding.child, identity: binding.identity)
            let value = try GuestTrafficMapping.unsigned(response["delay"])
            guard value <= UInt64(SystemProxyProbeLimits.maximumLatencyMilliseconds) else { throw ServiceFailure.controllerUnavailable }
            return Int(value) // Zero is a valid observed sub-millisecond core result, not a skipped probe.
        }
        try requireSameReadBinding(binding)
        guard checkpoints[probe.generationID]?.plan.profile.defaultProxyID == selected else { throw SystemAccessError.generationUnavailable }
        return try SystemProxyProbeReceipt(for: probe, proxyID: selected, latencyMilliseconds: latency)
    }
    private struct ReadBinding: Sendable {
        let child: Int32
        let identity: EngineIdentity
        let generationID: UUID
        let routeReceiptID: UUID
        let evidence: SystemCaptureEvidence
    }
    private func requireReadBinding(generationID: UUID, profileID: UUID, digest: Data, instanceID: UUID,
                                    protectionID: UUID, mode: SystemAccessMode) throws -> ReadBinding {
        guard !busy, !shutdownRequested, mode == .tun, let state = record, state.phase == .active, state.generationID == generationID,
              let generation = prepared, generation.profileID == profileID, let child = mihomo, let identity,
              let evidence = latestEvidence, evidence.generationID == generationID, evidence.generationDigest == digest,
              evidence.serviceInstanceID == instanceID, evidence.protectionID == protectionID else { throw SystemAccessError.generationUnavailable }
        try proveChildren(identity: identity)
        return ReadBinding(child: child, identity: identity, generationID: generationID,
                           routeReceiptID: state.routeReceiptID, evidence: evidence)
    }
    private func requireSameReadBinding(_ binding: ReadBinding) throws {
        try GuestAuthority.require()
        guard !busy, !shutdownRequested, record?.phase == .active, record?.generationID == binding.generationID,
              record?.routeReceiptID == binding.routeReceiptID, mihomo == binding.child,
              latestEvidence?.generationDigest == binding.evidence.generationDigest,
              latestEvidence?.serviceInstanceID == binding.evidence.serviceInstanceID,
              latestEvidence?.protectionID == binding.evidence.protectionID else { throw SystemAccessError.generationUnavailable }
        try proveChildren(identity: binding.identity)
    }

    func health() throws -> PrivateEngineHealth {
        try GuestAuthority.require()
        guard let identity, let prepared, let mihomo, let coreDNS else { throw ServiceFailure.backendProofUnavailable }
        let version = try PrivateEngineControl.read(.version, child: mihomo, identity: identity)
        guard let text = version["version"] as? String, !text.isEmpty, text.utf8.count <= 128 else { throw ServiceFailure.controllerUnavailable }
        try PrivateEngineControl.verifyDNS(prepared)
        return PrivateEngineHealth(mihomoIdentityVerified: veyratun_child_matches(mihomo, identity.uid, identity.gid, VEYRATUN_ROLE_MIHOMO) == 0,
                                   coreDNSIdentityVerified: veyratun_child_matches(coreDNS, identity.uid, identity.gid, VEYRATUN_ROLE_COREDNS) == 0,
                                   controllerVerified: true, generationDNSVerified: true)
    }
    private func stopAndRestore(unlock: Bool, closeTunnel: Bool = true) async throws {
        try GuestAuthority.require()
        if record == nil { record = try GuestDataPlaneRecord.load() }
        guard var state = record else { throw ServiceFailure.recoveryRequired }
        state.phase = .stopping; try state.save(); record = state
        try stopChildren()
        try await GuestRecovery.waitForLaunchesGone(state)
        state.mihomoPID = nil; state.coreDNSPID = nil; state.allChildrenReaped = true
        try state.save(); record = state
        // This transition MUST occur after stop/reap, not while engine-authorized states are live.
        try GuestAuthority.require()
        let retained = try await firewall.retainOnDisconnect()
        guard retained.networkStartAuthorized || retained.phase == .retainedLocked,
              retained.rulesClaimedByKernelOwner else { throw ServiceFailure.backendProofUnavailable }
        state.phase = .retained; try state.save(); record = state
        if dns == nil { dns = try DNSSettingsTransactionController.authorizedSystem() }
        if state.dnsReceiptID == nil, let discovered = try dns?.recoveryReceipt() {
            // DNS owns a separate write-ahead journal; a crash may precede our returned-ID persistence.
            // Its fixed root-owned receipt is the only source, and restore remains compare-and-restore.
            state.dnsReceiptID = discovered.id; try state.save(); record = state
        }
        if let receiptID = state.dnsReceiptID {
            guard let dns else { throw ServiceFailure.backendProofUnavailable }
            try GuestAuthority.require(); _ = try dns.restore(receiptID: receiptID)
        }
        try GuestRoutes.restore(record: &state); record = state
        // Keep utun alive until exact owned routes are gone and the engines were reaped.
        if closeTunnel, tun >= 0 {
            try GuestAuthority.require(); close(tun); tun = -1
            checkpoints.removeAll(); checkpointOrder.removeAll()
        }
        state.restorationVerified = closeTunnel; state.phase = .restored; try state.save(); record = state
        if unlock {
            guard let receiptID = state.pfOwnershipID else { throw ServiceFailure.recoveryRequired }
            try GuestAuthority.require()
            let proof = try await firewall.explicitOwnedUnlock(receiptID: receiptID)
            guard proof.ownedRulesRemoved, proof.ownedRootHookRemoved else { throw ServiceFailure.backendProofUnavailable }
            state.firewallUnlocked = true; state.phase = .unlocked; try state.save(); record = state
        }
        // Keep the restored DNS snapshot receipt for fresh compare-and-restore proof at explicit unlock.
        // A later authorized apply verifies it again before retiring it to prepare a new transaction.
        prepared = nil
    }

    private func proveChildren(identity: EngineIdentity) throws {
        guard let mihomo, let coreDNS,
              veyratun_child_matches(mihomo, identity.uid, identity.gid, VEYRATUN_ROLE_MIHOMO) == 0,
              veyratun_child_matches(coreDNS, identity.uid, identity.gid, VEYRATUN_ROLE_COREDNS) == 0 else { throw ServiceFailure.childFailed }
    }
    private func waitUntilReady(generation: PreparedGeneration, identity: EngineIdentity) async throws -> PrivateEngineHealth {
        let deadline = DispatchTime.now().uptimeNanoseconds + 15_000_000_000
        while DispatchTime.now().uptimeNanoseconds < deadline {
            try Task.checkCancellation()
            if let health = try? health(), health.ready,
               (try? PrivateEngineControl.verifyProxyListeners(generation.listeners)) != nil { return health }
            for pid in [mihomo, coreDNS].compactMap({ $0 }) {
                var status: Int32 = 0
                let result = waitpid(pid, &status, WNOHANG)
                if result == pid {
                    let role = mihomo == pid ? "Mihomo" : "CoreDNS"
                    Logger(subsystem: "org.networkclient.system", category: "physical-capture")
                        .error("\(role, privacy: .public) exited before readiness, wait status \(status)")
                    if mihomo == pid { mihomo = nil }; if coreDNS == pid { coreDNS = nil }
                    throw ServiceFailure.childFailed
                }
                guard result == 0 else { throw ServiceFailure.childFailed }
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw ServiceFailure.controllerUnavailable
    }
    private func stopChildren() throws {
        // These PIDs are unreaped direct children retained by this process, never decoded PID capabilities.
        for pid in [mihomo, coreDNS].compactMap({ $0 }) {
            var status: Int32 = 0
            let first = waitpid(pid, &status, WNOHANG)
            if first == pid { if mihomo == pid { mihomo = nil }; if coreDNS == pid { coreDNS = nil }; continue }
            guard first == 0 else { throw ServiceFailure.childFailed }
            try GuestAuthority.require()
            guard kill(pid, SIGTERM) == 0 || errno == ESRCH else { throw ServiceFailure.childFailed }
            let deadline = DispatchTime.now().uptimeNanoseconds + 3_000_000_000
            var reaped = false
            while DispatchTime.now().uptimeNanoseconds < deadline {
                let result = waitpid(pid, &status, WNOHANG)
                if result == pid { reaped = true; break }
                guard result == 0 || (result < 0 && errno == EINTR) else { throw ServiceFailure.childFailed }
                usleep(10_000)
            }
            if !reaped {
                try GuestAuthority.require()
                guard kill(pid, SIGKILL) == 0 || errno == ESRCH else { throw ServiceFailure.childFailed }
                let reapDeadline = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
                while DispatchTime.now().uptimeNanoseconds < reapDeadline {
                    let result = waitpid(pid, &status, WNOHANG)
                    if result == pid { reaped = true; break }
                    guard result == 0 || (result < 0 && errno == EINTR) else { throw ServiceFailure.childFailed }
                    usleep(10_000)
                }
                guard reaped else { throw ServiceFailure.childFailed }
            }
            if mihomo == pid { mihomo = nil }; if coreDNS == pid { coreDNS = nil }
        }
    }
    private func spawn(role: veyratun_engine_role, generation: PreparedGeneration, identity: EngineIdentity,
                       egressInterface: String, state: inout GuestDataPlaneRecord) throws {
        try GuestAuthority.require(); _ = try InstalledManifest.verify()
        let home = try createHome(identity: identity)
        let config = role == VEYRATUN_ROLE_MIHOMO ? generation.mihomoConfigPath : generation.coreDNSConfigPath
        // Adapter independently verifies this is the actual /dev/null character device.
        let sink = open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW)
        guard sink >= 0 else { throw ServiceFailure.ioFailure }; defer { close(sink) }
        var launch = veyratun_launch_receipt(), gate: Int32 = -1
        let result = home.withCString { homePointer in
            config.withCString { configPointer in
                egressInterface.withCString { interfacePointer in
                    var options = veyratun_spawn_options(role: role, home_path: homePointer, config_path: configPointer,
                        uid: identity.uid, gid: identity.gid, tun_fd: tun, log_fd: sink, egress_interface: interfacePointer)
                    return veyratun_prepare_spawn(&options, &launch, &gate)
                }
            }
        }
        guard result == 0, launch.pid > 0, gate >= 0 else { throw ServiceFailure.childFailed }
        defer {
            if gate >= 0 {
                let writer = gate; gate = -1
                _ = veyratun_abort_spawn(writer)
            }
        }
        // Retain the direct-child PID immediately, including persistence/commit failure paths.
        if role == VEYRATUN_ROLE_MIHOMO { mihomo = launch.pid; state.mihomoPID = launch.pid }
        else { coreDNS = launch.pid; state.coreDNSPID = launch.pid }
        state.launchReceipts.append(EngineLaunchReceipt(launch)); state.allChildrenReaped = false
        try state.save(); record = state
        // The root launcher cannot execute core code before this launch intent was fully fsynced.
        try GuestAuthority.require()
        let writer = gate; gate = -1 // Native commit consumes its writer on both success and error.
        let commit = veyratun_commit_spawn(writer)
        guard commit == 0 else { throw ServiceFailure.childFailed }
    }
    private func captureProcessReceipts(identity: EngineIdentity, state: inout GuestDataPlaneRecord) throws {
        guard let mihomo, let coreDNS else { throw ServiceFailure.childFailed }
        for (pid, role) in [(coreDNS, VEYRATUN_ROLE_COREDNS), (mihomo, VEYRATUN_ROLE_MIHOMO)] {
            var receipt = veyratun_process_receipt()
            guard veyratun_capture_process_receipt(pid, identity.uid, identity.gid, role, &receipt) == 0 else { throw ServiceFailure.childFailed }
            state.processReceipts.append(EngineProcessReceipt(receipt)); try state.save(); record = state
        }
    }
    private func createHome(identity: EngineIdentity) throws -> String {
        try GuestAuthority.require()
        let name = UUID().uuidString.lowercased(), parent = try RootFiles.openDirectory(ServicePaths.base + "/homes")
        defer { close(parent) }
        guard mkdirat(parent, name, 0o700) == 0 else { throw ServiceFailure.ioFailure }
        let fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw ServiceFailure.ioFailure }; defer { close(fd) }
        try RootFiles.directory(fd, mode: 0o700)
        try GuestAuthority.require()
        guard fchown(fd, identity.uid, identity.gid) == 0, fchmod(fd, 0o700) == 0, fsync(parent) == 0 else { throw ServiceFailure.ioFailure }
        return ServicePaths.base + "/homes/" + name
    }
    private static func prepareEngineConfigDescriptors(_ generation: PreparedGeneration, identity: EngineIdentity) throws {
        let directory = try RootFiles.openDirectory(generation.directoryPath); defer { close(directory) }
        try RootFiles.directory(directory, mode: 0o700, gid: 0)
        let limit = 4 * 1024 * 1024
        for name in ["mihomo.yaml", "Corefile"] {
            let fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            guard fd >= 0 else { throw ServiceFailure.unsafeFilesystem }
            defer { close(fd) }
            if let existing = try? RootFiles.file(fd, maximum: limit, mode: 0o640, gid: identity.gid),
               existing.st_size > 0 {
                continue // A previously prepared, immutable checkpoint.
            }
            // macOS rechecks permissions when a core opens /dev/fd/4.
            // The root-only parent still prevents pathname access. Grant the
            // fixed engine group read access to the inherited file only.
            let original = try (try? RootFiles.file(fd, maximum: limit)) ??
                RootFiles.file(fd, maximum: limit, gid: identity.gid)
            guard original.st_size > 0 else { throw ServiceFailure.invalidInput }
            try GuestAuthority.require()
            guard fchown(fd, 0, identity.gid) == 0, fchmod(fd, 0o640) == 0, fsync(fd) == 0 else {
                throw ServiceFailure.ioFailure
            }
            _ = try RootFiles.file(fd, maximum: limit, mode: 0o640, gid: identity.gid)
        }
        guard fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
    }
    static func validateSubmission(profile: NetworkProfile, proxies: [ProxyEndpoint]) throws {
        guard profile.rules.count <= SystemPolicySubmission.maximumRules,
              proxies.count <= SystemPolicySubmission.maximumProxies,
              profile.dnsPolicies.count <= SystemPolicySubmission.maximumDNSPolicies,
              Set(proxies.map(\.id)).count == proxies.count else { throw ServiceFailure.invalidInput }
        // The trusted compiler rejects provider paths, unsupported TLS/identity options, resolver hostnames
        // and local listener cycles. Node hostnames use the private bound-DNS service, not system DNS.
        _ = try ConfigurationCompiler.compile(profile: profile, proxies: proxies, listeners: TrustedGuestPlan.listeners)
    }
}
