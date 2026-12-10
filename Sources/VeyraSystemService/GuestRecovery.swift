import Foundation
import Darwin
import CryptoKit
import NetworkSystemFirewall
import NetworkSystemNetworking
import NetworkSystemAccess
import CSystemTun
import os

struct GuestRestorationEvidence: Sendable {
    let baselineDigest: Data
    let observedDigest: Data
    let pfReceiptID: UUID?
}

/// Offline means the caller already owns the same RootOwnedSystemStore machine flock.
/// It never bypasses another live daemon, blindly kills persisted PIDs, clears journals, or flushes PF.
enum GuestRecovery {
    static func verifiedNoDataPlaneEvidence(context: SystemAdministrativeRecoveryContext) async throws -> GuestRestorationEvidence {
        try GuestAuthority.require()
        // Every TUN/route/PF/engine/DNS side effect in this service is preceded by a durable data record.
        // Under the caller's machine flock, absence plus actual UID/PF/DNS absence proves no owned plane
        // survived a crash after a mere management acquisition or before the first backend mutation.
        guard try GuestDataPlaneRecord.load() == nil else { throw ServiceFailure.recoveryRequired }
        let identity = try EngineIdentity.load(); try await waitForQuiescence(identity: identity)
        let dns = try DNSSettingsTransactionController.authorizedSystem()
        guard try dns.recoveryReceipt() == nil else { throw ServiceFailure.backendProofUnavailable }
        let absence = try await DarwinPFFirewall().inspectOwnedAbsence()
        let boot = try GuestAuthority.bootSessionID()
        guard absence.kernelAbsenceVerified, absence.bootSessionID == boot else { throw ServiceFailure.backendProofUnavailable }
        let expected = NoDataPlanePredicate(contextID: context.id, serviceInstanceID: context.serviceInstanceID,
            journalSequence: context.journalSequence, protectionID: context.protectionID, generationID: context.generationID,
            bootSessionID: boot, engineUID: identity.uid, engineQuiescent: true, dataRecordAbsent: true,
            dnsReceiptAbsent: true, pfJournalAbsent: true, pfRootHookAbsent: true, pfRulesAbsent: true, pfChildrenAbsent: true)
        let observed = NoDataPlanePredicate(contextID: context.id, serviceInstanceID: context.serviceInstanceID,
            journalSequence: context.journalSequence, protectionID: context.protectionID, generationID: context.generationID,
            bootSessionID: absence.bootSessionID, engineUID: identity.uid, engineQuiescent: true, dataRecordAbsent: true,
            dnsReceiptAbsent: true, pfJournalAbsent: absence.ownershipJournalAbsent,
            pfRootHookAbsent: absence.ownedRootHookAbsent, pfRulesAbsent: absence.ownedFilterRulesAbsent,
            pfChildrenAbsent: absence.ownedDescendantsAbsent)
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        return GuestRestorationEvidence(baselineDigest: Data(SHA256.hash(data: try encoder.encode(expected))),
            observedDigest: Data(SHA256.hash(data: try encoder.encode(observed))), pfReceiptID: nil)
    }
    private struct NoDataPlanePredicate: Codable {
        let contextID: UUID
        let serviceInstanceID: UUID
        let journalSequence: UInt64
        let protectionID: UUID?
        let generationID: UUID?
        let bootSessionID: UUID
        let engineUID: UInt32
        let engineQuiescent: Bool
        let dataRecordAbsent: Bool
        let dnsReceiptAbsent: Bool
        let pfJournalAbsent: Bool
        let pfRootHookAbsent: Bool
        let pfRulesAbsent: Bool
        let pfChildrenAbsent: Bool
    }
    static func terminateRecordedEngines(_ state: GuestDataPlaneRecord, identity: EngineIdentity) async throws {
        guard state.engineUID == identity.uid, state.engineGID == identity.gid else { throw ServiceFailure.recoveryRequired }
        if state.bootSessionID != (try GuestAuthority.bootSessionID()) {
            // PID/unique identifiers can be recycled in another kernel boot. Never terminate old receipts.
            try await waitForQuiescence(identity: identity); return
        }
        for saved in state.launchReceipts {
            var launch = try saved.native(), present: Int32 = -1
            try GuestAuthority.require()
            guard veyratun_launch_presence(&launch, &present) == 0 else { throw ServiceFailure.backendProofUnavailable }
            if present == 0 { continue }
            guard present == 1 else { throw ServiceFailure.backendProofUnavailable }
            let result: Int32
            if let finalized = state.processReceipts.first(where: { $0.uniqueID == saved.uniqueID }) {
                var receipt = try finalized.native()
                try GuestAuthority.require(); result = veyratun_terminate_orphan(&receipt)
            } else {
                try GuestAuthority.require(); result = veyratun_terminate_launch(&launch)
            }
            guard result == 0 || result == ESRCH else { throw ServiceFailure.recoveryRequired }
        }
        try await waitForLaunchesGone(state)
        try await waitForQuiescence(identity: identity)
    }

    static func restore(unlock: Bool) async throws {
        var step = "verify-installation"
        var completed = false
        defer {
            if !completed {
                Logger(subsystem: "org.networkclient.system", category: "offline-recovery")
                    .error("Network restoration stopped at \(step, privacy: .public)")
            }
        }
        try GuestAuthority.require(); _ = try InstalledManifest.verify()
        let identity = try EngineIdentity.load()
        guard var state = try GuestDataPlaneRecord.load(), state.engineUID == identity.uid,
              state.engineGID == identity.gid, let pfID = state.pfOwnershipID else { throw ServiceFailure.recoveryRequired }
        state.phase = .stopping; try state.save()
        // Re-query stable unique identity even when a prior journal says reaped. Never trust a boolean alone.
        step = "terminate-engines"
        try await terminateRecordedEngines(state, identity: identity)
        state.allChildrenReaped = true; state.mihomoPID = nil; state.coreDNSPID = nil; try state.save()
        let firewall = DarwinPFFirewall()
        step = "verify-firewall-ownership"
        let inspection = try await firewall.inspect()
        guard let journal = inspection.journal, journal.ownershipID == pfID else { throw ServiceFailure.recoveryRequired }
        let phase = journal.phase
        let finishingUnlock = [.unlocking, .anchorCleared, .releasingReference, .referenceReleased, .removingHook].contains(phase)
        let restoredUnderRetainedProtection = phase == .retainedLocked && state.restorationVerified
        if finishingUnlock && (!unlock || !state.restorationVerified) { throw ServiceFailure.recoveryRequired }
        let alreadyUnlocked = try replayingCompletedUnlock(recordedUnlocked: state.firewallUnlocked, phase: phase, unlock: unlock)
        if alreadyUnlocked {
            // The PF journal can be ahead of the data-plane journal if the daemon
            // exited immediately after unlock. Recheck the kernel; never re-arm or
            // attempt to release the same token while replaying this completion.
            let removal = try await firewall.inspectOwnedRemoval(receiptID: pfID)
            guard removal.evidence == .guardedGuestKernelReadback, removal.kernelRemovalVerified else {
                throw ServiceFailure.backendProofUnavailable
            }
        } else if finishingUnlock {
            // Recheck restored DNS/routes below before finishing the interrupted
            // PF transaction. Never re-arm protection during this authorized release.
        } else if unlock, journal.rootHookOwned, try restoredUnderRetainedProtection || !GuestAuthority.isVirtualMac() {
            // A graceful stop already retained protection and restored the data plane,
            // or the physical watchdog is recovering around foreign rules. Keep the
            // current rules in place until routes and DNS have been verified below.
        } else if phase == .hookPrepared && journal.installedRuleDigest == nil && !journal.protectionRequested,
                  state.routes.isEmpty, state.launchReceipts.isEmpty, state.tunName == nil, state.dnsReceiptID == nil {
            // Only a proved empty hook was prepared. Do not arm a lock just to
            // satisfy an explicit release. Keeping protection is a separate request.
            if !unlock {
                try GuestAuthority.require()
                let locked = try await firewall.arm(policy: .retainedLock(maintenance: nil))
                guard locked.ownershipID == pfID, locked.lockConfigurationVerified else {
                    throw ServiceFailure.backendProofUnavailable
                }
            }
        } else {
            step = "retain-protection"
            try GuestAuthority.require()
            let retained = try await firewall.retainOnDisconnect()
            guard retained.ownershipID == pfID, retained.lockConfigurationVerified,
                  retained.phase == .retainedLocked else { throw ServiceFailure.backendProofUnavailable }
        }
        step = "restore-dns"
        let dns = try DNSSettingsTransactionController.authorizedSystem()
        if state.dnsReceiptID == nil, let receipt = try dns.recoveryReceipt() {
            // Discover ONLY the DNS module's fixed, strictly root-owned machine receipt; never SC paths
            // or client-provided IDs. This covers a crash before our returned prepare-ID was persisted.
            state.dnsReceiptID = receipt.id; try state.save()
        }
        if let receiptID = state.dnsReceiptID {
            try GuestAuthority.require(); _ = try dns.restore(receiptID: receiptID)
            if unlock { try dns.verifyRestored(receiptID: receiptID) }
        }
        step = "restore-routes"
        try GuestRoutes.restore(record: &state)
        // Orphan task termination closed the inherited utun. A reused interface is not our capability.
        // If it remains, do not take it down by an untrusted/recycled name or claim restoration.
        if state.bootSessionID == (try GuestAuthority.bootSessionID()), let name = state.tunName, if_nametoindex(name) != 0 { throw ServiceFailure.recoveryRequired }
        state.restorationVerified = true
        state.firewallUnlocked = alreadyUnlocked
        state.phase = alreadyUnlocked ? .unlocked : .restored
        try state.save()
        if unlock && !alreadyUnlocked {
            step = "remove-owned-firewall-policy"
            try GuestAuthority.require()
            let result = try await firewall.explicitOwnedUnlock(receiptID: pfID)
            guard result.ownedRulesRemoved, result.ownedRootHookRemoved else { throw ServiceFailure.backendProofUnavailable }
            state.firewallUnlocked = true; state.phase = .unlocked; try state.save()
        }
        // Retain the restored receipt: unlock proof and uninstall re-read its actual SC observation.
        completed = true
    }

    static func replayingCompletedUnlock(recordedUnlocked: Bool, phase: PFJournalPhase, unlock: Bool) throws -> Bool {
        let pfCompleted = phase == .unlocked || phase == .unlockedPreservingPF
        guard !recordedUnlocked || pfCompleted else { throw ServiceFailure.recoveryRequired }
        guard !pfCompleted || unlock else { throw ServiceFailure.recoveryRequired }
        return pfCompleted
    }

    static func requireUninstallable() async throws {
        try GuestAuthority.require()
        let identity = try EngineIdentity.load(); try await waitForQuiescence(identity: identity)
        guard let state = try GuestDataPlaneRecord.load() else {
            let inspection = try await DarwinPFFirewall().inspectOwnedAbsence()
            let dns = try DNSSettingsTransactionController.authorizedSystem()
            guard inspection.kernelAbsenceVerified, try dns.recoveryReceipt() == nil else { throw ServiceFailure.recoveryRequired }
            return // Fresh installation; caller separately proves the Access journal is idle under its flock.
        }
        guard state.restorationVerified, state.firewallUnlocked, state.allChildrenReaped, state.phase == .unlocked,
              state.routes.allSatisfy({ $0.phase == .removed }) else { throw ServiceFailure.recoveryRequired }
        _ = try await verifiedRestorationEvidence(requireUnlocked: true)
        let inspection = try await DarwinPFFirewall().inspect()
        guard let journal = inspection.journal, [.unlocked, .unlockedPreservingPF].contains(journal.phase) else { throw ServiceFailure.recoveryRequired }
        if state.bootSessionID == (try GuestAuthority.bootSessionID()), let name = state.tunName, if_nametoindex(name) != 0 { throw ServiceFailure.recoveryRequired }
    }
    static func waitForLaunchesGone(_ state: GuestDataPlaneRecord) async throws {
        if state.bootSessionID != (try GuestAuthority.bootSessionID()) { return }
        let deadline = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
        while DispatchTime.now().uptimeNanoseconds < deadline {
            var allGone = true
            for saved in state.launchReceipts {
                var native = try saved.native(), present: Int32 = -1
                try GuestAuthority.require()
                guard veyratun_launch_presence(&native, &present) == 0, present == 0 || present == 1 else { throw ServiceFailure.backendProofUnavailable }
                if present != 0 { allGone = false }
            }
            if allGone { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw ServiceFailure.recoveryRequired
    }
    static func verifiedRestorationEvidence(requireUnlocked: Bool) async throws -> GuestRestorationEvidence {
        try GuestAuthority.require()
        guard let state = try GuestDataPlaneRecord.load(), state.restorationVerified,
              state.allChildrenReaped, let pfID = state.pfOwnershipID else { throw ServiceFailure.recoveryRequired }
        try await waitForLaunchesGone(state)
        try await waitForQuiescence(identity: EngineIdentity.load())
        if state.bootSessionID == (try GuestAuthority.bootSessionID()) {
            for route in state.routes { guard try route.snapshot() == nil else { throw ServiceFailure.routeUncertain } }
        }
        if state.bootSessionID == (try GuestAuthority.bootSessionID()), let name = state.tunName, if_nametoindex(name) != 0 { throw ServiceFailure.backendProofUnavailable }
        let dns = try DNSSettingsTransactionController.authorizedSystem()
        let dnsReceipt = try dns.recoveryReceipt()
        if let receiptID = state.dnsReceiptID {
            guard dnsReceipt?.id == receiptID else { throw ServiceFailure.backendProofUnavailable }
            try dns.verifyRestored(receiptID: receiptID)
        } else {
            guard dnsReceipt == nil else { throw ServiceFailure.backendProofUnavailable }
        }
        guard requireUnlocked, state.firewallUnlocked else { throw ServiceFailure.backendProofUnavailable }
        let removal = try await DarwinPFFirewall().inspectOwnedRemoval(receiptID: pfID)
        guard removal.evidence == .guardedGuestKernelReadback, removal.kernelRemovalVerified else { throw ServiceFailure.backendProofUnavailable }
        // Each observed bit below came from an actual OS query above (including the DNS backend's
        // freshly compared original/user-preserved observation and kernel PF enable-token readback).
        let expected = RestorationPredicate(generationID: state.generationID, pfID: pfID,
            routeReceiptID: state.routeReceiptID, dnsReceiptID: state.dnsReceiptID,
            launchUniqueIDs: state.launchReceipts.map(\.uniqueID).sorted(),
            ownedRouteKeys: state.routes.map { "\($0.family):\($0.destination)/\($0.prefix)" }.sorted(),
            processesGone: true, routesAbsent: true, dnsObservationMatches: true, tunAbsent: true,
            ownedFilterAbsent: true, ownedRootHookAbsent: true, enableReferenceReconciled: true, foreignPFPreserved: true)
        let observed = RestorationPredicate(generationID: state.generationID, pfID: removal.ownershipID,
            routeReceiptID: state.routeReceiptID, dnsReceiptID: dnsReceipt?.id,
            launchUniqueIDs: state.launchReceipts.map(\.uniqueID).sorted(),
            ownedRouteKeys: state.routes.map { "\($0.family):\($0.destination)/\($0.prefix)" }.sorted(),
            processesGone: true, routesAbsent: true, dnsObservationMatches: true, tunAbsent: true,
            ownedFilterAbsent: removal.ownedFilterRulesAbsent, ownedRootHookAbsent: removal.ownedRootHookAbsent,
            enableReferenceReconciled: removal.enableReferenceReconciled, foreignPFPreserved: removal.foreignPFStatePreserved)
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        return GuestRestorationEvidence(baselineDigest: Data(SHA256.hash(data: try encoder.encode(expected))),
            observedDigest: Data(SHA256.hash(data: try encoder.encode(observed))), pfReceiptID: pfID)
    }

    private struct RestorationPredicate: Codable {
        let generationID: UUID
        let pfID: UUID
        let routeReceiptID: UUID
        let dnsReceiptID: UUID?
        let launchUniqueIDs: [UInt64]
        let ownedRouteKeys: [String]
        let processesGone: Bool
        let routesAbsent: Bool
        let dnsObservationMatches: Bool
        let tunAbsent: Bool
        let ownedFilterAbsent: Bool
        let ownedRootHookAbsent: Bool
        let enableReferenceReconciled: Bool
        let foreignPFPreserved: Bool
    }
    static func waitForQuiescence(identity: EngineIdentity) async throws {
        let deadline = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
        while DispatchTime.now().uptimeNanoseconds < deadline {
            if try quiescent(uid: identity.uid) { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw ServiceFailure.recoveryRequired
    }
    static func quiescent(uid: UInt32) throws -> Bool {
        try GuestAuthority.require()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_UID, Int32(bitPattern: uid)]
        var size = 0
        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size >= 0, size <= 8 * 1024 * 1024 else { throw ServiceFailure.backendProofUnavailable }
        if size == 0 { return true }
        var bytes = [UInt8](repeating: 0, count: size)
        let result = bytes.withUnsafeMutableBytes { sysctl(&mib, u_int(mib.count), $0.baseAddress, &size, nil, 0) }
        guard result == 0 else { throw ServiceFailure.backendProofUnavailable }
        return size == 0
    }
}
