import Foundation

public struct DNSApplyFailure: Error, Sendable {
    public let cause: DNSNetworkingError
    /// True only if rollback and its durable final receipt both completed successfully.
    public let rollbackCompleted: Bool
}

/// Serial, journaled DNS-only transaction. This type has no IPC decoder or arbitrary settings API.
/// Injection is for trusted in-process adapters/tests; use an authorized factory for real OS preferences.
public final class DNSSettingsTransactionController {
    private let preferences: any DNSPreferencesBackend
    private let receipts: any DNSReceiptStore
    private let mutex = NSLock()

    public init(preferences: any DNSPreferencesBackend, receipts: any DNSReceiptStore) {
        self.preferences = preferences; self.receipts = receipts
    }

    /// Guest-only factory; physical host enrollment does not authorize this controller.
    public static func authorizedGuest() throws -> DNSSettingsTransactionController {
        try authorized(.guest)
    }

    /// Opens live DNS access for a provisioned guest or an enrolled host, including offline recovery.
    public static func authorizedSystem() throws -> DNSSettingsTransactionController {
        try authorized(.hostOrGuest)
    }

    private static func authorized(_ authority: DNSSystemAuthority) throws -> DNSSettingsTransactionController {
        try authority.require()
        return try DNSSettingsTransactionController(preferences: MacOSDNSPreferencesBackend(authority: authority),
                                                    receipts: DNSRootReceiptStore(authority: authority))
    }

    /// Snapshots every eligible service and durably records absent/empty/full DNS BEFORE any setting write.
    @discardableResult
    public func prepare(virtualDNS: [DNSLiteralAddress]) throws -> DNSRecoveryReceipt {
        guard (1...4).contains(virtualDNS.count), Set(virtualDNS).count == virtualDNS.count else { throw DNSNetworkingError.invalidLiteralAddress }
        return try locked {
            guard try receipts.load() == nil else { throw DNSNetworkingError.receiptBusy }
            try preferences.synchronize()
            let inventory = try serviceInventory()
            let services = inventory.filter { $0.enabled && $0.physical && $0.inCurrentSet }
            guard !services.isEmpty else { throw DNSNetworkingError.noEligibleServices }
            let snapshots = try services.map {
                DNSServiceReceipt(service: $0, original: try preferences.snapshot(serviceID: $0.id),
                                  applied: .owned(addresses: virtualDNS), disposition: .pending)
            }
            let receipt = DNSRecoveryReceipt(schemaVersion: 1, labID: VeyraDNSLabAuthority.labID, id: UUID(),
                                             virtualDNS: virtualDNS, observedServiceIDs: inventory.map(\.id), observedServices: inventory,
                                             phase: .prepared, services: snapshots, restorationObservation: nil)
            try receipt.validate(); try receipts.save(receipt); return receipt
        }
    }

    /// A prepared receipt is invalidated by any eligible-service inventory or DNS snapshot change.
    @discardableResult
    public func apply(receiptID: UUID) throws -> DNSRecoveryReceipt {
        try locked {
            var receipt = try requireReceipt(receiptID)
            guard receipt.phase == .prepared else { throw DNSNetworkingError.recoveryRequired }
            try preferences.synchronize()
            let current = try serviceInventory()
            guard let observedServices = receipt.observedServices, current == observedServices,
                  current.filter({ $0.enabled && $0.physical && $0.inCurrentSet }) == receipt.services.map(\.service) else {
                throw DNSNetworkingError.stalePreparation
            }
            for entry in receipt.services {
                guard try preferences.snapshot(serviceID: entry.service.id) == entry.original else { throw DNSNetworkingError.stalePreparation }
            }
            // Write-ahead intent covers ALL entries, including a crash between commit and receipt update.
            receipt.phase = .applying
            try receipts.save(receipt)
            do {
                for entry in receipt.services { try preferences.setSnapshot(entry.applied, serviceID: entry.service.id) }
                try preferences.commit()
                try preferences.apply()
                receipt.phase = .applied
                try receipts.save(receipt)
                return receipt
            } catch {
                let cause = (error as? DNSNetworkingError) ?? .writeFailed
                var rolledBack = false
                do { _ = try restoreLocked(&receipt, phaseSaveMayFail: true); rolledBack = true }
                catch {
                    receipt.phase = .recoveryRequired
                    try? receipts.save(receipt)
                    // Never leave an uncommitted partial edit in a long-lived preferences session.
                    try? preferences.synchronize()
                }
                throw DNSApplyFailure(cause: cause, rollbackCompleted: rolledBack)
            }
        }
    }

    /// Fresh, read-only inspection of persistent SC preferences while holding the preferences lock.
    /// Journal phase alone is insufficient: ALL service descriptors and every owned raw DNS entity
    /// must still match. Does not attest live resolver traffic, TUN routing, or guest execution proof.
    public func verifyApplied(receiptID: UUID) throws -> Void {
        try locked {
            let receipt = try requireReceipt(receiptID)
            guard receipt.phase == .applied, let observed = receipt.observedServices else {
                throw DNSNetworkingError.appliedVerificationFailed
            }
            try preferences.synchronize()
            let current = try serviceInventory()
            guard current == observed,
                  current.filter({ $0.enabled && $0.physical && $0.inCurrentSet }) == receipt.services.map(\.service) else {
                throw DNSNetworkingError.appliedVerificationFailed
            }
            for entry in receipt.services {
                guard try preferences.snapshot(serviceID: entry.service.id) == entry.applied else {
                    throw DNSNetworkingError.appliedVerificationFailed
                }
            }
        }
    }

    /// Freshly checks actual persistent DNS against the observed restore outcome, NOT an assumed
    /// original baseline. Preserved user changes/new services must still match the recorded outcome.
    /// Older restored receipts without a recorded observation fail closed rather than invent proof.
    public func verifyRestored(receiptID: UUID) throws -> Void {
        try locked {
            let receipt = try requireReceipt(receiptID)
            guard receipt.phase == .restored, let observation = receipt.restorationObservation else {
                throw DNSNetworkingError.restoredVerificationFailed
            }
            try verifyObservation(observation)
        }
    }

    /// Compare-and-restore: never overwrites DNS changed since our applied value, or a replacement service.
    /// Disabled/removed services and services created since prepare are handled without claiming new ownership.
    @discardableResult
    public func restore(receiptID: UUID) throws -> DNSRestoreReport {
        try locked {
            var receipt = try requireReceipt(receiptID)
            do { return try restoreLocked(&receipt, phaseSaveMayFail: false) }
            catch {
                if receipt.phase != .prepared && receipt.phase != .restored {
                    receipt.phase = .recoveryRequired; try? receipts.save(receipt)
                }
                try? preferences.synchronize()
                throw error
            }
        }
    }

    /// Allows the helper's existing journal to discover an unfinished DNS transaction after a restart.
    public func recoveryReceipt() throws -> DNSRecoveryReceipt? {
        try locked {
            let receipt = try receipts.load(); try receipt?.validate(); return receipt
        }
    }

    /// Explicit receipt retirement only after restore (including safe skips) has completed durably.
    public func retireRestoredReceipt(receiptID: UUID) throws {
        try locked {
            let receipt = try requireReceipt(receiptID)
            guard receipt.phase == .restored else { throw DNSNetworkingError.recoveryRequired }
            try receipts.remove()
        }
    }

    private func restoreLocked(_ receipt: inout DNSRecoveryReceipt, phaseSaveMayFail: Bool) throws -> DNSRestoreReport {
        try preferences.synchronize()
        let inventory = try serviceInventory()
        let current = Dictionary(uniqueKeysWithValues: inventory.map { ($0.id, $0) })
        let newIDs = inventory.filter { !receipt.observedServiceIDs.contains($0.id) }.map(\.id)
        if receipt.phase == .restored {
            return report(receipt, newIDs: newIDs)
        }
        var expected: [String: DNSProtocolSnapshot] = [:]
        for service in inventory { expected[service.id] = try preferences.snapshot(serviceID: service.id) }
        if receipt.phase == .prepared {
            // No intent was ever persisted, so nothing may be changed, even if settings happen to match.
            for index in receipt.services.indices { receipt.services[index].disposition = .neverApplied }
            let observation = DNSRestorationObservation(inventory: inventory, snapshots: expected)
            try verifyObservation(observation)
            receipt.restorationObservation = observation
            receipt.phase = .restored; try receipts.save(receipt)
            return report(receipt, newIDs: newIDs)
        }
        var writes: [(String, DNSProtocolSnapshot)] = []
        var needsApply = false
        for index in receipt.services.indices {
            let entry = receipt.services[index]
            // Terminal safe-skips are never re-enrolled if a user later reverts or recreates that service.
            if [.serviceRemoved, .serviceReplaced, .userChanged].contains(entry.disposition) { continue }
            guard let service = current[entry.service.id] else {
                receipt.services[index].disposition = .serviceRemoved; continue
            }
            guard entry.service.sameIdentity(as: service) else {
                receipt.services[index].disposition = .serviceReplaced; continue
            }
            guard let snapshot = expected[service.id] else { throw DNSNetworkingError.readFailed }
            if snapshot == entry.original {
                receipt.services[index].disposition = .alreadyOriginal
                // A prior crash/failed ApplyChanges may have restored persistent but not live DNS.
                needsApply = true
            } else if snapshot == entry.applied {
                writes.append((service.id, entry.original))
                expected[service.id] = entry.original
                receipt.services[index].disposition = .restored; needsApply = true
            } else { receipt.services[index].disposition = .userChanged }
        }
        // The expected outcome starts with ACTUAL raw DNS on every existing service. Only values
        // still exactly owned are replaced with originals; user changes and new services stay intact.
        let observation = DNSRestorationObservation(inventory: inventory, snapshots: expected)
        receipt.restorationObservation = observation
        receipt.phase = .restoring
        do { try receipts.save(receipt) }
        catch { if !phaseSaveMayFail { throw error } }
        for (id, snapshot) in writes { try preferences.setSnapshot(snapshot, serviceID: id) }
        // Do not persist success until commit/apply AND a fresh actual-preferences re-read succeed.
        if !writes.isEmpty { try preferences.commit() }
        if needsApply { try preferences.apply() }
        try verifyObservation(observation)
        receipt.phase = .restored
        try receipts.save(receipt)
        return report(receipt, newIDs: newIDs)
    }
    private func verifyObservation(_ observation: DNSRestorationObservation) throws {
        try preferences.synchronize()
        let inventory = try serviceInventory()
        guard inventory == observation.inventory,
              Set(observation.snapshots.keys) == Set(inventory.map(\.id)) else {
            throw DNSNetworkingError.restoredVerificationFailed
        }
        for service in inventory {
            guard try preferences.snapshot(serviceID: service.id) == observation.snapshots[service.id] else {
                throw DNSNetworkingError.restoredVerificationFailed
            }
        }
    }
    private func report(_ receipt: DNSRecoveryReceipt, newIDs: [String]) -> DNSRestoreReport {
        DNSRestoreReport(receiptID: receipt.id, dispositions: Dictionary(uniqueKeysWithValues: receipt.services.map { ($0.service.id, $0.disposition) }),
                         untouchedNewServiceIDs: newIDs)
    }
    private func serviceInventory() throws -> [DNSServiceDescriptor] {
        let services = try preferences.services()
        guard services.count <= 256, Set(services.map(\.id)).count == services.count else { throw DNSNetworkingError.readFailed }
        return services.sorted { $0.id < $1.id }
    }
    private func requireReceipt(_ id: UUID) throws -> DNSRecoveryReceipt {
        guard let receipt = try receipts.load() else { throw DNSNetworkingError.receiptMissing }
        try receipt.validate()
        guard receipt.id == id else { throw DNSNetworkingError.receiptMismatch }
        return receipt
    }
    private func locked<T>(_ body: () throws -> T) throws -> T {
        mutex.lock(); defer { mutex.unlock() }
        try preferences.lock()
        let result: Result<T, any Error>
        do { result = .success(try body()) } catch { result = .failure(error) }
        // Unlock errors are surfaced, not silently discarded. A durable receipt remains recoverable.
        do { try preferences.unlock() } catch { throw DNSNetworkingError.unlockFailed }
        return try result.get()
    }
}
