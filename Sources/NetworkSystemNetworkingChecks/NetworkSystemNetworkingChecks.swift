import Foundation
import Darwin
import NetworkSystemNetworking

/// In-memory checks exercise the production transaction controller, never the production OS adapter/store.
struct DNSCheckCounts { var passed = 0; var failed = 0 }

enum DNSControllerChecks {
    static func run() -> DNSCheckCounts {
        var counts = DNSCheckCounts()
        func check(_ condition: Bool, _ name: String) {
            if condition { counts.passed += 1 }
            else { counts.failed += 1; print("FAIL \(name)") }
        }
        func rejects(_ name: String, _ body: () throws -> Void) {
            do { try body(); check(false, name) } catch { check(true, name) }
        }
        do {
            let address = try DNSLiteralAddress(validating: "198.18.0.2")
            let ipv6 = try DNSLiteralAddress(validating: "fd00:0000::2")
            check(address.family == .ipv4 && address.value == "198.18.0.2", "IPv4 literal")
            check(ipv6.family == .ipv6 && ipv6.value == "fd00::2", "IPv6 normalization")
            for bad in ["", "example.com", "1.2.3", "01.2.3.4", "256.1.1.1", "1.2.3.4\n", " 1.2.3.4", "::1%en0", "[::1]", "::1/64", "1.2.3.4;id", "--setdnsservers", "fe80::gg", "1.2.3.4\0", "::ffff:01.2.3.4"] {
                rejects("invalid literal \(bad.debugDescription)") { _ = try DNSLiteralAddress(validating: bad) }
            }
            rejects("decoded literal revalidated") { _ = try JSONDecoder().decode(DNSLiteralAddress.self, from: Data("\"localhost\"".utf8)) }
            let addresses = [address, ipv6]
            let original: DNSProtocolSnapshot = .present(enabled: false, configuration: .dictionary([
                "ServerAddresses": .array([.string("9.9.9.9")]), "SearchDomains": .array([.string("corp.invalid")]),
                "SupplementalMatchDomains": .array([]), "Options": .string("timeout:2"), "__INACTIVE__": .boolean(true),
                "SearchOrder": .integer(0), "Nested": .dictionary(["bool": .boolean(true), "real": .real(1.5),
                    "data": .data(Data([0, 1, 2])), "date": .date(Date(timeIntervalSince1970: 0)), "unsigned": .unsignedInteger(UInt64.max)])
            ]))
            let fixture = Fixture(original: original)
            let receipt = try fixture.controller.prepare(virtualDNS: addresses)
            check(fixture.backend.writeCalls == 0 && fixture.backend.commits == 0 && fixture.backend.applies == 0, "prepare does not stage or apply")
            check(receipt.services.count == 1 && receipt.services[0].original == original, "physical discovery and full snapshot")
            check(receipt.services[0].service.id == "wifi", "disabled and VPN excluded")
            check(try JSONDecoder().decode(DNSRecoveryReceipt.self, from: JSONEncoder().encode(receipt)) == receipt, "receipt exact Codable roundtrip")
            rejects("receipt busy") { _ = try fixture.controller.prepare(virtualDNS: addresses) }
            rejects("wrong receipt ID") { _ = try fixture.controller.apply(receiptID: UUID()) }
            rejects("prepared phase cannot verify applied") { try fixture.controller.verifyApplied(receiptID: receipt.id) }
            rejects("prepared phase cannot verify restored") { try fixture.controller.verifyRestored(receiptID: receipt.id) }
            let applied = try fixture.controller.apply(receiptID: receipt.id)
            check(applied.phase == .applied && fixture.backend.commits == 1 && fixture.backend.applies == 1, "actual controller apply lifecycle")
            check(fixture.store.phases.prefix(2).elementsEqual([.prepared, .applying]), "durable intent before changes")
            check(fixture.backend.sawIntentBeforeEveryWrite, "every write has write-ahead receipt")
            check(fixture.backend.persisted["wifi"] == owned(addresses), "owned applied dictionary is exact virtual DNS only")
            let appliedReads = fixture.backend.snapshotReads
            let appliedSaves = fixture.store.phases.count
            try fixture.controller.verifyApplied(receiptID: receipt.id)
            check(fixture.backend.snapshotReads > appliedReads && fixture.backend.synchronizes > 0, "applied verification re-reads actual synchronized DNS")
            check(fixture.backend.writeCalls == 1 && fixture.backend.commits == 1 && fixture.backend.applies == 1 && fixture.store.phases.count == appliedSaves,
                  "applied verification makes no preferences or receipt writes")
            let freshController = DNSSettingsTransactionController(preferences: fixture.backend, receipts: fixture.store)
            try freshController.verifyApplied(receiptID: receipt.id)
            check(true, "fresh controller verifies actual applied state after restart")
            rejects("applied cannot verify restored") { try freshController.verifyRestored(receiptID: receipt.id) }
            let report = try fixture.controller.restore(receiptID: receipt.id)
            check(report.restoredCount == 1 && report.userChangeCount == 0, "restore counts")
            check(report.untouchedNewServiceIDs.isEmpty, "pre-existing excluded services are not called new")
            check(fixture.backend.persisted["wifi"] == original, "full dictionary and disabled flag restored")
            let restoredReads = fixture.backend.snapshotReads
            let restoredWrites = fixture.backend.writeCalls
            let restoredCommits = fixture.backend.commits
            let restoredApplies = fixture.backend.applies
            let restoredSaves = fixture.store.phases.count
            try freshController.verifyRestored(receiptID: receipt.id)
            check(fixture.backend.snapshotReads > restoredReads, "restored verification re-reads all actual raw DNS")
            check(fixture.backend.writeCalls == restoredWrites && fixture.backend.commits == restoredCommits && fixture.backend.applies == restoredApplies &&
                  fixture.store.phases.count == restoredSaves, "restored verification is read-only")
            rejects("restored cannot verify applied") { try freshController.verifyApplied(receiptID: receipt.id) }
            let count = fixture.backend.writeCalls
            _ = try fixture.controller.restore(receiptID: receipt.id)
            check(count == fixture.backend.writeCalls, "restore idempotent")
            try fixture.controller.retireRestoredReceipt(receiptID: receipt.id)
            check(fixture.store.receipt == nil, "explicit terminal receipt retirement")

            for snapshot: DNSProtocolSnapshot in [.absent, .present(enabled: true, configuration: .absent), .present(enabled: true, configuration: .dictionary([:]))] {
                let f = Fixture(original: snapshot)
                let r = try f.controller.prepare(virtualDNS: [address])
                _ = try f.controller.apply(receiptID: r.id)
                _ = try f.controller.restore(receiptID: r.id)
                check(f.backend.persisted["wifi"] == snapshot, "absent protocol/config/empty retained distinctly")
            }
            let modified = Fixture(original: original)
            let mr = try modified.controller.prepare(virtualDNS: [address])
            _ = try modified.controller.apply(receiptID: mr.id)
            let userDNS: DNSProtocolSnapshot = .present(enabled: true, configuration: .dictionary([
                "ServerAddresses": .array([.string(address.value)]), "SearchDomains": .array([.string("user.invalid")])
            ]))
            modified.backend.persisted["wifi"] = userDNS
            let modifiedRestart = DNSSettingsTransactionController(preferences: modified.backend, receipts: modified.store)
            rejects("user DNS change invalidates actual applied inspection after restart") { try modifiedRestart.verifyApplied(receiptID: mr.id) }
            check(modified.store.receipt?.phase == .applied, "inspection does not rewrite a misleading journal phase")
            let writes = modified.backend.writeCalls
            let userReport = try modified.controller.restore(receiptID: mr.id)
            check(userReport.userChangeCount == 1 && modified.backend.persisted["wifi"] == userDNS, "extra user key prevents restore")
            check(modified.backend.writeCalls == writes, "conflict never stages overwrite")
            try modifiedRestart.verifyRestored(receiptID: mr.id)
            check(modified.store.receipt?.restorationObservation?.snapshots["wifi"] == userDNS,
                  "restored inspection records preserved user DNS, not original baseline")
            modified.backend.persisted["wifi"] = original
            rejects("restored verification rejects later user DNS change even back to original") { try modifiedRestart.verifyRestored(receiptID: mr.id) }
            check(modified.backend.persisted["wifi"] == original && modified.backend.writeCalls == writes, "failed verification cannot clobber later user DNS")

            let enabledChange = Fixture(original: original)
            let er = try enabledChange.controller.prepare(virtualDNS: [address])
            _ = try enabledChange.controller.apply(receiptID: er.id)
            enabledChange.backend.persisted["wifi"] = .present(enabled: false, configuration: .dictionary(["ServerAddresses": .array([.string(address.value)])]))
            rejects("raw protocol enable change invalidates applied inspection") { try enabledChange.controller.verifyApplied(receiptID: er.id) }
            check(try enabledChange.controller.restore(receiptID: er.id).userChangeCount == 1, "protocol enabled change preserved")
            try enabledChange.controller.verifyRestored(receiptID: er.id)
            check(true, "restored verification accepts recorded preserved protocol disable")

            for change in 0..<6 {
                let f = Fixture(original: original)
                let r = try f.controller.prepare(virtualDNS: [address])
                _ = try f.controller.apply(receiptID: r.id)
                switch change {
                case 0: f.backend.inventory.removeAll { $0.id == "wifi" }; f.backend.persisted.removeValue(forKey: "wifi")
                case 1: f.backend.inventory.append(service("new", bsd: "en9")); f.backend.persisted["new"] = original
                case 2: f.backend.inventory[0] = service("wifi", bsd: "en88")
                case 3: f.backend.inventory[0] = service("wifi", enabled: false)
                case 4: f.backend.inventory[0] = service("wifi", inCurrentSet: false)
                default: f.backend.inventory[1] = service("vpn", bsd: "utun99", physical: false)
                }
                let reads = f.backend.inventoryReads
                let writeCount = f.backend.writeCalls
                let saves = f.store.phases.count
                let restarted = DNSSettingsTransactionController(preferences: f.backend, receipts: f.store)
                rejects("changed/removed/new service invalidates fresh applied verification") { try restarted.verifyApplied(receiptID: r.id) }
                check(f.backend.inventoryReads > reads && f.backend.writeCalls == writeCount && f.store.phases.count == saves,
                      "inventory failure is a fresh read without mutation")
            }

            let removed = Fixture(original: original)
            let rr = try removed.controller.prepare(virtualDNS: [address])
            _ = try removed.controller.apply(receiptID: rr.id)
            removed.backend.inventory.removeAll { $0.id == "wifi" }
            removed.backend.persisted.removeValue(forKey: "wifi")
            removed.backend.inventory.append(service("new", bsd: "en9"))
            removed.backend.persisted["new"] = original
            let removal = try removed.controller.restore(receiptID: rr.id)
            check(removal.removedCount == 1 && removal.untouchedNewServiceIDs.contains("new"), "removed/new services reported")
            check(removed.backend.persisted["new"] == original, "new service untouched")
            try removed.controller.verifyRestored(receiptID: rr.id)
            check(removed.store.receipt?.restorationObservation?.snapshots["new"] == original && removed.store.receipt?.restorationObservation?.snapshots["wifi"] == nil,
                  "restored observation preserves new service and actual removal")
            removed.backend.persisted["new"] = userDNS
            rejects("new-service DNS changed after restoration invalidates restored proof") { try removed.controller.verifyRestored(receiptID: rr.id) }
            removed.backend.persisted["new"] = original
            removed.backend.inventory.append(service("later", bsd: "en10"))
            removed.backend.persisted["later"] = original
            rejects("later service creation invalidates restored proof") { try removed.controller.verifyRestored(receiptID: rr.id) }

            let replaced = Fixture(original: original)
            let pr = try replaced.controller.prepare(virtualDNS: [address])
            _ = try replaced.controller.apply(receiptID: pr.id)
            replaced.backend.inventory[0] = service("wifi", bsd: "en88")
            check(try replaced.controller.restore(receiptID: pr.id).dispositions["wifi"] == .serviceReplaced, "replacement identity not restored")
            try replaced.controller.verifyRestored(receiptID: pr.id)
            check(replaced.store.receipt?.restorationObservation?.inventory.contains(service("wifi", bsd: "en88")) == true,
                  "restored verification uses preserved replacement identity")

            let journalOnly = Fixture(original: original)
            let jor = try journalOnly.controller.prepare(virtualDNS: [address])
            var forgedJournal = try JSONSerialization.jsonObject(with: JSONEncoder().encode(jor)) as! [String: Any]
            forgedJournal["phase"] = "applied"
            journalOnly.store.receipt = try JSONDecoder().decode(DNSRecoveryReceipt.self, from: JSONSerialization.data(withJSONObject: forgedJournal))
            rejects("journal applied phase alone never proves raw DNS") { try journalOnly.controller.verifyApplied(receiptID: jor.id) }
            check(journalOnly.backend.writeCalls == 0 && journalOnly.backend.snapshotReads > 0, "journal-only negative reads actual DNS without writes")

            let legacy = Fixture(original: original)
            let lr = try legacy.controller.prepare(virtualDNS: [address])
            _ = try legacy.controller.apply(receiptID: lr.id)
            var oldReceipt = try JSONSerialization.jsonObject(with: JSONEncoder().encode(legacy.store.receipt!)) as! [String: Any]
            oldReceipt.removeValue(forKey: "observedServices")
            legacy.store.receipt = try JSONDecoder().decode(DNSRecoveryReceipt.self, from: JSONSerialization.data(withJSONObject: oldReceipt))
            rejects("old applied receipt without full inventory cannot prove applied state") { try legacy.controller.verifyApplied(receiptID: lr.id) }
            _ = try legacy.controller.restore(receiptID: lr.id)
            try legacy.controller.verifyRestored(receiptID: lr.id)
            check(legacy.backend.persisted["wifi"] == original, "old applied receipt remains safely recoverable")
            oldReceipt = try JSONSerialization.jsonObject(with: JSONEncoder().encode(legacy.store.receipt!)) as! [String: Any]
            oldReceipt.removeValue(forKey: "restorationObservation")
            legacy.store.receipt = try JSONDecoder().decode(DNSRecoveryReceipt.self, from: JSONSerialization.data(withJSONObject: oldReceipt))
            rejects("old restored receipt without observation cannot invent restored proof") { try legacy.controller.verifyRestored(receiptID: lr.id) }

            for inventoryChange in [false, true] {
                let f = Fixture(original: original)
                let r = try f.controller.prepare(virtualDNS: [address])
                if inventoryChange { f.backend.inventory.append(service("late", bsd: "en8")) }
                else { f.backend.persisted["wifi"] = .absent }
                rejects("stale preparation rejected") { _ = try f.controller.apply(receiptID: r.id) }
                check(f.backend.writeCalls == 0 && f.backend.commits == 0, "stale preparation has zero writes")
            }
            let preparedOnly = Fixture(original: original)
            let por = try preparedOnly.controller.prepare(virtualDNS: [address])
            preparedOnly.backend.persisted["wifi"] = owned([address])
            let neverApplied = try preparedOnly.controller.restore(receiptID: por.id)
            check(neverApplied.dispositions["wifi"] == .neverApplied && neverApplied.restoredCount == 0, "prepared-only does not claim restoration")
            check(preparedOnly.backend.writeCalls == 0 && preparedOnly.backend.applies == 0, "prepared-only receipt cannot claim matching user settings")
            try preparedOnly.controller.verifyRestored(receiptID: por.id)
            check(preparedOnly.store.receipt?.restorationObservation?.snapshots["wifi"] == owned([address]),
                  "never-applied observation preserves actual user setting rather than inventing original")
            preparedOnly.backend.persisted["wifi"] = original
            rejects("never-applied proof rejects later baseline-looking changes") { try preparedOnly.controller.verifyRestored(receiptID: por.id) }

            for failure in [Fault.write, .commitBefore, .commitAfter, .apply] {
                let f = Fixture(original: original, twoPhysical: true)
                let r = try f.controller.prepare(virtualDNS: [address])
                f.backend.fault = failure
                do { _ = try f.controller.apply(receiptID: r.id); check(false, "fault surfaced") }
                catch let error as DNSApplyFailure { check(error.rollbackCompleted, "partial failure rollback completed") }
                check(f.backend.persisted["wifi"] == original && f.backend.persisted["wired"] == original, "partial/commit/apply failure restores persistent DNS")
                check(f.store.receipt?.phase == .restored, "rollback receipt durable")
            }
            for failure in [Fault.write, .commitBefore, .commitAfter, .apply] {
                let f = Fixture(original: original, twoPhysical: true)
                let r = try f.controller.prepare(virtualDNS: [address])
                _ = try f.controller.apply(receiptID: r.id)
                f.backend.fault = failure
                rejects("restore failure surfaced") { _ = try f.controller.restore(receiptID: r.id) }
                check(f.store.receipt?.phase == .recoveryRequired, "failed restore keeps recovery intent")
                check(f.backend.staged == f.backend.persisted, "failed restore discards uncommitted staging")
                let recovered = try f.controller.restore(receiptID: r.id)
                check(recovered.restoredCount == 2 && f.backend.persisted["wifi"] == original && f.backend.persisted["wired"] == original,
                      "failed restore retries without clobbering")
            }
            for phase in [DNSReceiptPhase.restoring, .restored] {
                let f = Fixture(original: original)
                let r = try f.controller.prepare(virtualDNS: [address])
                _ = try f.controller.apply(receiptID: r.id)
                let writes = f.backend.writeCalls
                f.store.failNextPhase = phase
                rejects("restore receipt persistence failure surfaced") { _ = try f.controller.restore(receiptID: r.id) }
                if phase == .restoring { check(f.backend.writeCalls == writes, "restore phase durability failure prevents writes") }
                _ = try f.controller.restore(receiptID: r.id)
                check(f.backend.persisted["wifi"] == original && f.store.receipt?.phase == .restored, "restore receipt failure recoverable")
            }
            let persistentFailure = Fixture(original: original)
            let pfr = try persistentFailure.controller.prepare(virtualDNS: [address])
            persistentFailure.backend.alwaysFailApply = true
            do { _ = try persistentFailure.controller.apply(receiptID: pfr.id); check(false, "recovery required surfaced") }
            catch let error as DNSApplyFailure { check(!error.rollbackCompleted, "failed rollback not claimed successful") }
            check(persistentFailure.store.receipt?.phase == .recoveryRequired, "failed rollback retains recovery receipt")
            persistentFailure.backend.alwaysFailApply = false
            let restarted = DNSSettingsTransactionController(preferences: persistentFailure.backend, receipts: persistentFailure.store)
            check(try restarted.recoveryReceipt()?.id == pfr.id, "restart discovers durable recovery receipt")
            _ = try restarted.restore(receiptID: pfr.id)
            check(persistentFailure.store.receipt?.phase == .restored, "restart converges persistent and live DNS")

            let lockFailure = Fixture(original: original)
            lockFailure.backend.failLock = true
            rejects("lock failure surfaced") { _ = try lockFailure.controller.prepare(virtualDNS: [address]) }
            check(lockFailure.store.receipt == nil && lockFailure.backend.writeCalls == 0, "lock failure has no receipt or writes")
            let unlockFailure = Fixture(original: original)
            unlockFailure.backend.failUnlock = true
            rejects("unlock failure surfaced") { _ = try unlockFailure.controller.prepare(virtualDNS: [address]) }
            check(unlockFailure.store.receipt?.phase == .prepared, "unlock failure retains receipt")

            for phase in [DNSReceiptPhase.prepared, .applying, .applied] {
                let f = Fixture(original: original)
                if phase == .prepared { f.store.failNextPhase = .prepared }
                let r: DNSRecoveryReceipt
                do { r = try f.controller.prepare(virtualDNS: [address]) }
                catch {
                    check(phase == .prepared && f.backend.writeCalls == 0, "initial durability failure prevents all writes")
                    continue
                }
                f.store.failNextPhase = phase
                rejects("receipt durability failure surfaced") { _ = try f.controller.apply(receiptID: r.id) }
                check(f.backend.persisted["wifi"] == original, "receipt failure leaves original or rolls back")
                if phase == .applying { check(f.backend.writeCalls == 0, "write-ahead durability failure prevents staging") }
            }
            let none = Fixture(original: original)
            none.backend.inventory = []
            rejects("no eligible service rejected") { _ = try none.controller.prepare(virtualDNS: [address]) }
            rejects("duplicate DNS rejected") { _ = try none.controller.prepare(virtualDNS: [address, address]) }
            rejects("empty DNS rejected") { _ = try none.controller.prepare(virtualDNS: []) }
            check(none.backend.writeCalls == 0, "invalid requests never mutate")
        } catch {
            counts.failed += 1; print("FAIL unexpected fake-controller check error: \(type(of: error))")
        }
        return counts
    }
}

private func service(_ id: String, bsd: String = "en0", enabled: Bool = true, physical: Bool = true, inCurrentSet: Bool = true) -> DNSServiceDescriptor {
    DNSServiceDescriptor(id: id, bsdName: bsd, interfaceType: "IEEE80211", hardwareAddress: "00:11:22:33:44:55", enabled: enabled, physical: physical, inCurrentSet: inCurrentSet)
}
private func owned(_ addresses: [DNSLiteralAddress]) -> DNSProtocolSnapshot {
    .present(enabled: true, configuration: .dictionary(["ServerAddresses": .array(addresses.map { .string($0.value) })]))
}
private enum Fault { case write, commitBefore, commitAfter, apply }
private final class FakeReceiptStore: DNSReceiptStore {
    var receipt: DNSRecoveryReceipt?
    var phases: [DNSReceiptPhase] = []
    var failNextPhase: DNSReceiptPhase?
    func load() throws -> DNSRecoveryReceipt? { receipt }
    func save(_ receipt: DNSRecoveryReceipt) throws {
        if receipt.phase == failNextPhase { failNextPhase = nil; throw DNSNetworkingError.receiptIOFailed }
        // Roundtrip simulates process-boundary persistence, not shared-reference mutation.
        self.receipt = try JSONDecoder().decode(DNSRecoveryReceipt.self, from: JSONEncoder().encode(receipt))
        phases.append(receipt.phase)
    }
    func remove() throws { receipt = nil }
}
private final class FakePreferences: DNSPreferencesBackend {
    let store: FakeReceiptStore
    var inventory: [DNSServiceDescriptor]
    var persisted: [String: DNSProtocolSnapshot]
    var staged: [String: DNSProtocolSnapshot] = [:]
    var writeCalls = 0, commits = 0, applies = 0
    var snapshotReads = 0, inventoryReads = 0, synchronizes = 0
    var sawIntentBeforeEveryWrite = true
    var fault: Fault? {
        didSet { if fault == .write { failWriteAt = writeCalls + 2 } }
    }
    private var failWriteAt: Int?
    var alwaysFailApply = false, failLock = false, failUnlock = false
    var locked = false
    init(store: FakeReceiptStore, original: DNSProtocolSnapshot, twoPhysical: Bool) {
        self.store = store
        inventory = [service("wifi"), service("vpn", bsd: "utun0", physical: false), service("disabled", bsd: "en2", enabled: false),
                     service("inactive-location", bsd: "en3", inCurrentSet: false)]
        if twoPhysical { inventory.append(service("wired", bsd: "en1")) }
        persisted = Dictionary(uniqueKeysWithValues: inventory.map { ($0.id, original) })
    }
    func lock() throws {
        guard !failLock, !locked else { throw DNSNetworkingError.lockFailed }
        locked = true; staged = persisted
    }
    func unlock() throws {
        guard !failUnlock, locked else { throw DNSNetworkingError.unlockFailed }
        locked = false
    }
    func synchronize() throws {
        guard locked else { throw DNSNetworkingError.lockFailed }
        synchronizes += 1; staged = persisted
    }
    func services() throws -> [DNSServiceDescriptor] {
        guard locked else { throw DNSNetworkingError.lockFailed }
        inventoryReads += 1; return inventory
    }
    func snapshot(serviceID: String) throws -> DNSProtocolSnapshot {
        guard locked else { throw DNSNetworkingError.lockFailed }
        snapshotReads += 1
        guard let value = staged[serviceID] else { throw DNSNetworkingError.readFailed }; return value
    }
    func setSnapshot(_ snapshot: DNSProtocolSnapshot, serviceID: String) throws {
        writeCalls += 1
        sawIntentBeforeEveryWrite = sawIntentBeforeEveryWrite && [.applying, .restoring, .recoveryRequired].contains(store.receipt?.phase)
        // Fail the second staged write, after one in-memory partial edit.
        if fault == .write && writeCalls == failWriteAt { fault = nil; throw DNSNetworkingError.writeFailed }
        staged[serviceID] = snapshot
    }
    func commit() throws {
        commits += 1
        if fault == .commitBefore { fault = nil; throw DNSNetworkingError.commitFailed }
        persisted = staged
        if fault == .commitAfter { fault = nil; throw DNSNetworkingError.commitFailed }
    }
    func apply() throws {
        applies += 1
        if alwaysFailApply { throw DNSNetworkingError.applyFailed }
        if fault == .apply { fault = nil; throw DNSNetworkingError.applyFailed }
    }
}
private final class Fixture {
    let store: FakeReceiptStore
    let backend: FakePreferences
    let controller: DNSSettingsTransactionController
    init(original: DNSProtocolSnapshot, twoPhysical: Bool = false) {
        store = FakeReceiptStore()
        backend = FakePreferences(store: store, original: original, twoPhysical: twoPhysical)
        controller = DNSSettingsTransactionController(preferences: backend, receipts: store)
    }
}

@main
struct NetworkSystemNetworkingChecks {
    static func main() {
        let counts = DNSControllerChecks.run()
        print("DNS transaction checks: \(counts.passed) passed, \(counts.failed) failed")
        print("In-memory injected preferences and receipts only; no OS writes and no guest networking proof claimed.")
        if counts.failed != 0 { exit(1) }
    }
}
