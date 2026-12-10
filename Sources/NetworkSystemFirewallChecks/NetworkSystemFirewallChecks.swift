import Darwin
import Foundation
import NetworkSystemFirewall

private struct CheckFailure: Error, CustomStringConvertible {
    let description: String
}

private func require(_ value: Bool, _ message: String) throws {
    if !value { throw CheckFailure(description: message) }
}

@MainActor
private func expectFailure(_ message: String, _ action: () async throws -> Void) async throws {
    do { try await action() }
    catch is CheckFailure { throw CheckFailure(description: message) }
    catch { return }
    throw CheckFailure(description: message)
}

/// Entirely in memory: never touches the system journal, marker or /dev/pf.
private final class MemoryJournal: PFJournalStore, @unchecked Sendable {
    private let mutex = NSLock()
    private var value: PFJournalRecord?
    func load() throws -> PFJournalRecord? { mutex.lock(); defer { mutex.unlock() }; return value }
    func save(_ record: PFJournalRecord) throws { mutex.lock(); value = record; mutex.unlock() }
}

private actor FakeHooks: PFRootHookManaging {
    private var installed = false
    private var unsafe = false
    private var compositionError: PFError?
    private var hookError: PFError?
    private(set) var installCount = 0
    private(set) var removalCount = 0
    private(set) var compositionCount = 0
    func install() async throws { installed = true; installCount += 1 }
    func validate() async throws {
        if let hookError { throw hookError }
        if unsafe { throw PFError.unsafeSystemPolicy("synthetic early quick/root conflict") }
        if !installed { throw PFError.rootHookUnavailable(ENOENT) }
    }
    func validateComposition() async throws {
        compositionCount += 1
        if let compositionError { throw compositionError }
        if !installed { throw PFError.rootHookUnavailable(ENOENT) }
    }
    func remove() async throws { installed = false; removalCount += 1 }
    func setForeignPolicy() { compositionError = .kernelOperationFailed(ENOTSUP, "synthetic foreign filter") }
    func setErrors(hook: PFError? = nil, composition: PFError) {
        hookError = hook; compositionError = composition
    }
    func setUnsafe(_ value: Bool) { unsafe = value }
    func setInstalled() { installed = true }
    func setAbsent() { installed = false }
}

private actor FakeExecutor: PFExecuting {
    var rules = ""
    var stateText = ""
    var interfaceText = "lo0 (skip)\nen0\nutun7\n"
    var children = ""
    var foreignRoot = ""
    var foreignRecursive = ""
    var foreignAnchors = ""
    var ownedTranslation = ""
    var statusDiagnostic = ""
    var subsequentActiveStateCount: Int?
    var stateStatusReads = 0
    var driftInterfaces = false
    var interfaceReadCount = 0
    var enabled = false
    var activeReference = false
    var malformedToken = false
    var truncated = false
    var corruptNextReadback = false
    private(set) var commands: [PFCommand] = []
    private(set) var replaceCount = 0
    private(set) var releasedTokens: [UInt64] = []
    private(set) var acquiredReferences = 0
    func execute(_ command: PFCommand) async throws -> PFCommandResult {
        commands.append(command)
        if truncated { return PFCommandResult(standardOutput: "partial", outputWasTruncated: true) }
        switch command {
        case .status:
            stateStatusReads += 1
            let count = stateText.isEmpty ? 0 : (stateStatusReads > 1 ? subsequentActiveStateCount ?? 1 : 1)
            return PFCommandResult(standardOutput: "Status: \(enabled ? "Enabled" : "Disabled") for 0 days\n" +
                "State Table  Total  Rate\n  current entries \(count)\n" +
                "Source Tracking Table  Total  Rate\n  current entries 4\n", standardError: statusDiagnostic)
        case .interfaces:
            interfaceReadCount += 1
            return PFCommandResult(standardOutput: interfaceText + (driftInterfaces && interfaceReadCount > 1 ? "en1\n" : ""))
        case .states: return PFCommandResult(standardOutput: stateText, outputWasTruncated: stateText.utf8.count > 65_536)
        case .physicalRootRules: return PFCommandResult(standardOutput: foreignRoot)
        case .physicalRecursiveRules: return PFCommandResult(standardOutput: foreignRecursive)
        case .physicalRecursiveAnchors: return PFCommandResult(standardOutput: foreignAnchors)
        case .physicalOwnedTranslation: return PFCommandResult(standardOutput: ownedTranslation)
        case .references:
            return PFCommandResult(standardOutput: activeReference
                ? "TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n42       pfctl                        987654321                0 days 00:00:01\n"
                : "No pf_enabled references\n")
        case .ownedRules:
            if corruptNextReadback && !rules.isEmpty {
                corruptNextReadback = false
                return PFCommandResult(standardOutput: rules.replacingOccurrences(of: "block drop quick all", with: "pass quick all"))
            }
            return PFCommandResult(standardOutput: rules)
        case .ownedChildren: return PFCommandResult(standardOutput: children)
        case .validate: return PFCommandResult()
        case .replace(let policy): rules = policy.text; replaceCount += 1; return PFCommandResult()
        case .clearOwnedRules: rules = ""; return PFCommandResult()
        case .resetConnectionsForAuthorizedPhysicalTrial: stateText = ""; return PFCommandResult()
        case .acquireEnableReference:
            enabled = true; activeReference = true; acquiredReferences += 1
            return PFCommandResult(standardError: malformedToken ? "pf enabled; token unavailable" : "pf enabled\nToken : 987654321\n")
        case .releaseEnableReference(let token):
            releasedTokens.append(token.rawValue); activeReference = false; enabled = false; return PFCommandResult()
        }
    }
    func setStates(_ value: String) { stateText = value }
    func setSubsequentActiveStateCount(_ value: Int) { subsequentActiveStateCount = value }
    func setInterfaces(_ value: String) { interfaceText = value }
    func setChildren(_ value: String) { children = value }
    func setRootReadback(_ root: String, recursive: String, anchors: String) {
        foreignRoot = root; foreignRecursive = recursive; foreignAnchors = anchors
    }
    func setOwnedTranslation(_ value: String) { ownedTranslation = value }
    func setStatusDiagnostic(_ value: String) { statusDiagnostic = value }
    func setInterfaceDrift() { driftInterfaces = true }
    func setEnabled() { enabled = true }
    func setMalformedToken() { malformedToken = true }
    func setTruncated() { truncated = true }
    func corruptNext() { corruptNextReadback = true }
    func overwriteRules(_ value: String) { rules = value }
    func getRules() -> String { rules }
    func getStates() -> String { stateText }
    func resetForBoot() { rules = ""; stateText = ""; enabled = false; activeReference = false }
    func getReplaceCount() -> Int { replaceCount }
    func getReleaseCount() -> Int { releasedTokens.count }
    func getAcquireCount() -> Int { acquiredReferences }
}

private actor FakeOwnedStates: PFOwnedStateManaging {
    let executor: FakeExecutor
    private var failingClaim = false
    private var failingPrune = false
    private(set) var claimed = 0
    private(set) var validated = 0
    private(set) var unlockPrunes = 0
    private(set) var pruneImages: [String] = []
    init(executor: FakeExecutor) { self.executor = executor }
    func validateOwnedStates() async throws {
        if failingPrune { throw PFError.ownershipConflict("synthetic unclassified state") }
        validated += 1
    }
    func claimLoadedRules() async throws {
        if failingClaim { throw PFError.ownershipConflict("synthetic kernel owner claim failed") }
        claimed += 1
    }
    func purgeOwnedStates() async throws -> UInt32 {
        pruneImages.append(await executor.getRules())
        if failingPrune { throw PFError.ownershipConflict("synthetic unknown/foreign state") }
        await executor.setStates("")
        return 1
    }
    func purgeOwnedStatesForUnlock() async throws { unlockPrunes += 1 }
    func failClaim() { failingClaim = true }
    func failPrune() { failingPrune = true }
    func getPruneImages() -> [String] { pruneImages }
    func getClaims() -> Int { claimed }
    func getValidations() -> Int { validated }
}

private actor FakeQuiescence: PFEngineQuiescenceChecking {
    var running = false
    func assertStopped(uid: PFEngineUID) async throws {
        if running { throw PFError.unsafeSystemPolicy("synthetic engine still running") }
    }
    func setRunning() { running = true }
}

private actor FakeBootSession: PFBootSessionProviding {
    private var id = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    func currentBootSessionID() async throws -> UUID { id }
    func reboot() { id = UUID(uuidString: "00000000-0000-0000-0000-000000000002")! }
}

private struct Fixture {
    let executor = FakeExecutor()
    let journal = MemoryJournal()
    let hooks = FakeHooks()
    var firewall: DarwinPFFirewall {
        DarwinPFFirewall(executor: executor, journal: journal, rootHooks: hooks)
    }
}

@main @MainActor
struct NetworkSystemFirewallChecks {
    static func main() async throws {
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments == ["--print-parser-fixture"] || arguments == ["--verify-parser-fixture"] {
            let local6 = try PFLocalIPv6Address(address: PFIPv6Address(rawValue: "2001:db8:1::1234"), prefixLength: 64)
            let maintenance = try PFNetworkMaintenance(physicalInterface: PFPhysicalInterface(rawValue: "en0"),
                ipv4Address: PFIPv4Address(rawValue: "192.0.2.10"), dhcp4Server: PFIPv4Address(rawValue: "192.0.2.1"),
                ipv6Addresses: [local6])
            let policy = try PFPolicy(engineUID: PFEngineUID(rawValue: 299), tunnelInterface: PFInterface(rawValue: "utun7"), maintenance: maintenance)
            let owner = UUID(uuidString: "01234567-89ab-cdef-0123-456789abcdef")!
            let rendered = PFPolicyRenderer.render(policy: policy, ownershipID: owner)
            if arguments == ["--print-parser-fixture"] {
                print(rendered.text, terminator: "")
            } else {
                do {
                    let data = try FileHandle.standardInput.read(upToCount: 65_537) ?? Data()
                    guard data.count <= 65_536, let text = String(data: data, encoding: .utf8) else {
                        throw CheckFailure(description: "invalid normalized fixture input")
                    }
                    _ = try rendered.verifyPrintedRules(text)
                    print("PASS native PF parser output matches typed policy; no rules loaded")
                } catch {
                    print("FAIL printed PF rules did not match the typed fixture; no rules loaded")
                    exit(1)
                }
            }
            return
        }
        print("PURE / INJECTED PF CHECKS — NO ACTUAL ENFORCEMENT PROOF")
        print("No live executor, PF device, privileged PF command, network activation or system change is used.")
        let uid = try PFEngineUID(rawValue: 299)
        let tunnel = try PFInterface(rawValue: "utun7")
        let policy = PFPolicy(engineUID: uid, tunnelInterface: tunnel)
        let ownershipID = UUID(uuidString: "01234567-89ab-cdef-0123-456789abcdef")!
        let rendered = PFPolicyRenderer.render(policy: policy, ownershipID: ownershipID)
        var count = 0
        func passed(_ name: String) { count += 1; print("PASS \(name)") }

        do {
            let fixture = Fixture(), firewall = fixture.firewall
            let absent = try await firewall.inspectOwnedAbsence()
            try require(absent.ownershipJournalAbsent && absent.ownedRootHookAbsent && absent.ownedFilterRulesAbsent && absent.ownedDescendantsAbsent,
                        "missing ownership artifacts were not freshly inspected")
            try require(!absent.kernelAbsenceVerified, "injected absence was promoted to kernel authority")
            try require(try fixture.journal.load() == nil, "read-only absence inspection created a journal")
            let commands = await fixture.executor.commands
            try require(commands.allSatisfy { command in
                switch command { case .ownedRules, .ownedChildren: true; default: false }
            }, "absence inspection issued a mutation")
            passed("read-only absence model is not kernel authority")
            await fixture.hooks.setInstalled()
            let present = try await firewall.inspectOwnedAbsence()
            try require(!present.ownedRootHookAbsent, "existing root hook was called absent")
            passed("existing root hook prevents absence proof")
            await fixture.hooks.setAbsent()
            await fixture.executor.overwriteRules("block drop quick all")
            let rules = try await firewall.inspectOwnedAbsence()
            try require(!rules.ownedFilterRulesAbsent, "existing child rules were called absent")
            passed("existing child rules prevent absence proof")
        }

        for uid: UInt32 in [0, 1, 199, 500, 501, UInt32.max] {
            do { _ = try PFEngineUID(rawValue: uid); throw CheckFailure(description: "non-dedicated UID accepted") }
            catch is PFError { }
        }
        passed("root/desktop/non-dedicated UID rejection")
        for name in ["en0", "utun01", "utun7\npass all", "utun7;sh", "utun65536", "utun-1"] {
            do { _ = try PFInterface(rawValue: name); throw CheckFailure(description: "invalid interface accepted") }
            catch is PFError { }
        }
        passed("typed interface injection rejection")
        do { _ = try JSONDecoder().decode(PFEngineUID.self, from: Data("0".utf8)); throw CheckFailure(description: "decoder bypassed UID validation") }
        catch is PFError { passed("decoded policy revalidates UID") }
        try require(rendered.text.contains("user = 299"), "dedicated UID absent")
        try require(!rendered.text.contains("user = 0"), "all-root exemption rendered")
        try require(rendered.text.contains("keep state (if-bound)"), "engine reply states not interface-bound")
        try require(rendered.text.contains("on utun7 all no state"), "tunnel pass must be stateless")
        try require(rendered.text.contains("block drop quick all"), "final quick deny absent")
        try require(!rendered.text.contains("/etc/") && !rendered.text.contains("load anchor"), "external config accepted")
        passed("typed DIRECT-capable engine policy and catch-all deny")
        let locked = PFPolicyRenderer.render(policy: .locked, ownershipID: ownershipID)
        try require(!locked.text.contains("user =") && !locked.text.contains("utun"), "locked policy retains egress")
        passed("strict retention removes engine and tunnel permissions")
        let commands: [PFCommand] = [.status, .interfaces, .states, .references, .ownedRules, .ownedChildren,
                                      .validate(rendered), .replace(rendered), .acquireEnableReference, .clearOwnedRules]
        for command in commands {
            try require(!command.arguments.contains("-d"), "global disable exposed")
            try require(!command.arguments.contains("all"), "global all flush exposed")
            try require(!command.arguments.contains("/etc/pf.conf"), "root config reload exposed")
            if command.arguments.contains("-f") { try require(command.arguments.contains(PFOwnership.anchor), "unscoped load") }
        }
        passed("fixed scoped command vocabulary")
        try await checkFreshPhysicalPreflight(passed: passed)
        try await checkTransitions(policy, passed: passed)
        try await checkMaintenanceAndReboot(policy, uid: uid, tunnel: tunnel, ownershipID: ownershipID, passed: passed)
        try await checkInterruptedHookRemoval(policy)
        passed("interrupted hook removal only finalizes verified completion")
        try await checkWriteAheadOwnership(policy)
        passed("service and firewall retain one write-ahead ownership ID")
        try await checkInterruptedReferenceRelease(policy)
        passed("interrupted reference release verifies completion without releasing the token again")
        print("\(count) synthetic checks passed. NO ACTUAL PF ENFORCEMENT PROOF; guest packet-leak testing remains required.")
    }

    private static func checkFreshPhysicalPreflight(passed: (String) -> Void) async throws {
        let stockRoot = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
        do {
            let f = Fixture(), firewall = f.firewall
            await f.executor.setRootReadback(stockRoot, recursive: String(stockRoot.dropLast()) + " {\n}\n", anchors: "com.apple\n")
            let report = await firewall.preflightFreshPhysicalCapture()
            try require(report.status == .compatible && report.findings.isEmpty && report.readbackComplete &&
                        report.readbackUnchanged && report.policyReadbackUnchanged,
                        "complete and stable fresh PF fixture was not recognized")
            try require(report.stateTableEmpty == true && report.pfEnabled == false && !report.allowsActivation,
                        "model readback was mistaken for physical activation authority")
            try require(try f.journal.load() == nil, "preflight created a PF journal")
            let commands = await f.executor.commands
            let sample: [PFCommand] = [.status, .interfaces, .ownedRules, .ownedChildren,
                .physicalOwnedTranslation, .physicalRootRules, .physicalRecursiveRules, .physicalRecursiveAnchors]
            try require(commands == sample + sample, "preflight performed a write or skipped an independent snapshot read")
            try require(await f.hooks.compositionCount == 2, "native composition was not validated for each snapshot")
            try await expectFailure("synthetic preflight bypassed strict activation guard") {
                try await firewall.requireFreshPhysicalCaptureCompatibility()
            }
            passed("fresh PF compatibility requires stable, complete live-only readback")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            await f.executor.setStates("all tcp 192.0.2.1:1 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED\n")
            await f.executor.setRootReadback(stockRoot,
                recursive: stockRoot + "block drop quick all\n", anchors: "com.apple\ncom.apple/foreign\n")
            await f.hooks.setForeignPolicy()
            await f.executor.setInterfaces("lo0 (skip)\nen0 (skip)\n")
            let report = await firewall.preflightFreshPhysicalCapture()
            try require(report.findings == [.foregroundExistingStates, .foreignPolicy, .nonLoopbackSkip] &&
                        report.readbackComplete && report.stateTableEmpty == false && !report.allowsActivation,
                        "independent preflight conflicts were hidden or allowed")
            try require(await f.hooks.compositionCount == 2, "a foreground state short-circuited composition validation")
            try await expectFailure("preexisting states bypassed strict activation guard") {
                try await firewall.requireFreshPhysicalCaptureCompatibility()
            }
            try require(!(await f.executor.getStates()).isEmpty, "preflight removed preexisting states")
            passed("foreground states, recursive foreign policy, and interface skips are independently diagnosed")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            await f.executor.setEnabled()
            await f.executor.setStates(String(repeating: "synthetic existing PF state with verbose packet counters and timestamps\n", count: 1_000))
            await f.executor.setSubsequentActiveStateCount(749)
            await f.executor.setRootReadback(stockRoot, recursive: stockRoot, anchors: "com.apple\n")
            let report = await firewall.preflightFreshPhysicalCapture()
            try require(report.findings == [.foregroundExistingStates] && report.readbackComplete &&
                        report.policyReadbackUnchanged && !report.readbackUnchanged &&
                        !report.allowsActivation && !report.allowsPreviouslyApprovedConnectionReset,
                        "active-state count drift masked the blocker or granted authority")
            try require(!(await f.executor.getStates()).isEmpty, "preflight removed active connections")
            try require(!(await f.executor.commands).contains(.states), "preflight dumped the active state table")
            passed("preflight uses a bounded status count even when a full state dump would truncate")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            await f.executor.setOwnedTranslation("rdr on en0 all -> 192.0.2.1\n")
            let report = await firewall.preflightFreshPhysicalCapture()
            try require(report.status == .unexpectedOwnedState && !report.allowsActivation,
                        "unexpected owned translation was reported as compatible")
            passed("owned namespace must be empty across rules and translation")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            await f.hooks.setErrors(hook: .rootHookUnavailable(ENOENT), composition: .rootHookUnavailable(ENOENT))
            await f.executor.setRootReadback(stockRoot, recursive: stockRoot, anchors: "")
            let missing = await firewall.preflightFreshPhysicalCapture()
            try require(missing.findings == [.unverified] && !missing.readbackComplete && !missing.allowsActivation,
                        "aliased ENOENT was accepted without corresponding anchor readback")
            await f.hooks.setErrors(composition: .kernelOperationFailed(ENOTSUP, "synthetic unsupported ABI"))
            await f.executor.setRootReadback("", recursive: "", anchors: "")
            let unsupported = await firewall.preflightFreshPhysicalCapture()
            try require(unsupported.findings == [.unverified] && !unsupported.allowsActivation,
                        "unsupported backend was promoted to a known foreign policy conflict")
            passed("uncorroborated native errno aliases fail closed")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            await f.executor.setInterfaceDrift()
            let changed = await firewall.preflightFreshPhysicalCapture()
            try require(changed.readbackComplete && !changed.readbackUnchanged &&
                        !changed.policyReadbackUnchanged && changed.status == .unverified,
                        "changing readback was accepted")
            await f.executor.setStatusDiagnostic("pfctl: synthetic partial status read")
            let unreadable = await firewall.preflightFreshPhysicalCapture()
            try require(!unreadable.readbackComplete && unreadable.stateTableEmpty == nil && unreadable.status == .unverified,
                        "successful exit with unknown state-read diagnostics was accepted")
            try require(unreadable.incompleteChecks == ["status"], "failed status readback was not identified")
            passed("drift and partial state tables fail closed")
        }
    }

    private static func checkTransitions(_ policy: PFPolicy, passed: (String) -> Void) async throws {
        do {
            let f = Fixture(), firewall = f.firewall
            await f.hooks.setInstalled()
            try await expectFailure("unreceipted root hook adopted") { _ = try await firewall.prepareOwnedRootHook() }
            try require(try f.journal.load() == nil, "adoption created an ownership claim")
            passed("foreign/unreceipted hook is never adopted")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            let receipt = try await firewall.arm(policy: policy)
            try require(receipt.phase == .armed, "synthetic arm did not finish")
            try require(receipt.evidence == .injectedModel && !receipt.networkStartAuthorized && !receipt.trafficEnforcementProven,
                        "synthetic evidence could authorize actual network start")
            try require(await f.executor.getAcquireCount() == 1, "enable reference not acquired exactly once")
            let inspection = try await firewall.inspect()
            try require(inspection.kernelPolicyVerified && !inspection.trafficEnforcementProven, "synthetic inspection incorrectly labelled")
            passed("synthetic arm receipt explicitly denies actual network authorization")
            let retained = try await firewall.retainOnDisconnect()
            try require(retained.phase == .retainedLocked && retained.policy == .locked, "disconnect did not retain strict lock")
            _ = try await firewall.retainOnQuit()
            try require(await f.executor.getReleaseCount() == 0, "quit/disconnect released PF")
            passed("disconnect and quit retain owned policy and enable reference")
            try await expectFailure("wrong receipt unlocked policy") { _ = try await firewall.explicitOwnedUnlock(receiptID: UUID()) }
            try require(await f.executor.getReleaseCount() == 0, "foreign unlock touched PF reference")
            passed("explicit unlock requires matching ownership receipt")
            let unlocked = try await firewall.explicitOwnedUnlock(receiptID: receipt.ownershipID)
            try require(unlocked.ownedRulesRemoved && unlocked.ownedRootHookRemoved, "owned unlock incomplete")
            try require(!unlocked.ownEnableReferenceRetainedToPreserveForeignPF, "own-only enable reference leaked")
            try require(await f.executor.getReleaseCount() == 1, "owned reference not released exactly once")
            passed("owned unlock removes only owned rules/hook and own reference")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.setStates("all tcp 192.0.2.1:1 -> 198.51.100.1:443 ESTABLISHED:ESTABLISHED\n")
            try await expectFailure("existing states accepted") { _ = try await firewall.arm(policy: policy) }
            try require(await f.executor.getReplaceCount() == 0, "preexisting states caused arming mutation")
            try require(try f.journal.load()?.phase == .hookPrepared, "preflight wrote arming intent")
            passed("preexisting states refuse arm before intent and mutation")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.setEnabled()
            await f.executor.setStates("synthetic existing PF state\n")
            try await expectFailure("requested connection reset proceeded without live approval") {
                _ = try await firewall.arm(policy: .locked, resetPreviouslyApprovedConnections: true)
            }
            try require(await f.executor.getReplaceCount() == 0, "unapproved reset loaded rules")
            try require(try f.journal.load()?.phase == .hookPrepared, "unapproved reset wrote arming intent")
            try require(!(await f.executor.getStates()).isEmpty, "unapproved reset removed active connections")
            passed("requesting a connection reset cannot load policy without live approval")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.hooks.setUnsafe(true)
            try await expectFailure("unsafe root ordering accepted") { _ = try await firewall.arm(policy: policy) }
            try require(await f.executor.getReplaceCount() == 0, "unsafe root hook caused policy mutation")
            passed("early quick / unsafe root hook fails closed")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.setInterfaces("lo0 (skip)\nen0 (skip)\n")
            try await expectFailure("physical skip bypass accepted") { _ = try await firewall.arm(policy: policy) }
            try require(await f.executor.getReplaceCount() == 0, "skip bypass caused policy mutation")
            passed("non-loopback PF skip bypass rejected")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.setChildren("foreign-child\n")
            try await expectFailure("unexpected child anchor accepted") { _ = try await firewall.arm(policy: policy) }
            passed("foreign descendant anchor rejected")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.setTruncated()
            try await expectFailure("truncated PF output accepted") { _ = try await firewall.arm(policy: policy) }
            passed("bounded output truncation never verifies enforcement")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.corruptNext()
            try await expectFailure("tampered post-load rule readback accepted") { _ = try await firewall.arm(policy: policy) }
            try require(try f.journal.load()?.phase == .failedRetained, "failed arm not retained in journal")
            try require(await f.executor.getRules() == PFPolicyRenderer.render(policy: .locked, ownershipID: try f.journal.load()!.ownershipID).text,
                        "failed readback did not attempt strict containment")
            passed("post-load drift fails and attempts strict owned containment")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.setMalformedToken()
            try await expectFailure("malformed enable receipt accepted") { _ = try await firewall.arm(policy: policy) }
            let record = try f.journal.load()!
            try require(record.phase == .acquiringReference && record.enableToken == nil, "lost-token intent was guessed complete")
            try await expectFailure("ambiguous enable reference released") { _ = try await firewall.explicitOwnedUnlock(receiptID: record.ownershipID) }
            try require(await f.executor.getReleaseCount() == 0, "unknown token was released")
            passed("ambiguous enable token is journalled and never guessed/released")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.executor.setEnabled()
            let receipt = try await firewall.arm(policy: policy)
            let unlocked = try await firewall.explicitOwnedUnlock(receiptID: receipt.ownershipID)
            try require(unlocked.ownEnableReferenceRetainedToPreserveForeignPF, "foreign manually enabled PF could be disabled")
            try require(await f.executor.getReleaseCount() == 0, "foreign PF last reference released")
            passed("preexisting PF enablement preserved and retained reference disclosed")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            _ = try await firewall.arm(policy: policy)
            await f.executor.setStates("unclassified surviving state\n")
            try await expectFailure("stale states falsely certified retained") { _ = try await firewall.retainOnQuit() }
            try require(try f.journal.load()?.phase == .retentionBlockedByStates, "unverified retention lost journal state")
            let inspection = try await firewall.inspect()
            try require(!inspection.kernelPolicyVerified, "failed retention claimed verified enforcement")
            try require(await f.executor.getReleaseCount() == 0, "failed retention removed PF")
            passed("stale/unclassified states report retention failure without global flush")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            let receipt = try await firewall.arm(policy: policy)
            await f.executor.overwriteRules("pass all\n")
            try await expectFailure("foreign anchor overwrite was unlocked") { _ = try await firewall.explicitOwnedUnlock(receiptID: receipt.ownershipID) }
            try require(await f.executor.getRules() == "pass all\n", "foreign overwrite was flushed")
            passed("foreign rule drift blocks owned cleanup instead of flushing it")
        }
        do {
            let f = Fixture()
            let states = FakeOwnedStates(executor: f.executor)
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, states: states)
            _ = try await firewall.prepareOwnedRootHook()
            _ = try await firewall.arm(policy: .locked)
            await states.failPrune()
            await f.executor.setStates("unclassified PF state\n")
            try await expectFailure("stateless-to-tunnel transition ignored a foreign state") {
                _ = try await firewall.arm(policy: policy)
            }
            try require(await f.executor.getReplaceCount() == 1, "nonempty table changed the existing lock")
            await f.executor.setStates("")
            _ = try await firewall.arm(policy: policy)
            try require(await states.getPruneImages().isEmpty, "verified stateless lock was sent through state pruning")
            passed("stateless lock replacement verifies zero states without attempting a prune")
        }
        do {
            let f = Fixture()
            let states = FakeOwnedStates(executor: f.executor)
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, states: states)
            _ = try await firewall.prepareOwnedRootHook()
            let receipt = try await firewall.arm(policy: policy)
            await f.executor.setStates("foreign PF state\n")
            await f.hooks.setForeignPolicy()
            let unlocked = try await firewall.explicitOwnedUnlock(receiptID: receipt.ownershipID)
            let unlockPrunes = await states.unlockPrunes
            try require(unlocked.ownedRootHookRemoved && unlockPrunes == 1,
                        "explicit recovery did not use its fixed-owner cleanup")
            try require(await f.executor.getStates() == "foreign PF state\n", "explicit recovery purged foreign states")
            passed("explicit recovery removes only Veyra while foreign PF states and rules remain")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            await f.hooks.setForeignPolicy()
            try await expectFailure("foreign restrictive PF composition accepted") { _ = try await firewall.arm(policy: policy) }
            try require(await f.executor.getReplaceCount() == 0, "foreign composition caused arming mutation")
            try require(try f.journal.load()?.phase == .hookPrepared, "foreign composition wrote arming intent")
            passed("foreign filter composition is checked before arming, not inferred from anchor name")
        }
        do {
            let f = Fixture(), quiescence = FakeQuiescence()
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, quiescence: quiescence)
            _ = try await firewall.prepareOwnedRootHook()
            await quiescence.setRunning()
            try await expectFailure("running engine was armed") { _ = try await firewall.arm(policy: policy) }
            try require(await f.executor.getReplaceCount() == 0, "running engine caused arming mutation")
            passed("arm-before-network requires verified dedicated-UID quiescence")
        }
        do {
            let f = Fixture(), states = FakeOwnedStates(executor: f.executor)
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, states: states)
            _ = try await firewall.prepareOwnedRootHook()
            let receipt = try await firewall.arm(policy: policy)
            try require(receipt.rulesClaimedByKernelOwner && (try f.journal.load()!.rulesClaimedByKernelOwner), "kernel owner claim missing from receipts")
            await f.executor.setStates("synthetic owned engine state\n")
            _ = try await firewall.retainOnDisconnect()
            let images = await states.getPruneImages()
            try require(images.count == 1 && images[0] == renderedFor(policy, receipt.ownershipID), "state cleanup ran after replacing its rule-number mapping")
            try require(await states.getClaims() == 2, "new locked policy was not separately claimed")
            passed("selective owned-state prune precedes child reload, then locked policy is claimed")
        }
        do {
            let f = Fixture(), states = FakeOwnedStates(executor: f.executor)
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, states: states)
            _ = try await firewall.prepareOwnedRootHook()
            let receipt = try await firewall.arm(policy: policy)
            await f.executor.setStates("synthetic foreign state\n")
            await states.failPrune()
            try await expectFailure("unknown states were replaced out of ownership") { _ = try await firewall.retainOnQuit() }
            try require(await f.executor.getRules() == renderedFor(policy, receipt.ownershipID), "prune failure destroyed original rule ownership mapping")
            try require(try f.journal.load()?.phase == .retentionBlockedByStates, "prune failure falsely claimed strict retained lock")
            passed("failed state ownership proof preserves original rules and reports NOT strict locked")
        }
        do {
            let f = Fixture(), states = FakeOwnedStates(executor: f.executor)
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, states: states)
            _ = try await firewall.prepareOwnedRootHook()
            await states.failClaim()
            try await expectFailure("kernel claim failure authorized networking") { _ = try await firewall.arm(policy: policy) }
            try require(try f.journal.load()?.rulesClaimedByKernelOwner == false, "failed kernel claim became an ownership receipt")
            try require(await f.executor.getAcquireCount() == 0, "PF enabled before kernel owner claim succeeded")
            passed("kernel owner-claim failure cannot authorize network start")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            let first = try await firewall.arm(policy: policy)
            _ = try await firewall.explicitOwnedUnlock(receiptID: first.ownershipID)
            let secondID = try await firewall.prepareOwnedRootHook()
            let second = try await firewall.arm(policy: policy)
            try require(secondID == second.ownershipID && secondID != first.ownershipID, "unlock/re-enable reused an old unlock capability")
            try await expectFailure("stale receipt unlocked a new installation") { _ = try await firewall.explicitOwnedUnlock(receiptID: first.ownershipID) }
            passed("explicit unlock/re-enable rotates ownership receipt and rejects stale capability")
        }
    }

    private static func checkMaintenanceAndReboot(_ policy: PFPolicy, uid: PFEngineUID, tunnel: PFInterface,
                                                   ownershipID: UUID, passed: (String) -> Void) async throws {
        let local6 = try PFLocalIPv6Address(address: PFIPv6Address(rawValue: "2001:db8:1::1234"), prefixLength: 64)
        let maintenance = try PFNetworkMaintenance(physicalInterface: PFPhysicalInterface(rawValue: "en0"),
                                                   ipv4Address: PFIPv4Address(rawValue: "192.0.2.10"),
                                                   dhcp4Server: PFIPv4Address(rawValue: "192.0.2.1"), ipv6Addresses: [local6])
        let maintainedPolicy = PFPolicy(engineUID: uid, tunnelInterface: tunnel, maintenance: maintenance)
        let maintainedText = PFPolicyRenderer.render(policy: maintainedPolicy, ownershipID: ownershipID).text
        try require(maintainedText.contains("user = 0 no state") && maintainedText.contains("port = 68 to 192.0.2.1 port = 67"), "scoped DHCP renewal absent")
        try require(maintainedText.contains("from 2001:db8:1::1234 to 2001:db8:1::/64 icmp6-type 135 code 0 no state"), "global IPv6 neighbor probe absent")
        try require(maintainedText.contains("to ff02::1:ff00:1234 icmp6-type 135 code 0 no state"), "derived solicited-node target is wrong")
        try require(!maintainedText.contains("min-ttl") && !maintainedText.contains("scrub"), "NDP hoplimit was rewritten/misrepresented")
        for line in maintainedText.split(separator: "\n") where line.contains("user = 0") {
            try require(line.contains("on en0") && line.contains("proto udp") && line.contains("port =") && line.contains("no state"), "root got broad egress")
        }
        passed("typed DHCP4/DHCP6 and physical scoped NDP with exact global IPv6 on-link snapshots")
        do {
            let eight = try (0..<8).map { try PFLocalIPv6Address(address: PFIPv6Address(rawValue: "2001:db8:\($0)::1"), prefixLength: 64) }
            let maximum = try PFNetworkMaintenance(physicalInterface: PFPhysicalInterface(rawValue: "en0"),
                                                  ipv4Address: PFIPv4Address(rawValue: "192.0.2.10"),
                                                  dhcp4Server: PFIPv4Address(rawValue: "192.0.2.1"), ipv6Addresses: eight)
            let text = PFPolicyRenderer.render(policy: PFPolicy(engineUID: uid, tunnelInterface: tunnel, maintenance: maximum), ownershipID: ownershipID).text
            try require(text.split(separator: "\n").count == 121 && text.utf8.count < 65_536, "maximum finite policy exceeded bounded grammar")
            let roundTrip = try JSONDecoder().decode(PFNetworkMaintenance.self, from: JSONEncoder().encode(maximum))
            try require(roundTrip == maximum, "typed maintenance roundtrip changed ownership addresses")
            passed("maximum eight-address maintenance policy is 121 bounded finite rules")
        }
        for invalid in ["::", "::1", "ff02::1", "fe80::1", "2001:db8::1%en0", "2001:db8::/64", "::ffff:192.0.2.1"] {
            do { _ = try PFIPv6Address(rawValue: invalid); throw CheckFailure(description: "unsafe additional IPv6 literal accepted") }
            catch is PFError { }
        }
        passed("additional IPv6 address injection/class rejection")
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook()
            _ = try await firewall.arm(policy: maintainedPolicy)
            let retained = try await firewall.retainOnQuit()
            try require(retained.policy.maintenance == maintenance && retained.policy.engineUID == nil && retained.policy.tunnelInterface == nil,
                        "retention lost scoped maintenance or kept engine/tunnel egress")
            passed("quit/disconnect retains maintenance without keeping engine permissions")
        }
        do {
            let f = Fixture(), states = FakeOwnedStates(executor: f.executor)
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, states: states)
            _ = try await firewall.prepareOwnedRootHook(); _ = try await firewall.arm(policy: policy)
            await f.executor.setStates("synthetic owned active state\n")
            let result = try await firewall.inspect()
            try require(result.kernelPolicyVerified, "active owned-state inspection was blocked by nonempty table")
            let validations = await states.getValidations(), pruned = await states.getPruneImages()
            try require(validations == 1 && pruned.isEmpty, "inspection mutated states")
            try require(await f.executor.getStates() == "synthetic owned active state\n", "inspection removed active traffic state")
            passed("active inspection proves owned states read-only without disrupting traffic")
        }
        do {
            let f = Fixture(), firewall = f.firewall
            _ = try await firewall.prepareOwnedRootHook(); let armed = try await firewall.arm(policy: policy)
            _ = try await firewall.explicitOwnedUnlock(receiptID: armed.ownershipID)
            let removed = try await firewall.inspectOwnedRemoval(receiptID: armed.ownershipID)
            try require(removed.kernelRemovalVerified && removed.evidence == .injectedModel, "fresh synthetic removal readback failed")
            await f.executor.overwriteRules("pass all\n")
            let changed = try await firewall.inspectOwnedRemoval(receiptID: armed.ownershipID)
            try require(!changed.kernelRemovalVerified && !changed.ownedFilterRulesAbsent, "journal-only removal survived changed kernel rules")
            passed("fresh removal proof rejects rules changed after an unlock receipt")
        }
        do {
            let f = Fixture(), boot = FakeBootSession()
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, bootSession: boot)
            _ = try await firewall.prepareOwnedRootHook(); let first = try await firewall.arm(policy: maintainedPolicy)
            await boot.reboot(); await f.executor.resetForBoot(); await f.hooks.setAbsent()
            let stale = try await firewall.inspect()
            try require(!stale.kernelPolicyVerified, "old-boot journal claimed protection")
            try await expectFailure("stale boot token was released") { _ = try await firewall.explicitOwnedUnlock(receiptID: first.ownershipID) }
            let restored = try await firewall.restoreArmedProtectionOnStartup()
            try require(restored.bootSessionID != first.bootSessionID && restored.ownershipID != first.ownershipID,
                        "new boot reused stale ownership receipt")
            try require(restored.phase == .retainedLocked && restored.policy.engineUID == nil && restored.policy.maintenance == maintenance,
                        "startup did not restore strict maintained lock")
            let acquired = await f.executor.getAcquireCount(), released = await f.executor.getReleaseCount()
            try require(acquired == 2 && released == 0, "reboot reused/released stale enable token")
            _ = try await firewall.restoreArmedProtectionOnStartup()
            try require(await f.executor.getAcquireCount() == 2, "same-boot recovery leaked an enable reference")
            passed("boot UUID invalidates stale proof/tokens and re-arms maintained lock with a new receipt/reference")
        }
        do {
            let f = Fixture(), boot = FakeBootSession()
            let firewall = DarwinPFFirewall(executor: f.executor, journal: f.journal, rootHooks: f.hooks, bootSession: boot)
            _ = try await firewall.prepareOwnedRootHook(); let first = try await firewall.arm(policy: policy)
            await boot.reboot(); await f.executor.resetForBoot(); await f.hooks.setAbsent()
            await f.executor.setStates("synthetic foreign boot state\n")
            try await expectFailure("boot restoration flushed/adopted foreign state") { _ = try await firewall.restoreArmedProtectionOnStartup() }
            try require(try f.journal.load()?.ownershipID == first.ownershipID, "boot conflict overwrote prior intent")
            try require(await f.executor.getAcquireCount() == 1, "boot conflict enabled PF")
            passed("new-boot foreign state conflict remains unknown/unprotected, never green")
        }
    }

    private static func checkInterruptedHookRemoval(_ policy: PFPolicy) async throws {
        let fixture = Fixture(), firewall = fixture.firewall
        _ = try await firewall.prepareOwnedRootHook()
        let armed = try await firewall.arm(policy: policy)
        _ = try await firewall.explicitOwnedUnlock(receiptID: armed.ownershipID)
        guard var record = try fixture.journal.load() else { throw CheckFailure(description: "missing completion fixture") }
        record.phase = .removingHook; record.rootHookOwned = true
        try fixture.journal.save(record)
        await fixture.hooks.setInstalled()
        try await expectFailure("ambiguous hook removal was repeated") {
            _ = try await firewall.explicitOwnedUnlock(receiptID: armed.ownershipID)
        }
        try require(try fixture.journal.load()?.phase == .removingHook, "ambiguous intent was discarded")
        await fixture.hooks.setAbsent()
        _ = try await firewall.explicitOwnedUnlock(receiptID: armed.ownershipID)
        try require(try fixture.journal.load()?.phase == .unlocked, "completed kernel removal did not reconcile")
        let removals = await fixture.hooks.removalCount, releases = await fixture.executor.getReleaseCount()
        try require(removals == 1 && releases == 1, "readback recovery repeated a kernel mutation")
    }

    private static func checkWriteAheadOwnership(_ policy: PFPolicy) async throws {
        let fixture = Fixture(), firewall = fixture.firewall
        let planned = try await firewall.plannedHookOwnershipID()
        try require(try fixture.journal.load() == nil, "planning created a firewall journal")
        let installed = try await firewall.prepareOwnedRootHook(expectedOwnershipID: planned)
        try require(installed == planned && (try fixture.journal.load()?.ownershipID) == planned,
                    "hook used a different ID than the service write-ahead receipt")
        try await expectFailure("an existing hook accepted a different ownership ID") {
            _ = try await firewall.prepareOwnedRootHook(expectedOwnershipID: UUID())
        }
        let armed = try await firewall.arm(policy: policy)
        try require(armed.ownershipID == planned, "arming changed planned ownership")
        _ = try await firewall.explicitOwnedUnlock(receiptID: planned)
        let next = try await firewall.plannedHookOwnershipID()
        try require(next != planned, "new plan reused a finished receipt")
        try await expectFailure("a finished receipt was reused in a new transaction") {
            _ = try await firewall.prepareOwnedRootHook(expectedOwnershipID: planned)
        }
        try require(await fixture.hooks.installCount == 1, "planning or rejecting a stale receipt changed PF")
    }

    private static func checkInterruptedReferenceRelease(_ policy: PFPolicy) async throws {
        let fixture = Fixture(), firewall = fixture.firewall
        _ = try await firewall.prepareOwnedRootHook()
        let armed = try await firewall.arm(policy: policy)
        _ = try await firewall.explicitOwnedUnlock(receiptID: armed.ownershipID)
        guard var record = try fixture.journal.load(), let previous = record.releasedEnableToken else {
            throw CheckFailure(description: "missing release receipt fixture")
        }
        record.phase = .releasingReference; record.rootHookOwned = true; record.enableToken = previous
        try fixture.journal.save(record)
        await fixture.hooks.setInstalled()
        _ = try await fixture.executor.execute(.acquireEnableReference)
        try await expectFailure("release replay retried a still-active token") {
            _ = try await firewall.explicitOwnedUnlock(receiptID: armed.ownershipID)
        }
        try require(await fixture.executor.getReleaseCount() == 1, "live token was retried")
        await fixture.executor.resetForBoot() // Inject the completed kernel state, not a boot-ID change.
        _ = try await firewall.explicitOwnedUnlock(receiptID: armed.ownershipID)
        try require(try fixture.journal.load()?.phase == .unlocked, "completed release was not reconciled")
        try require(await fixture.executor.getReleaseCount() == 1, "reconciled token was released twice")
    }

    private static func renderedFor(_ policy: PFPolicy, _ owner: UUID) -> String {
        PFPolicyRenderer.render(policy: policy, ownershipID: owner).text
    }
}
