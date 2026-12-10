import Darwin
import Foundation

public enum PFFreshPhysicalCaptureStatus: String, Codable, Equatable, Sendable {
    case compatible, foregroundExistingStates, foreignPolicy, nonLoopbackSkip, unexpectedOwnedState, unverified
}

/// Read-only compatibility evidence, not proof of a lock or an activation permit.
public struct PFFreshPhysicalCaptureReport: Equatable, Sendable {
    public let status: PFFreshPhysicalCaptureStatus
    /// Independent blockers in stable priority order. Empty when compatible.
    public let findings: [PFFreshPhysicalCaptureStatus]
    public let pfEnabled: Bool?
    public let stateTableEmpty: Bool?
    public let evidence: PFExecutionEvidence
    public let readbackComplete: Bool
    public let readbackUnchanged: Bool
    public let policyReadbackUnchanged: Bool
    /// Fixed diagnostic names only. No rules, anchor names or traffic addresses.
    public let incompleteChecks: [String]

    /// Does not itself grant or consume a reset. The service must separately
    /// verify the one-shot administrator consent and active watchdog permit.
    public var allowsPreviouslyApprovedConnectionReset: Bool {
        readbackComplete && policyReadbackUnchanged && pfEnabled == true &&
            evidence == .guardedGuestKernelReadback &&
            findings == [.foregroundExistingStates]
    }

    public var allowsActivation: Bool {
        status == .compatible && findings.isEmpty && readbackComplete && readbackUnchanged &&
            pfEnabled != nil && stateTableEmpty == true && evidence == .guardedGuestKernelReadback
    }
}

/// Internal-only images: never send PF rules, interfaces, or traffic addresses to callers.
internal struct PFFreshPhysicalSnapshot: Equatable, Sendable {
    struct NativePolicy: Equatable, Sendable {
        let nonLoopbackSkip: Bool
        let ownedScopeOccupied: Bool
        let foreignPolicyCompatible: Bool
        let policyDigest: String
    }
    var nativePolicy: NativePolicy?
    var nativeReadFailed = false
    var enabled: Bool?
    var stateCount: UInt64?
    var interfaces: [String: Bool]?
    var ownedRules: [String]?
    var ownedChildren: [String]?
    var ownedTranslation: [String]?
    var rootRules: [String]?
    var recursiveRules: [String]?
    var recursiveAnchors: [String]?
    var hookErrno: Int32?
    var compositionErrno: Int32?

    func hasSamePolicy(as other: Self) -> Bool {
        var snapshot = self
        snapshot.stateCount = other.stateCount
        return snapshot == other
    }

    static func lines(_ output: String) -> [String] {
        output.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    static func countStates(_ output: String) -> UInt64? {
        let rows = output.split(separator: "\n")
        let headers = rows.indices.filter { rows[$0].split(whereSeparator: \.isWhitespace).prefix(2) == ["State", "Table"] }
        guard headers.count == 1, let header = headers.first else { return nil }
        let entries = rows.dropFirst(header + 1).prefix { $0.first == " " || $0.first == "\t" }
            .map { $0.split(whereSeparator: \.isWhitespace) }
            .filter { $0.prefix(2) == ["current", "entries"] }
        guard entries.count == 1, let fields = entries.first, fields.count == 3,
              fields[2].utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return UInt64(fields[2])
    }

    static func parseInterfaces(_ output: String) -> [String: Bool]? {
        var result: [String: Bool] = [:]
        for line in lines(output) {
            let parts = line.split(whereSeparator: \.isWhitespace)
            guard let name = parts.first, name.utf8.allSatisfy(isNameByte),
                  parts.count == 1 || (parts.count == 2 && parts[1] == "(skip)"),
                  result.updateValue(parts.count == 2, forKey: String(name)) == nil else { return nil }
        }
        return result["lo0"] != nil ? result : nil
    }

    private static func isNameByte(_ byte: UInt8) -> Bool {
        (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) ||
            byte == 95 || byte == 46 || byte == 45
    }

    private var reservedNamespaceVisible: Bool {
        let owner = PFOwnership.anchor
        if (recursiveAnchors ?? []).contains(where: { $0 == owner || $0.hasPrefix(owner + "/") }) { return true }
        return ((rootRules ?? []) + (recursiveRules ?? [])).contains { line in
            [owner, "/" + owner].contains { line.contains("\"\($0)\"") || line.contains("\"\($0)/") } ||
                line.contains("label \"\(PFOwnership.rootHookLabel)\"")
        }
    }

    /// Native ENOENT is shared with unrelated failures. We accept it only for a
    /// separately read, recognized empty root composition and absent owned scope.
    private var independentlyEmptyComposition: Bool {
        guard let rootRules, let recursiveRules, let recursiveAnchors else { return false }
        let stockHooks = ["anchor \"com.apple/*\" all", "scrub-anchor \"com.apple/*\" all fragment reassemble"]
        guard Set(rootRules).count == rootRules.count, rootRules.allSatisfy(stockHooks.contains),
              recursiveAnchors == (rootRules.isEmpty ? [] : ["com.apple"]) else { return false }
        var flat: [String] = []
        var depth = 0
        for line in recursiveRules {
            if line == "}" {
                guard depth == 1 else { return false }
                depth = 0
            } else {
                guard depth == 0 else { return false }
                if line.hasSuffix(" {") { flat.append(String(line.dropLast(2))); depth = 1 }
                else { flat.append(line) }
            }
        }
        return depth == 0 && flat == rootRules
    }

    /// Require visible corroboration; ENOTSUP alone also means unsupported ABI.
    private var independentlyVisibleForeignPolicy: Bool {
        let filterRules = (rootRules ?? []) + (recursiveRules ?? [])
        let directPrefixes = ["pass ", "block ", "scrub ", "match "]
        if filterRules.contains(where: { line in directPrefixes.contains { line.hasPrefix($0) } }) { return true }
        for line in rootRules ?? [] where line.hasPrefix("anchor \"") || line.hasPrefix("scrub-anchor \"") {
            let parts = line.split(separator: "\"", omittingEmptySubsequences: false)
            guard parts.count >= 3 else { continue }
            var path = String(parts[1])
            if path.hasPrefix("/") { path.removeFirst() }
            if path.hasSuffix("/*") { path.removeLast(2) }
            if path.isEmpty || path == "*" || path.contains("..") { return true }
            if (recursiveAnchors ?? []).contains(where: { $0.hasPrefix(path + "/") }) { return true }
        }
        return false
    }

    private var ownedScopeEmpty: Bool {
        ownedRules == [] && ownedChildren == [] && ownedTranslation == [] && !reservedNamespaceVisible
    }

    var findings: [PFFreshPhysicalCaptureStatus] {
        var result: [PFFreshPhysicalCaptureStatus] = []
        if let stateCount, stateCount > 0 { result.append(.foregroundExistingStates) }
        if let nativePolicy {
            if !nativePolicy.foreignPolicyCompatible { result.append(.foreignPolicy) }
            if nativePolicy.nonLoopbackSkip { result.append(.nonLoopbackSkip) }
            if nativePolicy.ownedScopeOccupied { result.append(.unexpectedOwnedState) }
            return result
        }
        if (hookErrno == ENOENT || hookErrno == 0) && compositionErrno == ENOTSUP && independentlyVisibleForeignPolicy {
            result.append(.foreignPolicy)
        }
        if interfaces?.contains(where: { $0.key != "lo0" && $0.value }) == true { result.append(.nonLoopbackSkip) }
        if ownedRules?.isEmpty == false || ownedChildren?.isEmpty == false || ownedTranslation?.isEmpty == false ||
            reservedNamespaceVisible || hookErrno == 0 { result.append(.unexpectedOwnedState) }
        return result
    }

    var complete: Bool {
        if nativeReadFailed { return false }
        if nativePolicy != nil { return enabled != nil && stateCount != nil }
        guard enabled != nil, stateCount != nil, interfaces != nil,
              ownedRules != nil, ownedChildren != nil, ownedTranslation != nil,
              rootRules != nil, recursiveRules != nil, recursiveAnchors != nil,
              let hookErrno, let compositionErrno else { return false }
        switch (hookErrno, compositionErrno) {
        case (ENOENT, 0):
            // Affirmative native whole-struct classification, not an inferred
            // permission based on ENOENT or a third-party anchor's name.
            return ownedScopeEmpty
        case (ENOENT, ENOENT):
            return ownedScopeEmpty && independentlyEmptyComposition
        case (ENOENT, ENOTSUP):
            return ownedScopeEmpty && independentlyVisibleForeignPolicy
        case (0, 0):
            // The native hook exists: even a valid owned hook is not fresh.
            return reservedNamespaceVisible
        case (0, ENOTSUP):
            return reservedNamespaceVisible && independentlyVisibleForeignPolicy
        case (EEXIST, EEXIST):
            return reservedNamespaceVisible
        default:
            return false
        }
    }

    var incompleteChecks: [String] {
        if nativeReadFailed { return ["native-pf-readback"] }
        if nativePolicy != nil { return complete ? [] : ["native-status"] }
        var result: [String] = []
        if enabled == nil || stateCount == nil { result.append("status") }
        if interfaces == nil { result.append("interfaces") }
        if ownedRules == nil { result.append("owned-filter") }
        if ownedChildren == nil { result.append("owned-children") }
        if ownedTranslation == nil { result.append("owned-translation") }
        if rootRules == nil { result.append("root-filter") }
        if recursiveRules == nil { result.append("recursive-filter") }
        if recursiveAnchors == nil { result.append("recursive-anchors") }
        if hookErrno == nil { result.append("native-hook") }
        if compositionErrno == nil { result.append("native-composition") }
        if result.isEmpty && !complete { result.append("native-text-consistency") }
        return result
    }
}
