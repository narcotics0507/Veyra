import Foundation
import CryptoKit
import Darwin

// Independently implemented policy renderer. Architectural references (no upstream
// implementation copied): Mullvad talpid-core firewall/macos.rs at
// 4a6cc05840d493a82fd24ee3cb02808f7064bf27 and pfctl-rs 0.7.0 at
// 273e96bec0f5b983f16cfd43b6512f4c97a3f848. Unlike their historical root-UID
// exception, this policy permits only an explicitly dedicated NON-root engine UID.
public enum PFOwnership {
    public static let anchor = "com.veyra.networkclient"
    public static let rootHookLabel = "veyra-owned-root-v1"
    public static let authorityMarkerPath = "/Library/Application Support/VeyraSystemLab/guest-authority.json"
    public static let authorityLabID = "VeyraLab-34qbp4i8"
    public static let engineAccountName = "_veyra_engine"
}

public enum PFError: Error, Equatable, Sendable, CustomStringConvertible {
    case invalidPolicy(String)
    case authorityDenied(String)
    case commandFailed(String, Int32, String)
    case outputLimitExceeded
    case processTimedOut
    case unsafeSystemPolicy(String)
    case ownershipConflict(String)
    case journalFailure(String)
    case transitionUnverified(String)
    case rootHookUnavailable(Int32)
    case kernelOperationFailed(Int32, String)

    public var description: String {
        switch self {
        case .invalidPolicy(let s): return "Invalid PF policy: \(s)"
        case .authorityDenied(let s): return "PF authority denied: \(s)"
        case .commandFailed(let op, let code, let detail): return "PF \(op) failed (\(code)): \(detail)"
        case .outputLimitExceeded: return "PF output exceeded the bounded capture limit; result is unverified"
        case .processTimedOut: return "PF command timed out; its effect must be reconciled from the ownership journal"
        case .unsafeSystemPolicy(let s): return "PF preflight refused: \(s)"
        case .ownershipConflict(let s): return "PF ownership conflict: \(s)"
        case .journalFailure(let s): return "PF journal failure: \(s)"
        case .transitionUnverified(let s): return "PF transition NOT verified: \(s)"
        case .rootHookUnavailable(let code): return "Safe additive PF root hook unavailable (errno \(code))"
        case .kernelOperationFailed(let code, let detail): return "PF kernel operation refused (errno \(code)): \(detail)"
        }
    }
}

public struct PFEngineUID: Hashable, Sendable, Codable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) throws {
        // A reserved local daemon range, never a desktop UID or a root bypass.
        // Live validation ALSO checks the fixed account/group identity, primary
        // gid, non-login shell and empty home; a number is not dedication proof.
        guard (200...499).contains(rawValue) else {
            throw PFError.invalidPolicy("engine UID must be the reserved _veyra_engine principal in 200...499")
        }
        self.rawValue = rawValue
    }
    public init(from decoder: any Decoder) throws {
        try self.init(rawValue: decoder.singleValueContainer().decode(UInt32.self))
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer(); try c.encode(rawValue)
    }
}

public struct PFInterface: Hashable, Sendable, Codable {
    public let rawValue: String
    public init(rawValue: String) throws {
        guard rawValue.hasPrefix("utun"), let number = UInt16(rawValue.dropFirst(4)),
              rawValue == "utun\(number)" else {
            throw PFError.invalidPolicy("only a canonical Darwin utun interface is accepted")
        }
        self.rawValue = rawValue
    }
    public init(from decoder: any Decoder) throws {
        try self.init(rawValue: decoder.singleValueContainer().decode(String.self))
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer(); try c.encode(rawValue)
    }
}

/// A capability for a trusted dedicated engine principal, NOT an all-root bypass.
/// The engine is intentionally allowed DIRECT TCP/UDP, including its own DNS.
/// Ordinary applications get loopback and, only when supplied, the owned tunnel.
/// Narrow typed physical-interface DHCP/NDP maintenance is optional and retained
/// on disconnect. LAN/captive portal/general root traffic is never exempted.
public struct PFPolicy: Equatable, Sendable, Codable {
    public let engineUID: PFEngineUID?
    public let tunnelInterface: PFInterface?
    public let maintenance: PFNetworkMaintenance?

    public init(engineUID: PFEngineUID, tunnelInterface: PFInterface? = nil, maintenance: PFNetworkMaintenance? = nil) {
        self.engineUID = engineUID; self.tunnelInterface = tunnelInterface; self.maintenance = maintenance
    }
    private init(maintenance: PFNetworkMaintenance? = nil) {
        engineUID = nil; tunnelInterface = nil; self.maintenance = maintenance
    }
    public static let locked = PFPolicy()
    public static func retainedLock(maintenance: PFNetworkMaintenance?) -> PFPolicy { PFPolicy(maintenance: maintenance) }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        engineUID = try c.decodeIfPresent(PFEngineUID.self, forKey: .engineUID)
        tunnelInterface = try c.decodeIfPresent(PFInterface.self, forKey: .tunnelInterface)
        maintenance = try c.decodeIfPresent(PFNetworkMaintenance.self, forKey: .maintenance)
        guard engineUID != nil || tunnelInterface == nil else {
            throw PFError.invalidPolicy("a tunnel cannot be authorized without a dedicated engine")
        }
    }
    private enum CodingKeys: String, CodingKey { case engineUID, tunnelInterface, maintenance }
}

/// No public initializer: arbitrary pf.conf text can never enter the live executor.
public struct PFRenderedPolicy: Sendable, Equatable {
    public let text: String
    public let ownershipID: UUID
    public let policy: PFPolicy
    public var sha256: String { PFDigest.text(text) }
    internal let expectedRules: [PFExpectedRule]

    /// Checks printed rule semantics, not whether rules are installed or enforce traffic.
    public func verifyPrintedRules(_ output: String) throws -> String {
        guard output.utf8.count <= 65_536 else { throw PFError.transitionUnverified("printed rules exceed the readback bound") }
        return try PFReadback.verify(output, rendered: self)
    }
}

internal struct PFExpectedRule: Sendable, Equatable {
    let kind: Kind
    let label: String
    enum Kind: Sendable, Equatable { case loopback, maintenance(PFMaintenanceRule), engineTCP(UInt32), engineUDP(UInt32), tunnel(String), block }
}

public enum PFPolicyRenderer {
    public static func render(policy: PFPolicy, ownershipID: UUID) -> PFRenderedPolicy {
        let prefix = "veyra:\(ownershipID.uuidString.lowercased())"
        var expected: [PFExpectedRule] = []
        var lines: [String] = []
        func add(_ kind: PFExpectedRule.Kind, _ suffix: String, _ rule: String) {
            let label = "\(prefix):\(suffix)"
            expected.append(PFExpectedRule(kind: kind, label: label))
            lines.append("\(rule) label \"\(label)\"")
        }
        add(.loopback, "lo", "pass quick on lo0 all no state")
        for rule in policy.maintenance?.rules ?? [] { add(.maintenance(rule), rule.suffix, rule.text) }
        if let uid = policy.engineUID?.rawValue {
            add(.engineTCP(uid), "tcp", "pass out quick proto tcp from any to any user = \(uid) flags S/SA keep state (if-bound)")
            add(.engineUDP(uid), "udp", "pass out quick proto udp from any to any user = \(uid) keep state (if-bound)")
        }
        if let tunnel = policy.tunnelInterface?.rawValue {
            // Stateless tunnel passes cannot outlive removal of the tunnel rule.
            add(.tunnel(tunnel), "tun", "pass quick on \(tunnel) all no state")
        }
        add(.block, "deny", "block drop quick all")
        return PFRenderedPolicy(text: lines.joined(separator: "\n") + "\n", ownershipID: ownershipID,
                                policy: policy, expectedRules: expected)
    }
}

internal struct PFSystemAccount {
    let uid: UInt32
    let gid: UInt32
    let name: String
    let home: String
    let shell: String

    static func lookup(uid: UInt32) throws -> PFSystemAccount {
        var entry = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: 16_384)
        return try buffer.withUnsafeMutableBufferPointer { storage in
            guard getpwuid_r(uid_t(uid), &entry, storage.baseAddress, storage.count, &result) == 0,
                  result != nil, let name = entry.pw_name, let home = entry.pw_dir, let shell = entry.pw_shell else {
                throw PFError.authorityDenied("dedicated engine account cannot be resolved within the fixed bound")
            }
            return PFSystemAccount(uid: entry.pw_uid, gid: entry.pw_gid, name: String(cString: name),
                                   home: String(cString: home), shell: String(cString: shell))
        }
    }

    static func validateDedicated(uid: PFEngineUID) throws {
        let account = try lookup(uid: uid.rawValue)
        guard account.name == PFOwnership.engineAccountName, account.uid == uid.rawValue,
              account.gid == uid.rawValue, account.home == "/var/empty",
              ["/usr/bin/false", "/sbin/nologin"].contains(account.shell) else {
            throw PFError.authorityDenied("UID must identify fixed _veyra_engine user/group with matching reserved uid/gid, /var/empty and a non-login shell")
        }
        var entry = group()
        var result: UnsafeMutablePointer<group>?
        var buffer = [CChar](repeating: 0, count: 16_384)
        try buffer.withUnsafeMutableBufferPointer { storage in
            guard getgrgid_r(gid_t(account.gid), &entry, storage.baseAddress, storage.count, &result) == 0,
                  result != nil, let name = entry.gr_name,
                  String(cString: name) == PFOwnership.engineAccountName else {
                throw PFError.authorityDenied("dedicated engine primary group does not have the fixed identity")
            }
        }
        var groups = [Int32](repeating: 0, count: 32)
        var count: Int32 = Int32(groups.count)
        let status = account.name.withCString { getgrouplist($0, Int32(account.gid), &groups, &count) }
        let memberships = Set(groups.prefix(max(0, Int(count))))
        guard status >= 0, count > 0, count <= groups.count,
              memberships.contains(Int32(account.gid)), !memberships.contains(0), !memberships.contains(80) else {
            throw PFError.authorityDenied("engine account has unresolved or privileged directory-service membership")
        }
        // Directory Services adds implicit groups such as everyone/localaccounts.
        // They are not the process group vector: the native launcher sets only
        // the dedicated primary GID and verifies POSIX kernel getgroups after drop.
    }
}

internal enum PFDigest {
    static func text(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    static func normalizedRules(_ text: String) -> String {
        text.split(whereSeparator: \.isNewline).map {
            $0.split(whereSeparator: \.isWhitespace).joined(separator: " ")
        }.filter { !$0.isEmpty }.joined(separator: "\n")
    }
}

/// Strict, deliberately finite pfctl readback grammar. An unknown OS printer
/// variation is a verification failure, never a reason to assume enforcement.
internal enum PFReadback {
    static func verify(_ output: String, rendered: PFRenderedPolicy) throws -> String {
        let lines = PFDigest.normalizedRules(output).split(separator: "\n").map(String.init)
        guard lines.count == rendered.expectedRules.count else {
            throw PFError.transitionUnverified("owned anchor rule count differs from the typed policy")
        }
        for (line, rule) in zip(lines, rendered.expectedRules) {
            let label = " label \"\(rule.label)\""
            guard line.hasSuffix(label) else {
                throw PFError.transitionUnverified("owned anchor label/order mismatch")
            }
            let body = String(line.dropLast(label.count))
            var accepted: Set<String> = []
            switch rule.kind {
            case .loopback: accepted = ["pass quick on lo0 all no state"]
            case .maintenance(let rule): accepted = rule.readbackBodies
            case .tunnel(let name): accepted = ["pass quick on \(name) all no state"]
            case .block: accepted = ["block drop quick all", "block drop quick all no state"]
            case .engineTCP(let uid), .engineUDP(let uid):
                let tcp = { if case .engineTCP = rule.kind { return true }; return false }()
                let proto = tcp ? "tcp" : "udp"
                let flags = tcp ? " flags S/SA" : ""
                // The live principal validator already proves this exact name
                // maps to this UID. Do not consult host account databases during
                // pure/injected readback checks or accept arbitrary account names.
                let identities = [String(uid), PFOwnership.engineAccountName]
                for identity in identities {
                    // macOS pfctl normalizes an unconstrained pair of addresses to `all`.
                    for addresses in ["all", "from any to any"] {
                        accepted.insert("pass out quick proto \(proto) \(addresses) user = \(identity)\(flags) keep state (if-bound)")
                    }
                }
            }
            guard accepted.contains(body) else {
                throw PFError.transitionUnverified("owned anchor rule semantics differ or pfctl format is unsupported")
            }
        }
        return PFDigest.text(PFDigest.normalizedRules(output))
    }

    static func assertNoUnsafeSkip(_ output: String) throws {
        let lines = output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard !lines.isEmpty else { throw PFError.unsafeSystemPolicy("PF interface listing is empty") }
        for line in lines {
            // -s Interfaces -v prints one interface name, optionally '(skip)'.
            let parts = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard let name = parts.first, name.utf8.allSatisfy({
                (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 95 || $0 == 46 || $0 == 45
            }), parts.count == 1 || (parts.count == 2 && parts[1] == "(skip)") else {
                throw PFError.unsafeSystemPolicy("unsupported PF interface/skip listing")
            }
            if parts.count == 2 && name != "lo0" {
                throw PFError.unsafeSystemPolicy("set skip bypasses filtering on non-loopback interface \(name)")
            }
        }
    }

    static func enabled(_ output: String) throws -> Bool {
        let matches = output.split(whereSeparator: \.isNewline).filter { $0.hasPrefix("Status:") }
        guard matches.count == 1, let line = matches.first else {
            throw PFError.transitionUnverified("PF status could not be parsed")
        }
        let fields = line.split(whereSeparator: \.isWhitespace)
        if fields.count >= 2, fields[1] == "Enabled" { return true }
        if fields.count >= 2, fields[1] == "Disabled" { return false }
        throw PFError.transitionUnverified("unknown PF status")
    }

    static func enableReferences(_ output: String) throws -> Set<UInt64> {
        let row = try NSRegularExpression(pattern: #"^([0-9]+) +(.+?) +([0-9]+) +([0-9]+) days ([0-9]{2}:[0-9]{2}:[0-9]{2})$"#)
        var tokens = Set<UInt64>()
        var recognized = false
        for raw in output.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            let normalized = line.split(whereSeparator: \.isWhitespace).joined(separator: " ")
            if ["TOKENS:", "PID Process Name TOKEN TIMESTAMP", "No pf_enabled references", "No pf starter references held"].contains(normalized) {
                recognized = true; continue
            }
            guard let match = row.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
                  let tokenRange = Range(match.range(at: 3), in: line),
                  let value = UInt64(line[tokenRange]), value != 0, tokens.insert(value).inserted,
                  tokens.count <= 512 else {
                throw PFError.transitionUnverified("PF enable-reference table is missing, duplicated or has an unsupported format")
            }
            recognized = true
        }
        guard recognized else { throw PFError.transitionUnverified("PF reference table has no recognized response") }
        return tokens
    }

    static func assertEnableReference(_ token: PFEnableToken, output: String) throws {
        guard try enableReferences(output).contains(token.rawValue) else {
            throw PFError.ownershipConflict("our recorded PF enable reference is not active")
        }
    }

    static func enableToken(_ output: String) throws -> PFEnableToken {
        let lines = output.split(whereSeparator: \.isNewline)
        let tokens = lines.compactMap { line -> UInt64? in
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2, parts[0] == "Token", let token = UInt64(parts[1]), token != 0 else { return nil }
            return token
        }
        guard tokens.count == 1 else {
            throw PFError.transitionUnverified("PF enable succeeded without one unambiguous reference token; manual reconciliation required")
        }
        return PFEnableToken(rawValue: tokens[0])
    }
}
