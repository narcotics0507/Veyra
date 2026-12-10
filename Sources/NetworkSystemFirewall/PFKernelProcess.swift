import Foundation
import CryptoKit
import Darwin

// The APSL-bearing native PF ABI implementation is a SEPARATE executable.
// This GPL module imports/links no native PF target, header, object or symbol.
internal enum PFBackendOperation: String, Sendable {
    case installRootHook = "install-root-hook"
    case validateRootHook = "validate-root-hook"
    case validateComposition = "validate-composition"
    case readFreshCapture = "read-fresh-capture"
    case validateInterfaceFiltering = "validate-interface-filtering"
    case removeRootHook = "remove-root-hook"
    case claimChildRules = "claim-child-rules"
    case pruneOwnedStates = "prune-owned-states"
    case pruneOwnedStatesForUnlock = "prune-owned-states-for-unlock"
    case validateOwnedStates = "validate-owned-states"
}

internal enum PFSystemExecutable: String, Sendable {
    case pfctl = "/sbin/pfctl"
    case kernelBackend = "/Library/PrivilegedHelperTools/org.networkclient.system/VeyraPFBackend"
}

internal enum PFInvocation: Sendable {
    case pfctl(PFCommand)
    case backend(PFBackendOperation)
    var executable: PFSystemExecutable { if case .pfctl = self { return .pfctl }; return .kernelBackend }
    var arguments: [String] {
        switch self { case .pfctl(let command): return command.arguments; case .backend(let op): return [op.rawValue] }
    }
    var standardInput: Data? { if case .pfctl(let command) = self { return command.standardInput }; return nil }
    var operation: String {
        switch self { case .pfctl(let command): return command.operation; case .backend(let op): return op.rawValue }
    }
}

internal enum PFExecutableIntegrity {
    private struct Pins: Decodable { let schemaVersion: Int; let backendSHA256: String; let pfctlSHA256: String }
    static func validate(_ executable: PFSystemExecutable) throws {
        try PFSystemAuthority.authorize()
        let manifest = try PFSystemAuthority.openProtectedFile(
            components: ["Library", "Application Support", "VeyraSystemLab", "backend-integrity.json"], maximumSize: 1024)
        defer { close(manifest) }
        let data = try PFSystemAuthority.readBounded(fd: manifest, maximumSize: 1024)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(object.keys) == ["schemaVersion", "backendSHA256", "pfctlSHA256"] else {
            throw PFError.authorityDenied("fixed executable integrity manifest has unexpected fields")
        }
        let pins = try JSONDecoder().decode(Pins.self, from: data)
        let expected = executable == .pfctl ? pins.pfctlSHA256 : pins.backendSHA256
        guard pins.schemaVersion == 1, expected.count == 64,
              expected.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw PFError.authorityDenied("fixed executable digest pin is malformed")
        }
        let components = executable.rawValue.split(separator: "/").map(String.init)
        let binary = try PFSystemAuthority.openProtectedFile(components: components, maximumSize: 32 * 1024 * 1024, fileMode: nil)
        defer { close(binary) }
        var info = stat()
        guard fstat(binary, &info) == 0, info.st_mode & 0o111 != 0 else {
            throw PFError.authorityDenied("fixed protected executable is not executable")
        }
        let bytes = try PFSystemAuthority.readBounded(fd: binary, maximumSize: 32 * 1024 * 1024)
        let actual = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        guard actual == expected else { throw PFError.authorityDenied("fixed executable digest differs from trusted installation pin") }
    }
}

internal struct PFNativeCaptureReadback: Decodable, Sendable {
    let schemaVersion: Int
    let errno: Int32
    let stateCount: UInt64
    let pfEnabled: Bool
    let nonLoopbackSkip: Bool
    let ownedScopeOccupied: Bool
    let foreignPolicyCompatible: Bool
    let policyDigest: String
}

internal enum PFKernelBackend {
    private struct Reply: Decodable { let schemaVersion: Int; let errno: Int32 }
    static func perform(_ operation: PFBackendOperation) async throws {
        let result = try await Task.detached(priority: .userInitiated) { try PFBoundedProcess.run(.backend(operation)) }.value
        guard !result.outputWasTruncated, result.standardOutput.utf8.count <= 65_536,
              result.standardError.utf8.count <= 65_536 else { throw PFError.outputLimitExceeded }
        let data = Data(result.standardOutput.utf8)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(object.keys) == ["schemaVersion", "errno"] else {
            throw PFError.transitionUnverified("fixed PF backend returned an unsupported limited-protocol reply")
        }
        let reply = try JSONDecoder().decode(Reply.self, from: data)
        guard reply.schemaVersion == 1, reply.errno >= 0 else {
            throw PFError.transitionUnverified("fixed PF backend protocol version/errno is unsupported")
        }
        guard result.exitStatus == (reply.errno == 0 ? 0 : 1) else {
            throw PFError.commandFailed(operation.rawValue, result.exitStatus, "backend exit status contradicts its typed errno reply")
        }
        if reply.errno == ENOENT { throw PFError.rootHookUnavailable(reply.errno) }
        guard reply.errno == 0 else {
            let diagnostic = result.standardError.isEmpty ? String(cString: strerror(reply.errno)) : result.standardError
            throw PFError.kernelOperationFailed(reply.errno, "\(operation.rawValue): \(String(diagnostic.prefix(1024)))")
        }
        guard result.exitStatus == 0 else { throw PFError.commandFailed(operation.rawValue, result.exitStatus, "backend exited unsuccessfully despite zero-errno reply") }
    }

    static func readFreshCapture() async throws -> PFNativeCaptureReadback {
        let result = try await Task.detached(priority: .userInitiated) {
            try PFBoundedProcess.run(.backend(.readFreshCapture))
        }.value
        guard !result.outputWasTruncated, result.standardOutput.utf8.count <= 1_024,
              result.standardError.utf8.count <= 1_024 else { throw PFError.outputLimitExceeded }
        guard result.exitStatus == 0 else {
            throw PFError.commandFailed("read-fresh-capture", result.exitStatus, result.standardError)
        }
        let data = Data(result.standardOutput.utf8)
        let keys: Set<String> = ["schemaVersion", "errno", "stateCount", "pfEnabled",
                                 "nonLoopbackSkip", "ownedScopeOccupied", "foreignPolicyCompatible", "policyDigest"]
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(object.keys) == keys else { throw PFError.transitionUnverified("unexpected native PF readback fields") }
        let reply = try JSONDecoder().decode(PFNativeCaptureReadback.self, from: data)
        guard reply.schemaVersion == 1, reply.errno == 0, reply.stateCount <= UInt64(UInt32.max),
              reply.policyDigest.utf8.count == 64,
              reply.policyDigest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw PFError.transitionUnverified("malformed native PF readback")
        }
        return reply
    }
}
