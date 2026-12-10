import Foundation
import Darwin
import Security
import NetworkPolicy

/// Fixed-size Authorization Services external form; never an arbitrary authorization blob.
/// The UI must obtain the dedicated right explicitly and retain its AuthorizationRef until the reply.
public struct SystemAdministratorAuthorization: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let bytes: Data
    public static let unlockRight = "com.veyra.network.unlock"
    public static let reconnectRight = "com.veyra.network.reconnect"
    public init(externalForm: AuthorizationExternalForm) {
        bytes = withUnsafeBytes(of: externalForm) { Data($0) }
    }
    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer(); let bytes = try container.decode(Data.self)
        guard bytes.count == MemoryLayout<AuthorizationExternalForm>.size else { throw SystemAccessError.administratorAuthorizationRequired }
        self.bytes = bytes
    }
    public func encode(to encoder: any Encoder) throws { var container = encoder.singleValueContainer(); try container.encode(bytes) }
    public var description: String { "SystemAdministratorAuthorization(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }

    public func consumeReconnectConsent() throws {
        try consume(Self.reconnectRight)
    }

    fileprivate func consume(_ right: String) throws {
        guard geteuid() == 0, bytes.count == MemoryLayout<AuthorizationExternalForm>.size else {
            throw SystemAccessError.administratorAuthorizationRequired
        }
        var form = AuthorizationExternalForm()
        withUnsafeMutableBytes(of: &form) { destination in bytes.withUnsafeBytes { destination.copyMemory(from: $0) } }
        var reference: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&form, &reference) == errAuthorizationSuccess, let reference else {
            throw SystemAccessError.administratorAuthorizationRequired
        }
        defer { AuthorizationFree(reference, [.destroyRights]) }
        let status = right.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer in
                var rights = AuthorizationRights(count: 1, items: pointer)
                return AuthorizationCopyRights(reference, &rights, nil, [], nil)
            }
        }
        guard status == errAuthorizationSuccess else { throw SystemAccessError.administratorAuthorizationRequired }
    }
}

public enum SystemOperationKind: String, Codable, Hashable, Sendable {
    case applyPolicy, restoreGeneration, disconnectKeepingProtection, unlockNetwork
}
public enum SystemAuthorizedOperation: Equatable, Sendable {
    case applyPolicy(SystemPolicySubmission)
    case restoreGeneration(UUID)
    case disconnectKeepingProtection
    case unlockNetwork
}

/// Minted only after nonce/epoch/kernel-peer/lease validation. Not Codable and no public initializer.
/// This is authorization to call the trusted handler, NOT permission to mutate the host: the injected
/// backend must additionally enforce its own guest-only execution capability before every mutation.
public struct AuthorizedSystemLeaseOperation: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let id: UUID
    public let requestID: UUID
    public let serviceInstanceID: UUID
    public let leaseID: UUID
    public let peer: AuthenticatedSystemPeer
    public let mode: SystemAccessMode
    public let profileID: UUID
    public let targetGenerationID: UUID
    public let protectionID: UUID?
    public let operation: SystemAuthorizedOperation
    let administratorGrant: SystemAdministratorUnlockGrant?
    public var description: String { "AuthorizedSystemLeaseOperation(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

enum SystemGenerationReadPurpose: Equatable, Sendable { case trafficSnapshot, verifyDefaultProxy }

/// One internal binding and admission path for both distinct read purposes. Never accepted from IPC.
struct SystemAuthorizedReadBinding: Equatable, Sendable {
    let purpose: SystemGenerationReadPurpose
    let requestID: UUID
    let serviceInstanceID: UUID
    let leaseID: UUID
    let peer: AuthenticatedSystemPeer
    let mode: SystemAccessMode
    let profileID: UUID
    let generationID: UUID
    let generationDigest: Data
    let protectionID: UUID
    let journalSequence: UInt64
}

/// Read-only authority minted by the coordinator after epoch/nonce/kernel-peer/current-lease checks.
/// Not Codable and no public initializer. It authorizes one active-generation sample only, never a
/// mutation, arbitrary controller request, capture-health claim, or reuse after a management change.
public struct AuthorizedSystemTrafficRead: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let binding: SystemAuthorizedReadBinding
    init(binding: SystemAuthorizedReadBinding) throws {
        guard binding.purpose == .trafficSnapshot else { throw SystemAccessError.invalidMessage }
        self.binding = binding
    }
    public var requestID: UUID { binding.requestID }
    public var serviceInstanceID: UUID { binding.serviceInstanceID }
    public var leaseID: UUID { binding.leaseID }
    public var peer: AuthenticatedSystemPeer { binding.peer }
    public var mode: SystemAccessMode { binding.mode }
    public var profileID: UUID { binding.profileID }
    public var generationID: UUID { binding.generationID }
    public var generationDigest: Data { binding.generationDigest }
    public var protectionID: UUID { binding.protectionID }
    public var description: String { "AuthorizedSystemTrafficRead(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// Distinct read-with-network purpose: only the backend's ACTUAL applied default proxy and its fixed
/// HTTPS Google204 target. Not capture authority, a traffic read, a node selector, or an arbitrary URL.
/// Not Codable; only the coordinator may supply it after the shared current-generation admission.
public struct AuthorizedSystemProxyProbe: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let binding: SystemAuthorizedReadBinding
    init(binding: SystemAuthorizedReadBinding) throws {
        guard binding.purpose == .verifyDefaultProxy else { throw SystemAccessError.invalidMessage }
        self.binding = binding
    }
    public var requestID: UUID { binding.requestID }
    public var serviceInstanceID: UUID { binding.serviceInstanceID }
    public var leaseID: UUID { binding.leaseID }
    public var peer: AuthenticatedSystemPeer { binding.peer }
    public var mode: SystemAccessMode { binding.mode }
    public var profileID: UUID { binding.profileID }
    public var generationID: UUID { binding.generationID }
    public var generationDigest: Data { binding.generationDigest }
    public var protectionID: UUID { binding.protectionID }
    public var description: String { "AuthorizedSystemProxyProbe(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

public struct SystemUnlockAuthorizationContext: Sendable {
    public let operationID: UUID
    public let requestID: UUID
    public let serviceInstanceID: UUID
    public let leaseID: UUID
    public let peer: AuthenticatedSystemPeer
    public let protectionID: UUID?
}

/// Opaque, operation/peer/epoch/protection-bound authority. External implementations can delegate to
/// AuthorizationServicesSystemUnlockAuthorizer, but cannot manufacture a successful grant themselves.
public struct SystemAdministratorUnlockGrant: Sendable {
    let id: UUID
    let operationID: UUID
    let serviceInstanceID: UUID
    let leaseID: UUID
    let peerAuditDigest: Data
    let protectionID: UUID?
    let expiresAtNanoseconds: UInt64
    func matches(_ operation: AuthorizedSystemLeaseOperation) -> Bool {
        operationID == operation.id && serviceInstanceID == operation.serviceInstanceID && leaseID == operation.leaseID &&
        peerAuditDigest == operation.peer.auditTokenDigest && protectionID == operation.protectionID &&
        DispatchTime.now().uptimeNanoseconds < expiresAtNanoseconds
    }
}
public protocol SystemExplicitUnlockAuthorizer: Sendable {
    func authorize(_ context: SystemUnlockAuthorizationContext, authorization: SystemAdministratorAuthorization?) async throws -> SystemAdministratorUnlockGrant
}
public struct RejectingSystemUnlockAuthorizer: SystemExplicitUnlockAuthorizer {
    public init() {}
    public func authorize(_ context: SystemUnlockAuthorizationContext, authorization: SystemAdministratorAuthorization?) async throws -> SystemAdministratorUnlockGrant {
        throw SystemAccessError.administratorAuthorizationRequired
    }
}

/// Installer must register unlockRight with authenticate-admin, shared=false, and a suitably short
/// timeout. The UI requests that SPECIFIC right with user interaction before exporting its form.
/// Service validation uses NO interaction/extend/preauthorize flags: it never authenticates as root on
/// the client's behalf, prompts implicitly, or treats mere registration/signature as unlock permission.
public struct AuthorizationServicesSystemUnlockAuthorizer: SystemExplicitUnlockAuthorizer {
    public init() {}
    public func authorize(_ context: SystemUnlockAuthorizationContext, authorization: SystemAdministratorAuthorization?) async throws -> SystemAdministratorUnlockGrant {
        guard let authorization else { throw SystemAccessError.administratorAuthorizationRequired }
        try authorization.consume(SystemAdministratorAuthorization.unlockRight)
        return SystemAdministratorUnlockGrant(id: UUID(), operationID: context.operationID, serviceInstanceID: context.serviceInstanceID,
            leaseID: context.leaseID, peerAuditDigest: context.peer.auditTokenDigest, protectionID: context.protectionID,
            expiresAtNanoseconds: DispatchTime.now().uptimeNanoseconds + 60_000_000_000)
    }
}

/// Successful generation receipts can be constructed only by a trusted ROOT handler after it has
/// verified its guarded apply/restore pipeline and durably created the matching root-owned plan.
public struct SystemAppliedGenerationReceipt: Sendable {
    public let operationID: UUID
    public let generationID: UUID
    public let generationDigest: Data
    public let captureEvidence: SystemCaptureEvidence?
    public static func verified(for operation: AuthorizedSystemLeaseOperation, storedGeneration: StoredSystemGeneration,
                                captureEvidence: SystemCaptureEvidence? = nil) throws -> SystemAppliedGenerationReceipt {
        guard geteuid() == 0, storedGeneration.id == operation.targetGenerationID, storedGeneration.digest.count == 32 else { throw SystemAccessError.invalidOperationProof }
        switch operation.operation {
        case .applyPolicy, .restoreGeneration: break
        default: throw SystemAccessError.invalidOperationProof
        }
        if operation.mode == .tun {
            guard let captureEvidence, captureEvidence.matches(operation, digest: storedGeneration.digest) else { throw SystemAccessError.invalidOperationProof }
        }
        return SystemAppliedGenerationReceipt(operationID: operation.id, generationID: storedGeneration.id,
            generationDigest: storedGeneration.digest, captureEvidence: captureEvidence)
    }
}

/// Only RootOwnedSystemStore.recordVerifiedRestoration can mint this proof, after a durable root record.
/// Never Codable, never accepted from IPC, and never a client-provided 'restored' boolean.
public struct SystemNetworkRestorationProof: Sendable {
    let operationID: UUID
    let protectionID: UUID?
    let administratorGrantID: UUID
    let storeAuthorityID: UUID
    let recordDigest: Data
}
public enum SystemOperationResult: Sendable {
    case applied(SystemAppliedGenerationReceipt)
    case restored(SystemAppliedGenerationReceipt)
    case disconnectedKeepingProtection
    case networkUnlocked(SystemNetworkRestorationProof)
}
public protocol SystemOperationHandler: Sendable {
    var supportedOperations: Set<SystemOperationKind> { get }
    /// Runs after peer/nonce/lease checks, before writing armed intent. May read
    /// compatibility and rendezvous with an already-installed watchdog, but may
    /// not start engines, change routes/PF/DNS, or mint capture evidence.
    func preflightCapture(replacingActiveGeneration: Bool, reconnectConsent: SystemAdministratorAuthorization?) async throws
    func perform(_ operation: AuthorizedSystemLeaseOperation) async throws -> SystemOperationResult
    /// Re-read actual guarded backend health. Returning a cached receipt without checking is forbidden.
    func currentCaptureEvidence() async -> SystemCaptureEvidence?
    /// Read only the bound generation's service-processed counters/flows. Must not mutate the backend
    /// or use a caller-selected controller/method/URL/path. Unsupported backends reject by default.
    func trafficSnapshot(for read: AuthorizedSystemTrafficRead) async throws -> SystemTrafficSnapshot
    /// Probe only the bound generation's actual applied default proxy against the fixed Google204
    /// target. Reject non-proxy defaults; never accept an arbitrary node, URL, path, or method.
    func verifyDefaultProxy(for probe: AuthorizedSystemProxyProbe) async throws -> SystemProxyProbeReceipt
}
public extension SystemOperationHandler {
    func preflightCapture(replacingActiveGeneration: Bool, reconnectConsent: SystemAdministratorAuthorization?) async throws {
        guard reconnectConsent == nil else { throw SystemAccessError.administratorAuthorizationRequired }
    }
    func currentCaptureEvidence() async -> SystemCaptureEvidence? { nil }
    func trafficSnapshot(for read: AuthorizedSystemTrafficRead) async throws -> SystemTrafficSnapshot {
        throw SystemAccessError.unsupportedOperation
    }
    func verifyDefaultProxy(for probe: AuthorizedSystemProxyProbe) async throws -> SystemProxyProbeReceipt {
        throw SystemAccessError.unsupportedOperation
    }
}
public struct RejectingSystemOperationHandler: SystemOperationHandler {
    public init() {}
    public var supportedOperations: Set<SystemOperationKind> { [] }
    public func perform(_ operation: AuthorizedSystemLeaseOperation) async throws -> SystemOperationResult { throw SystemAccessError.unsupportedOperation }
}

/// Root/operator-only offline recovery challenge. No wire command can obtain or submit it.
public struct SystemAdministrativeRecoveryContext: Sendable {
    public let id: UUID
    public let serviceInstanceID: UUID
    public let protectionID: UUID?
    public let generationID: UUID?
    public let journalSequence: UInt64
    let storeAuthorityID: UUID
    let rootPID: Int32
}
public struct SystemAdministrativeRecoveryProof: Sendable {
    let context: SystemAdministrativeRecoveryContext
    let recordDigest: Data
}
struct SystemRestorationRecord: Codable {
    let operationID: UUID
    let serviceInstanceID: UUID
    let leaseID: UUID?
    let administratorGrantID: UUID?
    let protectionID: UUID?
    let generationID: UUID?
    let journalSequence: UInt64?
    let rootPID: Int32
    let baselineDigest: Data
    let observedDigest: Data
}
