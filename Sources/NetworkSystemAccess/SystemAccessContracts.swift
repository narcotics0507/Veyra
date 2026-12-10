import Foundation
import CryptoKit
import NetworkPolicy

/// Errors deliberately carry neither client input nor filesystem paths, credentials, or OS error text.
public enum SystemAccessError: String, Error, Codable, Sendable {
    case invalidMessage, messageTooLarge, unsupportedVersion, deadlineExceeded, connectionClosed
    case peerUnavailable, peerRejected, signatureRejected, invalidRegistration
    case rootRequired, unsafeFilesystem, filesystemFailure, machineBusy, journalCorrupt, recoveryRequired
    case staleServiceInstance, staleRequest, replayedRequest, replayCapacityExceeded
    case leaseBusy, leaseUnavailable, leaseOwnerMismatch, generationUnavailable, protectionConflict
    case unsupportedOperation, operationBusy, operationFailed, invalidOperationProof, administratorAuthorizationRequired
    case physicalPFActiveStates, physicalPFForeignPolicy, physicalPFUnsafeSkip, physicalPFUnexpectedOwnership
    case physicalPFUnverified, physicalTrialNotGranted
    case proxyListenerUnavailable

    public var isPhysicalCaptureAdmissionRefusal: Bool {
        switch self {
        case .physicalPFActiveStates, .physicalPFForeignPolicy, .physicalPFUnsafeSkip, .physicalPFUnexpectedOwnership,
             .physicalPFUnverified, .physicalTrialNotGranted: true
        default: false
        }
    }

    public var isCaptureAdmissionRefusal: Bool {
        self == .proxyListenerUnavailable || isPhysicalCaptureAdmissionRefusal
    }
}

public enum SystemAccessLimits {
    public static let protocolVersion = 1
    public static let maximumFrameBytes = 262_144 // Bounded 128-connection traffic responses; never unbounded.
    public static let maximumJSONDepth = 12
    public static let maximumJournalBytes = 262_144
    public static let maximumPlanBytes = 4_096
    public static let maximumLeaseSeconds: UInt16 = 60
    public static let maximumRequestAgeMilliseconds: Int64 = 30_000
    public static let maximumFutureSkewMilliseconds: Int64 = 5_000
    public static let maximumReplayEntries = 1_024
}

/// Fixed-size random value. Neither a caller-chosen path nor an unbounded bearer string.
public struct SystemAccessNonce: Codable, Equatable, Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let bytes: Data
    public init() {
        var generator = SystemRandomNumberGenerator()
        bytes = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }
    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let value = try container.decode(Data.self)
        guard value.count == 32 else { throw SystemAccessError.invalidMessage }
        bytes = value
    }
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(bytes)
    }
    public var description: String { "SystemAccessNonce(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

public enum SystemAccessMode: String, Codable, Sendable { case systemProxy, tun }

public struct SystemLeaseAcquisition: Codable, Equatable, Sendable {
    public let profileID: UUID
    public let generationID: UUID
    public let mode: SystemAccessMode
    public let durationSeconds: UInt16
    public init(profileID: UUID, generationID: UUID, mode: SystemAccessMode, durationSeconds: UInt16 = 30) throws {
        guard (1...SystemAccessLimits.maximumLeaseSeconds).contains(durationSeconds) else { throw SystemAccessError.invalidMessage }
        self.profileID = profileID; self.generationID = generationID; self.mode = mode; self.durationSeconds = durationSeconds
    }
    func validate() throws {
        guard (1...SystemAccessLimits.maximumLeaseSeconds).contains(durationSeconds) else { throw SystemAccessError.invalidMessage }
    }
}

/// Acquires management rights only. No staged generation, process, or network change is implied.
public struct SystemManagementLeaseAcquisition: Codable, Equatable, Sendable {
    public let mode: SystemAccessMode
    public let durationSeconds: UInt16
    public init(mode: SystemAccessMode = .tun, durationSeconds: UInt16 = 30) throws {
        self.mode = mode; self.durationSeconds = durationSeconds; try validate()
    }
    func validate() throws {
        guard (1...SystemAccessLimits.maximumLeaseSeconds).contains(durationSeconds) else { throw SystemAccessError.invalidMessage }
    }
}

/// The management capability is also bound to the authenticated kernel audit identity, not just this secret.
public struct SystemLeaseCredential: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let leaseID: UUID
    public let secret: SystemAccessNonce
    public init(leaseID: UUID, secret: SystemAccessNonce) { self.leaseID = leaseID; self.secret = secret }
    public var description: String { "SystemLeaseCredential(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// No generic method name, shell command, controller URL, path, or YAML is accepted.
public enum SystemAccessCommand: Codable, Equatable, Sendable {
    case status
    case acquire(SystemLeaseAcquisition)
    case acquireManagement(SystemManagementLeaseAcquisition)
    case adoptProtection(protectionID: UUID, durationSeconds: UInt16)
    case heartbeat(SystemLeaseCredential)
    case trafficSnapshot(lease: SystemLeaseCredential)
    case verifyDefaultProxy(lease: SystemLeaseCredential)
    case applyPolicy(lease: SystemLeaseCredential, submission: SystemPolicySubmission)
    case restoreGeneration(lease: SystemLeaseCredential, generationID: UUID)
    case disconnectKeepingProtection(SystemLeaseCredential)
    case unlockNetwork(lease: SystemLeaseCredential)
}

public struct SystemAccessRequest: Codable, Equatable, Sendable {
    public let protocolVersion: Int
    public let id: UUID
    public let serviceInstanceID: UUID?
    public let nonce: SystemAccessNonce
    public let issuedAtMilliseconds: Int64
    public let command: SystemAccessCommand
    public let administratorAuthorization: SystemAdministratorAuthorization?
    public init(id: UUID = UUID(), serviceInstanceID: UUID? = nil, nonce: SystemAccessNonce = SystemAccessNonce(),
                issuedAtMilliseconds: Int64 = Int64(Date().timeIntervalSince1970 * 1_000), command: SystemAccessCommand,
                administratorAuthorization: SystemAdministratorAuthorization? = nil) {
        self.protocolVersion = SystemAccessLimits.protocolVersion; self.id = id; self.serviceInstanceID = serviceInstanceID
        self.nonce = nonce; self.issuedAtMilliseconds = issuedAtMilliseconds; self.command = command
        self.administratorAuthorization = administratorAuthorization
    }
    func validate() throws {
        guard protocolVersion == SystemAccessLimits.protocolVersion else { throw SystemAccessError.unsupportedVersion }
        switch command {
        case .acquire(let acquisition): try acquisition.validate()
        case .acquireManagement(let acquisition): try acquisition.validate()
        case .adoptProtection(_, let duration):
            guard (1...SystemAccessLimits.maximumLeaseSeconds).contains(duration) else { throw SystemAccessError.invalidMessage }
        case .applyPolicy(_, let submission):
            do { try submission.validate() } catch { throw SystemAccessError.invalidMessage }
        default: break
        }
        if administratorAuthorization != nil {
            switch command {
            case .applyPolicy, .unlockNetwork: break
            default: throw SystemAccessError.invalidMessage
            }
        }
    }
}

public enum SystemLeasePhase: String, Codable, Sendable {
    case idle, reserved, protectedWithoutManager, recoveryRequired
}

/// Intent, not a claim that packet filtering exists or was verified. There is deliberately no wire/API clear operation.
public enum SystemProtectionIntent: Codable, Equatable, Sendable {
    case unarmed
    case armed(protectionID: UUID, generationID: UUID)
}

public struct SystemAccessStatus: Codable, Equatable, Sendable {
    public let serviceInstanceID: UUID
    public let phase: SystemLeasePhase
    public let leaseID: UUID?
    public let generationID: UUID?
    public let leaseExpiresAtMilliseconds: Int64?
    public let protection: SystemProtectionIntent
    /// True only following a bound ROOT-handler receipt checked against a durable root-owned generation.
    public let dataPlaneAvailable: Bool
    public let operationInProgress: SystemOperationKind?
    public let captureEvidence: SystemCaptureEvidence?
    public let captureHealth: SystemCaptureHealth
    public let supportedOperations: [SystemOperationKind]
    init(instance: UUID, phase: SystemLeasePhase, lease: PersistedSystemLease?, protection: SystemProtectionIntent,
         activeGenerationID: UUID?, pendingOperation: PersistedSystemOperation?, captureEvidence: SystemCaptureEvidence?, supportedOperations: Set<SystemOperationKind>) {
        serviceInstanceID = instance; self.phase = phase; leaseID = lease?.id; generationID = activeGenerationID ?? lease?.generationID
        leaseExpiresAtMilliseconds = lease?.expiresAtMilliseconds; self.protection = protection
        self.captureEvidence = pendingOperation == nil && phase != .recoveryRequired && captureEvidence?.fresh() == true ? captureEvidence : nil
        dataPlaneAvailable = self.captureEvidence != nil
        captureHealth = dataPlaneAvailable ? .verified : (activeGenerationID == nil ? .unavailable : .unverified)
        self.supportedOperations = supportedOperations.sorted { $0.rawValue < $1.rawValue }
        operationInProgress = pendingOperation?.kind
    }
}

public struct SystemAccessResponse: Codable, Equatable, Sendable {
    public let protocolVersion: Int
    public let id: UUID
    public let status: SystemAccessStatus
    public let credential: SystemLeaseCredential?
    public let error: SystemAccessError?
    public let appliedReceipt: SystemCaptureEvidence?
    public let trafficSnapshot: SystemTrafficSnapshot?
    public let proxyProbeReceipt: SystemProxyProbeReceipt?
    init(id: UUID, status: SystemAccessStatus, credential: SystemLeaseCredential? = nil, error: SystemAccessError? = nil,
         appliedReceipt: SystemCaptureEvidence? = nil, trafficSnapshot: SystemTrafficSnapshot? = nil,
         proxyProbeReceipt: SystemProxyProbeReceipt? = nil) {
        protocolVersion = SystemAccessLimits.protocolVersion; self.id = id; self.status = status; self.credential = credential; self.error = error
        self.appliedReceipt = appliedReceipt; self.trafficSnapshot = trafficSnapshot; self.proxyProbeReceipt = proxyProbeReceipt
    }
    func validate() throws {
        guard protocolVersion == SystemAccessLimits.protocolVersion else { throw SystemAccessError.unsupportedVersion }
        guard status.supportedOperations.count <= 4, Set(status.supportedOperations).count == status.supportedOperations.count,
              (status.leaseID == nil) == (status.leaseExpiresAtMilliseconds == nil),
              status.leaseExpiresAtMilliseconds.map({ $0 >= 0 }) != false,
              status.dataPlaneAvailable == (status.captureEvidence != nil),
              (status.captureHealth == .verified) == status.dataPlaneAvailable else { throw SystemAccessError.invalidMessage }
        switch status.phase {
        case .idle:
            guard status.leaseID == nil, status.protection == .unarmed, status.operationInProgress == nil else { throw SystemAccessError.invalidMessage }
        case .reserved:
            guard status.leaseID != nil else { throw SystemAccessError.invalidMessage }
        case .protectedWithoutManager:
            guard status.leaseID == nil, case .armed = status.protection else { throw SystemAccessError.invalidMessage }
        case .recoveryRequired:
            guard !status.dataPlaneAvailable else { throw SystemAccessError.invalidMessage }
        }
        if let evidence = status.captureEvidence {
            guard evidence.fresh(), status.operationInProgress == nil, status.phase != .recoveryRequired,
                  evidence.serviceInstanceID == status.serviceInstanceID, evidence.generationID == status.generationID,
                  case .armed(let protectionID, let generationID) = status.protection,
                  evidence.protectionID == protectionID, evidence.generationID == generationID else { throw SystemAccessError.invalidMessage }
        }
        if let credential {
            guard error == nil, credential.leaseID == status.leaseID, status.phase == .reserved else { throw SystemAccessError.invalidMessage }
        }
        guard trafficSnapshot == nil || proxyProbeReceipt == nil else { throw SystemAccessError.invalidMessage }
        if let trafficSnapshot {
            try trafficSnapshot.validate()
            try validateReadBinding(requestID: trafficSnapshot.requestID, serviceInstanceID: trafficSnapshot.serviceInstanceID,
                leaseID: trafficSnapshot.leaseID, generationID: trafficSnapshot.generationID, protectionID: trafficSnapshot.protectionID)
        }
        if let proxyProbeReceipt {
            try proxyProbeReceipt.validate()
            try validateReadBinding(requestID: proxyProbeReceipt.requestID, serviceInstanceID: proxyProbeReceipt.serviceInstanceID,
                leaseID: proxyProbeReceipt.leaseID, generationID: proxyProbeReceipt.generationID, protectionID: proxyProbeReceipt.protectionID)
        }
        if let appliedReceipt {
            guard error == nil, appliedReceipt.fresh(), appliedReceipt.requestID == id,
                  appliedReceipt.serviceInstanceID == status.serviceInstanceID, appliedReceipt.generationID == status.generationID,
                  case .armed(let protectionID, let generationID) = status.protection,
                  appliedReceipt.protectionID == protectionID, appliedReceipt.generationID == generationID,
                  status.leaseID == nil || appliedReceipt.leaseID == status.leaseID else { throw SystemAccessError.invalidMessage }
        }
    }
    private func validateReadBinding(requestID: UUID, serviceInstanceID: UUID, leaseID: UUID,
                                     generationID: UUID, protectionID: UUID) throws {
        guard error == nil, credential == nil, appliedReceipt == nil,
              status.phase == .reserved, status.operationInProgress == nil,
              requestID == id, serviceInstanceID == status.serviceInstanceID,
              leaseID == status.leaseID, generationID == status.generationID,
              status.leaseExpiresAtMilliseconds.map({ $0 > Int64(Date().timeIntervalSince1970 * 1_000) }) == true,
              case .armed(let expectedProtectionID, let expectedGenerationID) = status.protection,
              protectionID == expectedProtectionID, generationID == expectedGenerationID else { throw SystemAccessError.invalidMessage }
    }
}

/// Only a service-side trusted compiler should construct this plan. It is NOT accepted by the wire protocol.
/// This metadata cannot describe credentials, process arguments, remote endpoints, routes, or filesystem inputs.
public struct SystemGenerationPlan: Codable, Equatable, Sendable {
    public let id: UUID
    public let profileID: UUID
    public let mode: SystemAccessMode
    public let loopbackHTTPPort: UInt16
    public let loopbackSOCKSPort: UInt16
    public init(id: UUID = UUID(), profileID: UUID, mode: SystemAccessMode, loopbackHTTPPort: UInt16, loopbackSOCKSPort: UInt16) throws {
        self.id = id; self.profileID = profileID; self.mode = mode
        self.loopbackHTTPPort = loopbackHTTPPort; self.loopbackSOCKSPort = loopbackSOCKSPort
        try validate()
    }
    func validate() throws {
        // Equal ports explicitly represent Mihomo's single HTTP/SOCKS mixed listener, not a DNS port.
        guard loopbackHTTPPort >= 1024, loopbackSOCKSPort >= 1024 else { throw SystemAccessError.invalidMessage }
    }
}

public struct StoredSystemGeneration: Equatable, Sendable {
    public let id: UUID
    public let digest: Data
    init(id: UUID, digest: Data) { self.id = id; self.digest = digest }
}

func systemAccessDigest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

func systemAccessConstantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
    guard lhs.count == rhs.count else { return false }
    var difference: UInt8 = 0
    for (a, b) in zip(lhs, rhs) { difference |= a ^ b }
    return difference == 0
}
