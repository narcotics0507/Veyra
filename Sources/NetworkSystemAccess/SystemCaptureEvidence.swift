import Foundation
import Darwin

public enum SystemCaptureHealth: String, Codable, Sendable { case unavailable, unverified, verified }

/// Root-authenticated wire evidence, not a client capability and never accepted in a request.
/// Receipt IDs refer to the trusted backend's independently verified owned PF, DNS and route receipts.
public struct SystemCaptureEvidence: Codable, Equatable, Sendable {
    public let operationID: UUID
    public let requestID: UUID
    public let serviceInstanceID: UUID
    public let leaseID: UUID
    public let generationID: UUID
    public let generationDigest: Data
    public let protectionID: UUID
    public let ownedTunInterface: String
    public let firewallReceiptID: UUID
    public let dnsReceiptID: UUID
    public let routeReceiptID: UUID
    public let observedAtMilliseconds: Int64

    /// Call only AFTER the guarded root pipeline has checked actual owned TUN/PF/DNS/routes and readiness.
    /// There is deliberately no boolean 'verified' constructor argument.
    public static func verified(for operation: AuthorizedSystemLeaseOperation, storedGeneration: StoredSystemGeneration,
                                ownedTunInterface: String, firewallReceiptID: UUID, dnsReceiptID: UUID, routeReceiptID: UUID) throws -> SystemCaptureEvidence {
        guard geteuid() == 0, operation.mode == .tun, let protectionID = operation.protectionID,
              operation.targetGenerationID == storedGeneration.id, storedGeneration.digest.count == 32,
              validTun(ownedTunInterface) else { throw SystemAccessError.invalidOperationProof }
        switch operation.operation { case .applyPolicy, .restoreGeneration: break; default: throw SystemAccessError.invalidOperationProof }
        return SystemCaptureEvidence(operationID: operation.id, requestID: operation.requestID, serviceInstanceID: operation.serviceInstanceID,
            leaseID: operation.leaseID, generationID: storedGeneration.id, generationDigest: storedGeneration.digest,
            protectionID: protectionID, ownedTunInterface: ownedTunInterface, firewallReceiptID: firewallReceiptID,
            dnsReceiptID: dnsReceiptID, routeReceiptID: routeReceiptID, observedAtMilliseconds: Int64(Date().timeIntervalSince1970 * 1_000))
    }
    /// A root health checker may refresh the timestamp ONLY after re-reading actual backend state and
    /// confirming these same owned receipts/interface. It cannot rebind an old receipt to a new epoch/generation.
    public func revalidated(ownedTunInterface: String, firewallReceiptID: UUID, dnsReceiptID: UUID, routeReceiptID: UUID) throws -> SystemCaptureEvidence {
        guard geteuid() == 0, self.ownedTunInterface == ownedTunInterface, validTun(ownedTunInterface),
              self.firewallReceiptID == firewallReceiptID, self.dnsReceiptID == dnsReceiptID,
              self.routeReceiptID == routeReceiptID else { throw SystemAccessError.invalidOperationProof }
        return SystemCaptureEvidence(operationID: operationID, requestID: requestID, serviceInstanceID: serviceInstanceID,
            leaseID: leaseID, generationID: generationID, generationDigest: generationDigest, protectionID: protectionID,
            ownedTunInterface: ownedTunInterface, firewallReceiptID: firewallReceiptID, dnsReceiptID: dnsReceiptID,
            routeReceiptID: routeReceiptID, observedAtMilliseconds: Int64(Date().timeIntervalSince1970 * 1_000))
    }
    func matches(_ operation: AuthorizedSystemLeaseOperation, digest: Data) -> Bool {
        operationID == operation.id && requestID == operation.requestID && serviceInstanceID == operation.serviceInstanceID &&
        leaseID == operation.leaseID && generationID == operation.targetGenerationID && protectionID == operation.protectionID &&
        systemAccessConstantTimeEqual(generationDigest, digest) && validTun(ownedTunInterface) && fresh()
    }
    func sameBinding(as other: SystemCaptureEvidence) -> Bool {
        operationID == other.operationID && requestID == other.requestID && serviceInstanceID == other.serviceInstanceID &&
        leaseID == other.leaseID && generationID == other.generationID && generationDigest == other.generationDigest &&
        protectionID == other.protectionID && ownedTunInterface == other.ownedTunInterface && firewallReceiptID == other.firewallReceiptID &&
        dnsReceiptID == other.dnsReceiptID && routeReceiptID == other.routeReceiptID
    }
    func fresh() -> Bool {
        let now = Int64(Date().timeIntervalSince1970 * 1_000)
        return observedAtMilliseconds >= now - 5_000 && observedAtMilliseconds <= now + 1_000 && generationDigest.count == 32 && validTun(ownedTunInterface)
    }
}
private func validTun(_ value: String) -> Bool {
    value.hasPrefix("utun") && (5...16).contains(value.utf8.count) && value.dropFirst(4).utf8.allSatisfy({ (48...57).contains($0) })
}
