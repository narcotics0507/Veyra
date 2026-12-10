import Foundation
import NetworkSystemAccess

/// The non-Sendable framing channel has one exclusive serial queue owner. Blocking socket polling and
/// signature validation never occupy a Swift cooperative worker while awaiting the next client frame.
final class BlockingChannelOwner: @unchecked Sendable {
    private let queue = DispatchQueue(label: "org.networkclient.system.channel." + UUID().uuidString, qos: .utility)
    private let channel: LengthPrefixedIPCChannel
    init(connectedSocket: Int32) throws { channel = try LengthPrefixedIPCChannel(connectedSocket: connectedSocket) }
    func receive(authenticator: DarwinSocketPeerAuthenticator, timeout: Int32) async throws -> (request: SystemAccessRequest, peer: AuthenticatedSystemPeer) {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [self] in
                do { continuation.resume(returning: try channel.receiveRequest(authenticator: authenticator, timeoutMilliseconds: timeout)) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }
    func send(_ response: SystemAccessResponse) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async { [self] in
                do { try channel.sendResponse(response, timeoutMilliseconds: 5_000); continuation.resume() }
                catch { continuation.resume(throwing: error) }
            }
        }
    }
}
