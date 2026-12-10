import Foundation
import Darwin

public protocol PFBootSessionProviding: Sendable {
    func currentBootSessionID() async throws -> UUID
}

public struct SyntheticPFBootSession: PFBootSessionProviding {
    public let id: UUID
    public init(id: UUID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!) { self.id = id }
    public func currentBootSessionID() async throws -> UUID { id }
}

internal struct SystemPFBootSession: PFBootSessionProviding {
    func currentBootSessionID() async throws -> UUID {
        try PFSystemAuthority.authorize()
        var bytes = [CChar](repeating: 0, count: 128)
        var length = bytes.count
        guard sysctlbyname("kern.bootsessionuuid", &bytes, &length, nil, 0) == 0,
              length > 1, length <= bytes.count,
              let id = UUID(uuidString: String(decoding: bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)) else {
            throw PFError.authorityDenied("kernel boot-session UUID cannot be determined; no stale PF receipt may be trusted")
        }
        return id
    }
}
