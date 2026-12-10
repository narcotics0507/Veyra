import Foundation
import CoreFoundation
import Darwin

public enum DNSNetworkingError: String, Error, Sendable {
    case invalidLiteralAddress, invalidReceipt, receiptBusy, receiptMissing, receiptMismatch
    case noEligibleServices, stalePreparation, invalidPropertyList, preferencesUnavailable
    case lockFailed, unlockFailed, readFailed, writeFailed, commitFailed, applyFailed
    case rootRequired, guestAuthorityRequired, unsafeFilesystem, receiptIOFailed, recoveryRequired
    case appliedVerificationFailed, restoredVerificationFailed
}

/// A literal, never a hostname, URL, scoped address, SC key, or command. Decoding revalidates it.
public struct DNSLiteralAddress: Hashable, Codable, Sendable {
    public enum Family: String, Codable, Sendable { case ipv4, ipv6 }
    public let value: String
    public let family: Family
    public init(validating input: String) throws {
        guard !input.isEmpty, input.utf8.count <= 45,
              input.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) || $0 == 46 || $0 == 58 }) else {
            throw DNSNetworkingError.invalidLiteralAddress
        }
        // Darwin inet_pton accepts some leading-zero IPv4 octets; reject that ambiguous notation,
        // including the dotted suffix of IPv4-mapped IPv6 literals.
        if input.contains(".") {
            let dotted = input.split(separator: ":", omittingEmptySubsequences: false).last ?? ""
            let octets = dotted.split(separator: ".", omittingEmptySubsequences: false)
            guard octets.count == 4, octets.allSatisfy({ octet in
                !octet.isEmpty && octet.count <= 3 && (octet.count == 1 || octet.first != "0") &&
                octet.utf8.allSatisfy { (48...57).contains($0) } && (UInt16(octet) ?? 256) <= 255
            }) else { throw DNSNetworkingError.invalidLiteralAddress }
        }
        var v4 = in_addr(), v6 = in6_addr()
        if input.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            family = .ipv4
            var bytes = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &v4, &bytes, socklen_t(bytes.count)) != nil else { throw DNSNetworkingError.invalidLiteralAddress }
            value = String(decoding: bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        } else if input.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            family = .ipv6
            var bytes = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &v6, &bytes, socklen_t(bytes.count)) != nil else { throw DNSNetworkingError.invalidLiteralAddress }
            value = String(decoding: bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        } else { throw DNSNetworkingError.invalidLiteralAddress }
    }
    public init(from decoder: any Decoder) throws {
        try self.init(validating: decoder.singleValueContainer().decode(String.self))
    }
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer(); try container.encode(value)
    }
}

/// Lossless property-list tree: numeric booleans, integers and reals are not conflated.
public indirect enum DNSPropertyListValue: Codable, Equatable, Sendable {
    case string(String), boolean(Bool), integer(Int64), unsignedInteger(UInt64), real(Double), data(Data), date(Date)
    case array([DNSPropertyListValue]), dictionary([String: DNSPropertyListValue])

    init(foundation value: Any, depth: Int = 0) throws {
        guard depth < 32 else { throw DNSNetworkingError.invalidPropertyList }
        switch value {
        case let number as NSNumber:
            if CFGetTypeID(number) == CFBooleanGetTypeID() { self = .boolean(number.boolValue) }
            else if CFNumberIsFloatType(unsafeBitCast(number, to: CFNumber.self)) {
                guard number.doubleValue.isFinite else { throw DNSNetworkingError.invalidPropertyList }
                self = .real(number.doubleValue)
            } else if String(cString: number.objCType) == "Q", number.uint64Value > UInt64(Int64.max) {
                self = .unsignedInteger(number.uint64Value)
            } else { self = .integer(number.int64Value) }
        case let value as String: self = .string(value)
        case let value as Data: self = .data(value)
        case let value as Date: self = .date(value)
        case let values as [Any]: self = .array(try values.map { try Self(foundation: $0, depth: depth + 1) })
        case let values as [String: Any]:
            self = .dictionary(try values.mapValues { try Self(foundation: $0, depth: depth + 1) })
        default: throw DNSNetworkingError.invalidPropertyList
        }
    }
    var foundation: Any {
        switch self {
        case .string(let value): return value
        case .boolean(let value): return NSNumber(value: value)
        case .integer(let value): return NSNumber(value: value)
        case .unsignedInteger(let value): return NSNumber(value: value)
        case .real(let value): return NSNumber(value: value)
        case .data(let value): return value
        case .date(let value): return value
        case .array(let value): return value.map(\.foundation)
        case .dictionary(let value): return value.mapValues(\.foundation)
        }
    }
}

public enum DNSConfigurationSnapshot: Codable, Equatable, Sendable {
    case absent
    case dictionary([String: DNSPropertyListValue])
}

/// Missing protocol, protocol with absent configuration, and an empty dictionary are distinct.
public enum DNSProtocolSnapshot: Codable, Equatable, Sendable {
    case absent
    case present(enabled: Bool, configuration: DNSConfigurationSnapshot)
    static func owned(addresses: [DNSLiteralAddress]) -> Self {
        .present(enabled: true, configuration: .dictionary([
            "ServerAddresses": .array(addresses.map { .string($0.value) })
        ]))
    }
}

public struct DNSServiceDescriptor: Codable, Equatable, Sendable {
    public let id: String
    public let bsdName: String
    public let interfaceType: String
    public let hardwareAddress: String?
    public let enabled: Bool
    public let physical: Bool
    public let inCurrentSet: Bool
    public init(id: String, bsdName: String, interfaceType: String, hardwareAddress: String? = nil,
                enabled: Bool, physical: Bool, inCurrentSet: Bool = true) {
        self.id = id; self.bsdName = bsdName; self.interfaceType = interfaceType
        self.hardwareAddress = hardwareAddress; self.enabled = enabled; self.physical = physical; self.inCurrentSet = inCurrentSet
    }
    func sameIdentity(as other: Self) -> Bool {
        id == other.id && bsdName == other.bsdName && interfaceType == other.interfaceType && hardwareAddress == other.hardwareAddress && physical == other.physical
    }
}

public enum DNSReceiptPhase: String, Codable, Sendable {
    case prepared, applying, applied, restoring, recoveryRequired, restored
}
public enum DNSRestoreDisposition: String, Codable, Sendable {
    case pending, neverApplied, restored, alreadyOriginal, serviceRemoved, serviceReplaced, userChanged
}
public struct DNSServiceReceipt: Codable, Equatable, Sendable {
    public let service: DNSServiceDescriptor
    public let original: DNSProtocolSnapshot
    public let applied: DNSProtocolSnapshot
    public internal(set) var disposition: DNSRestoreDisposition
}
/// Exact expected persistent preferences after restore, including observed user/new-service settings.
/// This is not a fabricated original baseline, live resolver probe, or guest execution attestation.
public struct DNSRestorationObservation: Codable, Equatable, Sendable {
    public let inventory: [DNSServiceDescriptor]
    public let snapshots: [String: DNSProtocolSnapshot]
}

public struct DNSRecoveryReceipt: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let labID: String
    public let id: UUID
    public let virtualDNS: [DNSLiteralAddress]
    /// Includes excluded/disabled services, so pre-existing untouched services are not called new.
    public let observedServiceIDs: [String]
    /// Optional for decoding older recovery receipts; nil can NEVER satisfy applied verification.
    public let observedServices: [DNSServiceDescriptor]?
    public internal(set) var phase: DNSReceiptPhase
    public internal(set) var services: [DNSServiceReceipt]
    /// Persisted before restore writes, confirmed by actual re-read before phase becomes restored.
    public internal(set) var restorationObservation: DNSRestorationObservation?

    func validate() throws {
        guard schemaVersion == 1, labID == VeyraDNSLabAuthority.labID,
              (1...4).contains(virtualDNS.count), Set(virtualDNS).count == virtualDNS.count,
              (1...256).contains(observedServiceIDs.count), Set(observedServiceIDs).count == observedServiceIDs.count,
              (1...256).contains(services.count), Set(services.map { $0.service.id }).count == services.count else {
            throw DNSNetworkingError.invalidReceipt
        }
        if let observedServices {
            guard observedServices.count == observedServiceIDs.count,
                  Set(observedServices.map(\.id)) == Set(observedServiceIDs),
                  services.allSatisfy({ entry in observedServices.contains(entry.service) }) else {
                throw DNSNetworkingError.invalidReceipt
            }
        }
        if let observation = restorationObservation {
            guard observation.inventory.count <= 256,
                  Set(observation.inventory.map(\.id)).count == observation.inventory.count,
                  Set(observation.snapshots.keys) == Set(observation.inventory.map(\.id)) else {
                throw DNSNetworkingError.invalidReceipt
            }
        }
        for entry in services {
            guard !entry.service.id.isEmpty, entry.service.id.utf8.count <= 256,
                  observedServiceIDs.contains(entry.service.id), entry.service.enabled, entry.service.physical, entry.service.inCurrentSet,
                  entry.applied == .owned(addresses: virtualDNS) else { throw DNSNetworkingError.invalidReceipt }
        }
    }
}

public struct DNSRestoreReport: Equatable, Sendable {
    public let receiptID: UUID
    public let dispositions: [String: DNSRestoreDisposition]
    /// Newly created services are deliberately never claimed or modified by an old receipt.
    public let untouchedNewServiceIDs: [String]
    public var restoredCount: Int { dispositions.values.filter { $0 == .restored || $0 == .alreadyOriginal }.count }
    public var userChangeCount: Int { dispositions.values.filter { $0 == .userChanged }.count }
    public var removedCount: Int { dispositions.values.filter { $0 == .serviceRemoved }.count }
}

/// Trusted in-process injection, NOT an IPC protocol. Implementations must not execute shell commands.
public protocol DNSPreferencesBackend: AnyObject {
    func lock() throws
    func unlock() throws
    /// Discards uncommitted edits and refreshes from persistent preferences, while retaining the lock.
    func synchronize() throws
    func services() throws -> [DNSServiceDescriptor]
    func snapshot(serviceID: String) throws -> DNSProtocolSnapshot
    func setSnapshot(_ snapshot: DNSProtocolSnapshot, serviceID: String) throws
    func commit() throws
    func apply() throws
}

/// save must atomically replace AND durably flush before returning; only one live receipt is allowed.
public protocol DNSReceiptStore: AnyObject {
    func load() throws -> DNSRecoveryReceipt?
    func save(_ receipt: DNSRecoveryReceipt) throws
    func remove() throws
}
