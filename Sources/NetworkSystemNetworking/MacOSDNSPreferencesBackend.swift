import Foundation
import SystemConfiguration

/// Actual DNS-only SystemConfiguration adapter. Deliberately not constructible by an IPC caller.
/// Every mutating SC call rechecks the fixed authority scope. No networksetup/scutil or subprocesses.
final class MacOSDNSPreferencesBackend: DNSPreferencesBackend {
    private let preferences: SCPreferences
    private let authority: DNSSystemAuthority
    private var locked = false

    init(authority: DNSSystemAuthority) throws {
        try authority.require()
        guard let preferences = SCPreferencesCreate(nil, "VeyraSystemLab DNS" as CFString, nil) else {
            throw DNSNetworkingError.preferencesUnavailable
        }
        self.preferences = preferences
        self.authority = authority
    }
    func lock() throws {
        try authority.require()
        guard !locked else { throw DNSNetworkingError.lockFailed }
        // Discard a cached signature from the previous transaction BEFORE acquiring the SC lock.
        SCPreferencesSynchronize(preferences)
        guard SCPreferencesLock(preferences, false) else { throw DNSNetworkingError.lockFailed }
        locked = true
    }
    func unlock() throws {
        guard locked, SCPreferencesUnlock(preferences) else { throw DNSNetworkingError.unlockFailed }
        locked = false
    }
    func synchronize() throws {
        guard locked else { throw DNSNetworkingError.lockFailed }
        SCPreferencesSynchronize(preferences)
    }
    func services() throws -> [DNSServiceDescriptor] {
        guard locked else { throw DNSNetworkingError.lockFailed }
        guard let services = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService],
              let currentSet = SCNetworkSetCopyCurrent(preferences),
              let activeServices = SCNetworkSetCopyServices(currentSet) as? [SCNetworkService] else { throw DNSNetworkingError.readFailed }
        let activeIDs = Set(try activeServices.map { service -> String in
            guard let id = SCNetworkServiceGetServiceID(service) as String? else { throw DNSNetworkingError.readFailed }
            return id
        })
        return try services.map { service in
            guard let serviceID = SCNetworkServiceGetServiceID(service) as String? else { throw DNSNetworkingError.readFailed }
            let interface = SCNetworkServiceGetInterface(service)
            let type = interface.flatMap { SCNetworkInterfaceGetInterfaceType($0) as String? } ?? ""
            let bsd = interface.flatMap { SCNetworkInterfaceGetBSDName($0) as String? } ?? ""
            let hardware = interface.flatMap { SCNetworkInterfaceGetHardwareAddressString($0) as String? }
            let supportedTypes = [kSCNetworkInterfaceTypeEthernet as String, kSCNetworkInterfaceTypeIEEE80211 as String,
                                  kSCNetworkInterfaceTypeFireWire as String]
            let nativeName = ["en", "fw"].contains { prefix in
                bsd.hasPrefix(prefix) && !bsd.dropFirst(prefix.count).isEmpty && bsd.dropFirst(prefix.count).utf8.allSatisfy { (48...57).contains($0) }
            }
            let leaf = interface.map { SCNetworkInterfaceGetInterface($0) == nil } ?? false
            let physical = leaf && supportedTypes.contains(type) && nativeName && !(hardware ?? "").isEmpty
            return DNSServiceDescriptor(id: serviceID, bsdName: bsd,
                                        interfaceType: type, hardwareAddress: hardware,
                                        enabled: SCNetworkServiceGetEnabled(service), physical: physical, inCurrentSet: activeIDs.contains(serviceID))
        }
    }
    func snapshot(serviceID: String) throws -> DNSProtocolSnapshot {
        let root = try servicePath(serviceID)
        guard let service = SCPreferencesPathGetValue(preferences, root as CFString) as? [String: Any] else {
            throw DNSNetworkingError.readFailed
        }
        guard let raw = service[kSCEntNetDNS as String] else { return .absent }
        guard let dictionary = raw as? [String: Any] else { throw DNSNetworkingError.invalidPropertyList }
        // SCNetworkProtocolGetConfiguration intentionally collapses empty/inactive-only dictionaries
        // to nil. Read the fixed raw DNS entity instead, preserving EVERY key and empty vs absent.
        return .present(enabled: dictionary[kSCResvInactive as String] == nil,
                        configuration: .dictionary(try dictionary.mapValues { try DNSPropertyListValue(foundation: $0) }))
    }
    func setSnapshot(_ snapshot: DNSProtocolSnapshot, serviceID: String) throws {
        try requireMutationAuthority()
        let root = try servicePath(serviceID)
        let path = "\(root)/DNS" as CFString
        switch snapshot {
        case .absent:
            if try self.snapshot(serviceID: serviceID) != .absent {
                try requireMutationAuthority()
                guard SCPreferencesPathRemoveValue(preferences, path) else { throw DNSNetworkingError.writeFailed }
            }
        case .present(let enabled, let configuration):
            // The real adapter never produces .present/.absent: present raw entities are dictionaries,
            // even when empty. Refuse unrepresentable states instead of silently normalizing them.
            guard case .dictionary(let values) = configuration,
                  enabled == (values[kSCResvInactive as String] == nil) else { throw DNSNetworkingError.invalidReceipt }
            let dictionary = values.mapValues(\.foundation) as CFDictionary
            try requireMutationAuthority()
            guard SCPreferencesPathSetValue(preferences, path, dictionary) else { throw DNSNetworkingError.writeFailed }
        }
    }
    func commit() throws {
        try requireMutationAuthority()
        guard SCPreferencesCommitChanges(preferences) else { throw DNSNetworkingError.commitFailed }
    }
    func apply() throws {
        try requireMutationAuthority()
        guard SCPreferencesApplyChanges(preferences) else { throw DNSNetworkingError.applyFailed }
    }
    private func servicePath(_ id: String) throws -> String {
        guard locked else { throw DNSNetworkingError.lockFailed }
        // The service identifier comes back from the OS object, never a client SC path/key.
        guard !id.isEmpty, id.utf8.count <= 256,
              id.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95 }),
              let service = SCNetworkServiceCopy(preferences, id as CFString),
              let osID = SCNetworkServiceGetServiceID(service) as String?, osID == id else { throw DNSNetworkingError.readFailed }
        return "/NetworkServices/\(osID)"
    }
    private func requireMutationAuthority() throws {
        guard locked else { throw DNSNetworkingError.lockFailed }
        try authority.require()
    }
}
