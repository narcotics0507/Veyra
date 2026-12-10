import Darwin
import Foundation
import NetworkMacProxy
import NetworkSystemAccess
import SystemConfiguration

private struct ProxyChange: Codable {
    let serviceID: String
    let original: Data?
    let applied: Data
}

private enum ProxyPreferences {
    // The only persistent helper state is the set of proxy preferences to undo.
    static let receipt = URL(fileURLWithPath: "/var/db/com.veyra.system-proxy.plist")
    static let loopback = "127.0.0.1"
    static let types = ["HTTP", "HTTPS", "SOCKS"]
    static let controlledKeys = types.flatMap { [$0 + "Enable", $0 + "Proxy", $0 + "Port"] }
        + ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"]

    static func lock(_ operation: (SCPreferences) throws -> Void) throws {
        guard let prefs = SCPreferencesCreate(nil, "Veyra System Proxy" as CFString, nil),
              SCPreferencesLock(prefs, true) else { throw SystemProxyError.serviceRejected }
        defer { SCPreferencesUnlock(prefs) }
        SCPreferencesSynchronize(prefs)
        try operation(prefs)
    }

    static func encode(_ config: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: config, format: .binary, options: 0)
    }

    static func decode(_ data: Data?) throws -> [String: Any] {
        guard let data else { return [:] }
        guard let result = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { throw SystemProxyError.restoreFailed }
        return result
    }

    static func path(_ id: String) -> CFString { "/NetworkServices/\(id)/Proxies" as CFString }

    static func commit(_ prefs: SCPreferences) throws {
        guard SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs) else { throw SystemProxyError.serviceRejected }
    }

    static func enable(port: Int) throws {
        try restore()
        try lock { prefs in
            guard let current = SCNetworkSetCopyCurrent(prefs),
                  let services = SCNetworkSetCopyServices(current) as? [SCNetworkService] else {
                throw SystemProxyError.serviceRejected
            }
            let changes = try services.compactMap { service -> ProxyChange? in
                guard SCNetworkServiceGetEnabled(service), let interface = SCNetworkServiceGetInterface(service),
                      let name = SCNetworkInterfaceGetBSDName(interface) as String?, name.hasPrefix("en"),
                      let id = SCNetworkServiceGetServiceID(service) as String? else { return nil }
                let current = SCPreferencesPathGetValue(prefs, path(id)) as? [String: Any]
                var baseline = current ?? [:]
                var next = baseline
                for key in types {
                    // A stale setting pointing to this very listener would
                    // leave the Mac pointing at a dead process after exit.
                    if baseline[key + "Proxy"] as? String == loopback, baseline[key + "Port"] as? Int == port {
                        baseline[key + "Enable"] = 0
                    }
                    next[key + "Enable"] = 1
                    next[key + "Proxy"] = loopback
                    next[key + "Port"] = port
                }
                next["ProxyAutoConfigEnable"] = 0
                next["ProxyAutoDiscoveryEnable"] = 0
                return ProxyChange(serviceID: id, original: current == nil ? nil : try encode(baseline), applied: try encode(next))
            }
            guard !changes.isEmpty else { throw SystemProxyError.serviceRejected }
            try PropertyListEncoder().encode(changes).write(to: receipt, options: .atomic)
            for change in changes {
                let next = try decode(change.applied)
                guard SCPreferencesPathSetValue(prefs, path(change.serviceID), next as CFDictionary)
                else { throw SystemProxyError.serviceRejected }
            }
            try commit(prefs)
        }
    }

    static func restore() throws {
        guard FileManager.default.fileExists(atPath: receipt.path) else { return }
        let changes = try PropertyListDecoder().decode([ProxyChange].self, from: Data(contentsOf: receipt))
        try lock { prefs in
            for change in changes {
                let entry = path(change.serviceID)
                guard let current = SCPreferencesPathGetValue(prefs, entry) as? [String: Any] else { continue }
                let applied = try decode(change.applied)
                let original = try decode(change.original)
                // Restore only if the system still uses this switch's values.
                // DNS, routes, and proxy changes made by another app are untouched.
                guard controlledKeys.allSatisfy({ current[$0] as? NSObject == applied[$0] as? NSObject }) else { continue }
                var restored = current
                for key in controlledKeys { restored[key] = original[key] }
                let success = restored.isEmpty ? SCPreferencesPathRemoveValue(prefs, entry)
                    : SCPreferencesPathSetValue(prefs, entry, restored as CFDictionary)
                guard success else { throw SystemProxyError.restoreFailed }
            }
            // Apply even on retry after a partial commit.
            try commit(prefs)
        }
        try FileManager.default.removeItem(at: receipt)
    }
}

private func localListenerIsUp(port: UInt16) -> Bool {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = inet_addr(ProxyPreferences.loopback)
    return withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
        }
    }
}

private func serve(_ fd: Int32, authenticator: DarwinSocketPeerAuthenticator) throws {
    defer { close(fd) }
    SystemProxySocket.configure(fd)
    guard (try? authenticator.authenticate(connectedSocket: fd)) != nil,
          let bytes = SystemProxySocket.read(2, from: fd) else { return }
    let port = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
    guard port >= 1024, localListenerIsUp(port: port) else { return }
    do {
        try ProxyPreferences.enable(port: Int(port))
    } catch {
        try ProxyPreferences.restore()
        return
    }
    let opened = SystemProxySocket.write([SystemProxySocket.success], to: fd)
    var explicitDisconnect = false
    if opened {
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var missed = 0
        while true {
            let state = poll(&event, 1, 1_000)
            if state < 0 && errno == EINTR { continue }
            if state != 0 {
                explicitDisconnect = SystemProxySocket.read(1, from: fd) == [0]
                break
            }
            missed = localListenerIsUp(port: port) ? 0 : missed + 1
            if missed >= 3 { break }
        }
    }
    try ProxyPreferences.restore()
    if explicitDisconnect { SystemProxySocket.write([SystemProxySocket.success], to: fd) }
}

private func decodeHash(_ value: String) -> Data? {
    let bytes = Array(value.utf8)
    guard bytes.count == 40 else { return nil }
    var hash = Data()
    for index in stride(from: 0, to: bytes.count, by: 2) {
        guard let byte = UInt8(String(decoding: bytes[index..<(index + 2)], as: UTF8.self), radix: 16) else { return nil }
        hash.append(byte)
    }
    return hash
}

let arguments = CommandLine.arguments
guard getuid() == 0, arguments.count == 3, let user = UInt32(arguments[1]), user >= 500,
      let hash = decodeHash(arguments[2]) else { exit(77) }
umask(0o077)
do {
    try ProxyPreferences.restore()
    let authenticator = try DarwinSocketPeerAuthenticator(registration: SystemClientRegistration(uid: user, codeHashes: [hash]))
    let placeholder = UnsafeMutablePointer<Int32>.allocate(capacity: 1)
    var sockets = placeholder
    var count = 0
    let activation = launch_activate_socket(SystemProxySocket.launchdSocket, &sockets, &count)
    placeholder.deallocate()
    guard activation == 0, count == 1 else { exit(78) }
    let server = sockets[0]
    free(sockets)
    while true {
        let client = accept(server, nil, nil)
        if client < 0 && errno == EINTR { continue }
        guard client >= 0 else { exit(74) }
        try serve(client, authenticator: authenticator)
    }
} catch {
    // launchd restarts the helper and retries a pending restore.
    FileHandle.standardError.write(Data("Veyra could not complete system proxy restoration.\n".utf8))
    exit(74)
}
