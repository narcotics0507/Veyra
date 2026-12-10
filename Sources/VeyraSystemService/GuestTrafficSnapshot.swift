import Foundation
import CoreFoundation
import NetworkSystemAccess

struct GuestTrafficParts: Sendable {
    let uploadTotal: UInt64
    let downloadTotal: UInt64
    let connections: [SystemTrafficConnection]
    let totalConnectionCount: UInt64
    var isTruncated: Bool { totalConnectionCount > UInt64(connections.count) }
}

/// Whitelists display fields from fixed /connections. No controller JSON, paths, URLs, secrets, methods,
/// process-identity claims or arbitrary commands cross back to the UI. /traffic rates are NOT totals.
enum GuestTrafficMapping {
    static func parse(_ value: [String: Any]) throws -> GuestTrafficParts {
        let upload = try unsigned(value["uploadTotal"]), download = try unsigned(value["downloadTotal"])
        let rows: [[String: Any]]
        if value["connections"] is NSNull { rows = [] } // Go's documented nil slice, NOT a missing/error fallback.
        else if let array = value["connections"] as? [[String: Any]] { rows = array }
        else { throw ServiceFailure.controllerUnavailable }
        guard rows.count <= 1000 else { throw ServiceFailure.controllerUnavailable }
        var ids = Set<String>(), connections: [SystemTrafficConnection] = []
        for (index, row) in rows.enumerated() {
            guard let id = row["id"] as? String, !id.isEmpty, id.utf8.count <= 64, ids.insert(id).inserted else { throw ServiceFailure.controllerUnavailable }
            if index >= SystemTrafficLimits.maximumConnections { continue }
            guard let metadata = row["metadata"] as? [String: Any] else { throw ServiceFailure.controllerUnavailable }
            let chain: [String]
            if row["chains"] is NSNull { chain = [] }
            else if let values = row["chains"] as? [String] { chain = values }
            else { throw ServiceFailure.controllerUnavailable }
            let port: Int
            if let text = metadata["destinationPort"] as? String {
                guard !text.isEmpty, text.utf8.allSatisfy({ (48...57).contains($0) }),
                      let parsed = Int(text), (0...65535).contains(parsed) else { throw ServiceFailure.controllerUnavailable }
                port = parsed
            } else {
                let parsed = try unsigned(metadata["destinationPort"])
                guard parsed <= 65535 else { throw ServiceFailure.controllerUnavailable }; port = Int(parsed)
            }
            connections.append(try SystemTrafficConnection(id: id, host: optionalText(metadata["host"]),
                destination: optionalText(metadata["destinationIP"]), port: port,
                process: optionalText(metadata["process"]), rule: optionalText(row["rule"]), chain: chain,
                upload: unsigned(row["upload"]), download: unsigned(row["download"])))
        }
        return GuestTrafficParts(uploadTotal: upload, downloadTotal: download,
            connections: connections, totalConnectionCount: UInt64(rows.count))
    }
    static func unsigned(_ value: Any?) throws -> UInt64 {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              !CFNumberIsFloatType(unsafeBitCast(number, to: CFNumber.self)),
              number.compare(NSNumber(value: 0)) != .orderedAscending else { throw ServiceFailure.controllerUnavailable }
        return number.uint64Value
    }
    private static func optionalText(_ value: Any?) throws -> String {
        guard let value, !(value is NSNull) else { return "" }
        guard let text = value as? String else { throw ServiceFailure.controllerUnavailable }; return text
    }

    static func runPureChecks() throws {
        let row: [String: Any] = ["id": "typed-1", "metadata": ["host": "test.invalid", "destinationIP": "192.0.2.8", "destinationPort": "443"],
                                  "rule": "DomainSuffix", "chains": ["proxy-fixed"], "upload": 7, "download": 11]
        let parsed = try parse(["uploadTotal": 41, "downloadTotal": 99, "connections": [row]])
        guard parsed.uploadTotal == 41, parsed.downloadTotal == 99, parsed.connections.count == 1,
              parsed.connections[0].port == 443, !parsed.isTruncated else { throw ServiceFailure.backendProofUnavailable }
        let empty = try parse(["uploadTotal": 41, "downloadTotal": 99, "connections": NSNull()])
        guard empty.connections.isEmpty, empty.uploadTotal == 41 else { throw ServiceFailure.backendProofUnavailable }
        var rows: [[String: Any]] = []
        for index in 0..<129 { var next = row; next["id"] = "typed-\(index)"; rows.append(next) }
        let truncated = try parse(["uploadTotal": 41, "downloadTotal": 99, "connections": rows])
        guard truncated.connections.count == 128, truncated.totalConnectionCount == 129, truncated.isTruncated else { throw ServiceFailure.backendProofUnavailable }
        for invalid: [String: Any] in [
            ["uploadTotal": true, "downloadTotal": 99, "connections": []],
            ["uploadTotal": -1, "downloadTotal": 99, "connections": []],
            ["uploadTotal": 41, "downloadTotal": 99],
            ["uploadTotal": 41, "downloadTotal": 99, "connections": [row, row]]
        ] {
            do { _ = try parse(invalid); throw ServiceFailure.backendProofUnavailable }
            catch ServiceFailure.backendProofUnavailable { throw ServiceFailure.backendProofUnavailable }
            catch { /* expected rejection, not fabricated empty/zero counters */ }
        }
    }
}
