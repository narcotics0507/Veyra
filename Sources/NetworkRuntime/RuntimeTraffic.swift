import Foundation

public struct RuntimeConnection: Identifiable, Equatable, Sendable {
    public let id: String
    public let host: String
    public let destination: String
    public let port: Int
    public let process: String
    public let rule: String
    public let chain: [String]
    public let upload: UInt64
    public let download: UInt64

    public init(id: String, host: String, destination: String, port: Int, process: String, rule: String, chain: [String], upload: UInt64, download: UInt64) {
        self.id = id; self.host = host; self.destination = destination; self.port = port
        self.process = process; self.rule = rule; self.chain = chain
        self.upload = upload; self.download = download
    }
}

public struct RuntimeTrafficSnapshot: Equatable, Sendable {
    public let sampledAt: Date
    public let uploadTotal: UInt64
    public let downloadTotal: UInt64
    public let upBytesPerSecond: Double?
    public let downBytesPerSecond: Double?
    public let connections: [RuntimeConnection]
    public let totalConnectionCount: UInt64?
    public let connectionListTruncated: Bool

    public init(sampledAt: Date, uploadTotal: UInt64, downloadTotal: UInt64, upBytesPerSecond: Double?, downBytesPerSecond: Double?, connections: [RuntimeConnection], totalConnectionCount: UInt64? = nil, connectionListTruncated: Bool = false) {
        self.sampledAt = sampledAt; self.uploadTotal = uploadTotal; self.downloadTotal = downloadTotal
        self.upBytesPerSecond = upBytesPerSecond; self.downBytesPerSecond = downBytesPerSecond
        self.connections = connections
        self.totalConnectionCount = totalConnectionCount
        self.connectionListTruncated = connectionListTruncated
    }
}

/// Uses monotonic time and actual counters only. A new generation or counter reset needs a new baseline.
struct RuntimeTrafficSampler {
    private struct Sample {
        let generationID: UUID
        let instant: ContinuousClock.Instant
        let upload: UInt64
        let download: UInt64
    }
    private var previous: Sample?

    mutating func reset() { previous = nil }

    mutating func sample(_ payload: ControlConnectionsResponse, generationID: UUID, at instant: ContinuousClock.Instant = .now, date: Date = Date()) -> RuntimeTrafficSnapshot {
        sample(uploadTotal: payload.uploadTotal, downloadTotal: payload.downloadTotal, connections: payload.connections.map(\.runtimeValue), generationID: generationID, at: instant, date: date)
    }

    mutating func sample(uploadTotal: UInt64, downloadTotal: UInt64, connections: [RuntimeConnection], generationID: UUID,
                         at instant: ContinuousClock.Instant = .now, date: Date = Date(),
                         reportedUploadRate: Double? = nil, reportedDownloadRate: Double? = nil,
                         totalConnectionCount: UInt64? = nil, connectionListTruncated: Bool = false) -> RuntimeTrafficSnapshot {
        var up: Double?, down: Double?
        let resets = previous.map { $0.generationID != generationID || uploadTotal < $0.upload || downloadTotal < $0.download } ?? false
        if let previous, !resets {
            let duration = previous.instant.duration(to: instant).components
            let elapsed = Double(duration.seconds) + Double(duration.attoseconds) / 1e18
            if elapsed > 0 {
                up = Double(uploadTotal - previous.upload) / elapsed
                down = Double(downloadTotal - previous.download) / elapsed
            }
        }
        if !resets {
            if let reportedUploadRate, reportedUploadRate.isFinite, reportedUploadRate >= 0 { up = reportedUploadRate }
            if let reportedDownloadRate, reportedDownloadRate.isFinite, reportedDownloadRate >= 0 { down = reportedDownloadRate }
        }
        previous = Sample(generationID: generationID, instant: instant, upload: uploadTotal, download: downloadTotal)
        return RuntimeTrafficSnapshot(sampledAt: date, uploadTotal: uploadTotal, downloadTotal: downloadTotal,
                                      upBytesPerSecond: up, downBytesPerSecond: down, connections: connections,
                                      totalConnectionCount: totalConnectionCount, connectionListTruncated: connectionListTruncated)
    }
}

struct ControlConnectionsResponse: Decodable, Sendable {
    let uploadTotal: UInt64
    let downloadTotal: UInt64
    let connections: [Connection]

    init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        uploadTotal = try values.decode(UInt64.self, forKey: .uploadTotal)
        downloadTotal = try values.decode(UInt64.self, forKey: .downloadTotal)
        // Mihomo encodes a nil connection list as null when no connection exists.
        var decoded: [Connection] = []
        if var listValue = try values.nestedUnkeyedContainerOrNil(forKey: .connections) {
            if let count = listValue.count, count > 1000 { throw EngineRuntimeError.controlResponseTooLarge }
            while !listValue.isAtEnd {
                guard decoded.count < 1000 else { throw EngineRuntimeError.controlResponseTooLarge }
                decoded.append(try listValue.decode(Connection.self))
            }
        }
        guard Set(decoded.map(\.id)).count == decoded.count else { throw EngineRuntimeError.controlResponseInvalid }
        connections = decoded
    }
    private enum CodingKeys: String, CodingKey { case uploadTotal, downloadTotal, connections }

    struct Connection: Decodable, Sendable {
        let id: String
        let metadata: Metadata
        let upload: UInt64
        let download: UInt64
        let chains: [String]
        let rule: String
        let rulePayload: String?

        var runtimeValue: RuntimeConnection {
            RuntimeConnection(id: id, host: metadata.host ?? "", destination: metadata.destinationIP ?? "", port: metadata.destinationPort, process: metadata.processPath?.isEmpty == false ? metadata.processPath! : (metadata.process ?? ""), rule: [rule, rulePayload ?? ""].filter { !$0.isEmpty }.joined(separator: ": "), chain: chains, upload: upload, download: download)
        }
    }
    struct Metadata: Decodable, Sendable {
        let host: String?
        let destinationIP: String?
        let destinationPort: Int
        let process: String?
        let processPath: String?
        private enum CodingKeys: String, CodingKey { case host, destinationIP, destinationPort, process, processPath }
        init(from decoder: any Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            host = try values.decodeIfPresent(String.self, forKey: .host)
            destinationIP = try values.decodeIfPresent(String.self, forKey: .destinationIP)
            process = try values.decodeIfPresent(String.self, forKey: .process)
            processPath = try values.decodeIfPresent(String.self, forKey: .processPath)
            if let port = try? values.decode(Int.self, forKey: .destinationPort) { destinationPort = port }
            else if let port = Int(try values.decode(String.self, forKey: .destinationPort)) { destinationPort = port }
            else { throw EngineRuntimeError.controlResponseInvalid }
            guard (0...65535).contains(destinationPort) else { throw EngineRuntimeError.controlResponseInvalid }
        }
    }
}

private extension KeyedDecodingContainer {
    func nestedUnkeyedContainerOrNil(forKey key: Key) throws -> UnkeyedDecodingContainer? {
        if try decodeNil(forKey: key) { return nil }
        return try nestedUnkeyedContainer(forKey: key)
    }
}
