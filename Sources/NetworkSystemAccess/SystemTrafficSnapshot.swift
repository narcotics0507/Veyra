import Foundation

public enum SystemTrafficLimits {
    public static let maximumConnections = 128
    public static let maximumChainLength = 8
    public static let maximumSampleAgeMilliseconds: Int64 = 5_000
    public static let maximumFutureSkewMilliseconds: Int64 = 1_000
}

/// Display-only metadata for a flow processed by the service's active generation. Never an endpoint,
/// process path, rule or chain to execute. This module deliberately does not depend on NetworkRuntime.
public struct SystemTrafficConnection: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let host: String
    public let destination: String
    public let port: Int
    public let process: String
    public let rule: String
    public let chain: [String]
    public let upload: UInt64
    public let download: UInt64

    public init(id: String, host: String, destination: String, port: Int, process: String, rule: String,
                chain: [String], upload: UInt64, download: UInt64) throws {
        self.id = id; self.host = host; self.destination = destination; self.port = port
        self.process = process; self.rule = rule; self.chain = chain; self.upload = upload; self.download = download
        try validate()
    }
    func validate() throws {
        guard !id.isEmpty, validTrafficText(id, maximum: 64), validTrafficText(host, maximum: 253),
              validTrafficText(destination, maximum: 64), (0...65_535).contains(port),
              validTrafficText(process, maximum: 256), validTrafficText(rule, maximum: 128),
              chain.count <= SystemTrafficLimits.maximumChainLength,
              chain.allSatisfy({ validTrafficText($0, maximum: 64) }) else { throw SystemAccessError.invalidMessage }
    }
}

/// A bounded sample of SERVICE-PROCESSED flows, not full-machine Ethernet statistics or browsing
/// history. Data only: decoding or constructing this DTO confers no authority and proves no capture
/// health. Capture proof remains exclusively SystemCaptureEvidence. Consumers must retain the total
/// and truncation flag when presenting a partial connection list.
public struct SystemTrafficSnapshot: Codable, Equatable, Sendable {
    public let requestID: UUID
    public let serviceInstanceID: UUID
    public let leaseID: UUID
    public let generationID: UUID
    public let protectionID: UUID
    public let sampledAtMilliseconds: Int64
    public let uploadTotal: UInt64
    public let downloadTotal: UInt64
    public let upBytesPerSecond: Double?
    public let downBytesPerSecond: Double?
    public let connections: [SystemTrafficConnection]
    public let totalConnectionCount: UInt64
    public let isTruncated: Bool

    public init(requestID: UUID, serviceInstanceID: UUID, leaseID: UUID, generationID: UUID, protectionID: UUID,
                sampledAtMilliseconds: Int64, uploadTotal: UInt64, downloadTotal: UInt64,
                upBytesPerSecond: Double? = nil, downBytesPerSecond: Double? = nil,
                connections: [SystemTrafficConnection], totalConnectionCount: UInt64, isTruncated: Bool) throws {
        self.requestID = requestID; self.serviceInstanceID = serviceInstanceID; self.leaseID = leaseID
        self.generationID = generationID; self.protectionID = protectionID; self.sampledAtMilliseconds = sampledAtMilliseconds
        self.uploadTotal = uploadTotal; self.downloadTotal = downloadTotal
        self.upBytesPerSecond = upBytesPerSecond; self.downBytesPerSecond = downBytesPerSecond
        self.connections = connections; self.totalConnectionCount = totalConnectionCount; self.isTruncated = isTruncated
        try validate()
    }

    /// Convenience binding for the trusted read handler; not a root/capture proof builder.
    public init(for read: AuthorizedSystemTrafficRead,
                sampledAtMilliseconds: Int64 = Int64(Date().timeIntervalSince1970 * 1_000),
                uploadTotal: UInt64, downloadTotal: UInt64, upBytesPerSecond: Double? = nil, downBytesPerSecond: Double? = nil,
                connections: [SystemTrafficConnection], totalConnectionCount: UInt64, isTruncated: Bool) throws {
        try self.init(requestID: read.requestID, serviceInstanceID: read.serviceInstanceID, leaseID: read.leaseID,
            generationID: read.generationID, protectionID: read.protectionID, sampledAtMilliseconds: sampledAtMilliseconds,
            uploadTotal: uploadTotal, downloadTotal: downloadTotal, upBytesPerSecond: upBytesPerSecond,
            downBytesPerSecond: downBytesPerSecond, connections: connections, totalConnectionCount: totalConnectionCount, isTruncated: isTruncated)
    }

    func validate(nowMilliseconds now: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)) throws {
        guard now >= 0, sampledAtMilliseconds >= 0,
              sampledAtMilliseconds >= now - SystemTrafficLimits.maximumSampleAgeMilliseconds,
              sampledAtMilliseconds <= now || sampledAtMilliseconds - now <= SystemTrafficLimits.maximumFutureSkewMilliseconds,
              connections.count <= SystemTrafficLimits.maximumConnections,
              Set(connections.map(\.id)).count == connections.count,
              totalConnectionCount >= UInt64(connections.count),
              isTruncated == (totalConnectionCount > UInt64(connections.count)),
              upBytesPerSecond.map({ $0.isFinite && $0 >= 0 }) != false,
              downBytesPerSecond.map({ $0.isFinite && $0 >= 0 }) != false else { throw SystemAccessError.invalidMessage }
        for connection in connections { try connection.validate() }
    }

    func matches(_ read: AuthorizedSystemTrafficRead) -> Bool {
        requestID == read.requestID && serviceInstanceID == read.serviceInstanceID && leaseID == read.leaseID &&
        generationID == read.generationID && protectionID == read.protectionID
    }
}

public enum SystemProxyProbeLimits {
    public static let maximumLatencyMilliseconds = 60_000
    public static let maximumReceiptAgeMilliseconds: Int64 = 5_000
    public static let maximumFutureSkewMilliseconds: Int64 = 1_000
}

/// Root-authenticated response DATA, not capture or mutation authority. It describes only a successful
/// probe of the backend's applied default proxy against its fixed HTTPS Google204 target. No skipped
/// result exists: non-proxy defaults must be rejected. Consumers must match proxyID to their frozen
/// selected default and still require ordinary-traffic/capture proof before indicating system success.
public struct SystemProxyProbeReceipt: Codable, Equatable, Sendable {
    public let requestID: UUID
    public let serviceInstanceID: UUID
    public let leaseID: UUID
    public let generationID: UUID
    public let protectionID: UUID
    public let proxyID: UUID
    public let latencyMilliseconds: Int
    public let checkedAtMilliseconds: Int64

    public init(requestID: UUID, serviceInstanceID: UUID, leaseID: UUID, generationID: UUID, protectionID: UUID,
                proxyID: UUID, latencyMilliseconds: Int, checkedAtMilliseconds: Int64) throws {
        self.requestID = requestID; self.serviceInstanceID = serviceInstanceID; self.leaseID = leaseID
        self.generationID = generationID; self.protectionID = protectionID; self.proxyID = proxyID
        self.latencyMilliseconds = latencyMilliseconds; self.checkedAtMilliseconds = checkedAtMilliseconds
        try validate()
    }
    public init(for probe: AuthorizedSystemProxyProbe, proxyID: UUID, latencyMilliseconds: Int,
                checkedAtMilliseconds: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)) throws {
        try self.init(requestID: probe.requestID, serviceInstanceID: probe.serviceInstanceID, leaseID: probe.leaseID,
            generationID: probe.generationID, protectionID: probe.protectionID, proxyID: proxyID,
            latencyMilliseconds: latencyMilliseconds, checkedAtMilliseconds: checkedAtMilliseconds)
    }
    func validate(nowMilliseconds now: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)) throws {
        guard (0...SystemProxyProbeLimits.maximumLatencyMilliseconds).contains(latencyMilliseconds),
              now >= 0, checkedAtMilliseconds >= 0,
              checkedAtMilliseconds >= now - SystemProxyProbeLimits.maximumReceiptAgeMilliseconds,
              checkedAtMilliseconds <= now || checkedAtMilliseconds - now <= SystemProxyProbeLimits.maximumFutureSkewMilliseconds else {
            throw SystemAccessError.invalidMessage
        }
    }
    func matches(_ probe: AuthorizedSystemProxyProbe) -> Bool {
        requestID == probe.requestID && serviceInstanceID == probe.serviceInstanceID && leaseID == probe.leaseID &&
        generationID == probe.generationID && protectionID == probe.protectionID
    }
}

private func validTrafficText(_ value: String, maximum: Int) -> Bool {
    value.utf8.count <= maximum && !value.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 })
}
