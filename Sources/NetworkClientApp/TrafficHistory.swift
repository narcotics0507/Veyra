import Foundation
import NetworkRuntime

/// A bounded, memory-only view of actual service-processed samples, never browsing history.
struct TrafficHistory: Equatable, Sendable {
    struct Sample: Identifiable, Equatable, Sendable {
        var id: Date { sampledAt }
        let sampledAt: Date
        let uploadTotal: UInt64
        let downloadTotal: UInt64
        let uploadRate: Double?
        let downloadRate: Double?
    }

    enum Freshness: Equatable, Sendable {
        case waiting, current, unknown
    }

    static let capacity = 120
    private(set) var samples: [Sample] = []
    private(set) var connections: [RuntimeConnection] = []
    private(set) var freshness: Freshness = .waiting
    private(set) var generationID: UUID?
    private(set) var totalConnectionCount: UInt64?
    private(set) var connectionListTruncated = false

    var latest: Sample? { samples.last }

    func connectionSummary(displayedCount: Int, filtered: Bool = false) -> String {
        let total = totalConnectionCount ?? UInt64(connections.count)
        if connectionListTruncated {
            let prefix = filtered ? "筛选后 \(displayedCount) 条 · " : ""
            return "\(prefix)已返回 \(connections.count) / \(total) 个当前连接（列表已截断）"
        }
        return filtered ? "筛选后 \(displayedCount) / \(total) 个当前连接" : "\(total) 个当前连接"
    }

    @discardableResult
    mutating func record(_ snapshot: RuntimeTrafficSnapshot, generationID: UUID?) -> Bool {
        if let total = snapshot.totalConnectionCount {
            guard total >= UInt64(snapshot.connections.count),
                  snapshot.connectionListTruncated == (total > UInt64(snapshot.connections.count)) else { return false }
        } else if snapshot.connectionListTruncated { return false }
        let changedGeneration = !samples.isEmpty && self.generationID != generationID
        // An old reply with lower counters is not evidence of a new counter baseline.
        if !changedGeneration, let latest, snapshot.sampledAt <= latest.sampledAt { return false }
        let resetCounters = latest.map {
            snapshot.uploadTotal < $0.uploadTotal || snapshot.downloadTotal < $0.downloadTotal
        } ?? false
        if changedGeneration || resetCounters { reset() }
        self.generationID = generationID
        samples.append(Sample(
            sampledAt: snapshot.sampledAt,
            uploadTotal: snapshot.uploadTotal,
            downloadTotal: snapshot.downloadTotal,
            uploadRate: changedGeneration || resetCounters ? nil : Self.validRate(snapshot.upBytesPerSecond),
            downloadRate: changedGeneration || resetCounters ? nil : Self.validRate(snapshot.downBytesPerSecond)
        ))
        if samples.count > Self.capacity { samples.removeFirst(samples.count - Self.capacity) }
        connections = snapshot.connections
        totalConnectionCount = snapshot.totalConnectionCount
        connectionListTruncated = snapshot.connectionListTruncated
        freshness = .current
        return true
    }

    /// A transient monitoring failure says nothing about the proxy's connectivity.
    /// Keep the last known sample, but do not present it as a fresh measurement.
    mutating func markUnavailable() { freshness = .unknown }

    mutating func reset() {
        samples.removeAll(keepingCapacity: true)
        connections.removeAll(keepingCapacity: true)
        generationID = nil
        totalConnectionCount = nil
        connectionListTruncated = false
        freshness = .waiting
    }

    private static func validRate(_ value: Double?) -> Double? {
        guard let value, value.isFinite, value >= 0 else { return nil }
        return value
    }
}
