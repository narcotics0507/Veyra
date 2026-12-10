import Foundation
import NetworkRuntime

/// Synthetic, memory-only checks. Does not instantiate AppStore or touch a local service.
enum TrafficHistoryChecks {
    @discardableResult
    static func run() throws -> Int {
        var passed: [String] = []
        let generation = UUID()
        let origin = Date(timeIntervalSince1970: 1_700_000_000)
        func snapshot(_ second: Int, upload: UInt64, download: UInt64, up: Double? = nil, down: Double? = nil, connections: [RuntimeConnection] = []) -> RuntimeTrafficSnapshot {
            RuntimeTrafficSnapshot(sampledAt: origin.addingTimeInterval(Double(second)), uploadTotal: upload, downloadTotal: download, upBytesPerSecond: up, downBytesPerSecond: down, connections: connections)
        }
        func require(_ value: @autoclosure () -> Bool, _ name: String) throws {
            guard value() else { throw Failure(name: name) }
        }
        var history = TrafficHistory()
        try require(history.samples.isEmpty && history.freshness == .waiting, "starts empty, not zero-filled")
        history.record(snapshot(0, upload: 900, download: 1800), generationID: generation)
        try require(history.latest?.sampledAt == origin && history.latest?.uploadTotal == 900, "keeps original sample date and counters")
        try require(history.latest?.uploadRate == nil && history.latest?.downloadRate == nil, "nil rate stays unknown")
        passed.append("traffic history: actual dates/counters; nil stays unknown")

        let connection = RuntimeConnection(id: "synthetic", host: "fixture.invalid", destination: "192.0.2.1", port: 443, process: "Synthetic app", rule: "Synthetic rule", chain: ["Synthetic route"], upload: 100, download: 200)
        history.record(snapshot(1, upload: 1000, download: 2000, up: 100, down: 200, connections: [connection]), generationID: generation)
        try require(history.latest?.uploadRate == 100 && history.connections == [connection], "records actual rates and latest connections")
        let savedSamples = history.samples
        history.markUnavailable()
        try require(history.samples == savedSamples && history.connections == [connection] && history.freshness == .unknown, "transient errors preserve last sample and mark unknown")
        history.record(snapshot(2, upload: 1000, download: 2000, up: 0, down: 0), generationID: generation)
        try require(history.latest?.uploadRate == 0 && history.latest?.downloadRate == 0 && history.freshness == .current, "actual zero remains valid and successful sampling restores freshness")
        try require(history.connections.isEmpty, "latest connections replace the previous snapshot")
        passed.append("traffic history: transient errors preserve data; actual zero is valid")

        history.record(snapshot(3, upload: 1001, download: 2001, up: .nan, down: .infinity), generationID: generation)
        try require(history.latest?.uploadRate == nil && history.latest?.downloadRate == nil, "nonfinite rates never become chart values")
        history.record(snapshot(4, upload: 1002, download: 2002, up: -1, down: -.infinity), generationID: generation)
        try require(history.latest?.uploadRate == nil && history.latest?.downloadRate == nil, "negative rates never become zero")
        passed.append("traffic history: rejects NaN, infinity and negative rates")

        let beforeOldReply = history.samples
        history.record(snapshot(1, upload: 1, download: 1, up: 1, down: 1), generationID: generation)
        history.record(snapshot(4, upload: 1, download: 1), generationID: generation)
        try require(history.samples == beforeOldReply, "old or duplicate replies do not reset current counters")
        history.record(snapshot(5, upload: 1, download: 2003, up: 7, down: 8), generationID: generation)
        try require(history.samples.count == 1 && history.latest?.uploadTotal == 1 && history.latest?.uploadRate == nil, "one counter decreasing resets the series and rate baseline")
        let nextGeneration = UUID()
        history.record(snapshot(6, upload: 5000, download: 6000, up: 7, down: 8), generationID: nextGeneration)
        try require(history.samples.count == 1 && history.generationID == nextGeneration && history.latest?.downloadRate == nil, "generation changes reset even when counters increase")
        history.record(snapshot(7, upload: 6000, download: 7000), generationID: nil)
        try require(history.samples.count == 1 && history.generationID == nil, "losing generation identity resets the series")
        passed.append("traffic history: generation/counter reset; duplicate/out-of-order safety")

        history.reset()
        for second in 0..<145 {
            history.record(snapshot(second, upload: UInt64(second), download: UInt64(second * 2), up: 1, down: 2), generationID: generation)
        }
        try require(history.samples.count == TrafficHistory.capacity && history.samples.count == 120, "history capped at 120")
        try require(history.samples.first?.sampledAt == origin.addingTimeInterval(25) && history.latest?.sampledAt == origin.addingTimeInterval(144), "cap retains newest actual samples in order")
        history.reset()
        try require(history.samples.isEmpty && history.connections.isEmpty && history.generationID == nil && history.freshness == .waiting, "stop/monitor-off reset removes all monitoring data")
        passed.append("traffic history: bounded 120-sample ring; full reset")
        return passed.count
    }

    private struct Failure: LocalizedError {
        let name: String
        var errorDescription: String? { "TrafficHistory check failed: \(name)" }
    }
}
