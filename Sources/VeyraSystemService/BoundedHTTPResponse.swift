import Foundation

/// One bounded HTTP/1 response, not a general HTTP proxy. Handles arbitrary packet/chunk boundaries;
/// decoded JSON is never inferred from lines beginning with '{' or from an incomplete stream.
struct BoundedHTTPResponse {
    private enum Framing { case pending, length(Int), chunks, untilEOF, done }
    private enum ChunkState { case size, payload(Int), terminator, trailers }
    private var framing: Framing = .pending
    private var chunk: ChunkState = .size
    private var pending = Data()
    private var body = Data()
    private var wireBytes = 0
    private var trailerBytes = 0
    private var trailers = 0
    static let maximumBody = 2 * 1024 * 1024
    private static let maximumHeader = 16 * 1024
    private let crlf = Data([13, 10])

    mutating func append(_ bytes: Data) throws -> Data? {
        guard bytes.count <= Self.maximumBody + 65_536 - wireBytes else { throw ServiceFailure.controllerUnavailable }
        wireBytes += bytes.count; pending.append(bytes)
        return try consume(eof: false)
    }
    mutating func finish() throws -> Data {
        guard let result = try consume(eof: true) else { throw ServiceFailure.controllerUnavailable }; return result
    }
    private mutating func consume(eof: Bool) throws -> Data? {
        if case .pending = framing {
            guard let end = pending.range(of: Data([13, 10, 13, 10])) else {
                guard pending.count <= Self.maximumHeader, !eof else { throw ServiceFailure.controllerUnavailable }; return nil
            }
            guard end.upperBound - pending.startIndex <= Self.maximumHeader,
                  let header = String(data: pending[..<end.lowerBound], encoding: .ascii) else { throw ServiceFailure.controllerUnavailable }
            let lines = header.components(separatedBy: "\r\n")
            guard let first = lines.first, first.hasPrefix("HTTP/1.1 200 ") || first.hasPrefix("HTTP/1.0 200 "),
                  lines.count <= 65 else { throw ServiceFailure.controllerUnavailable }
            var fields: [String: String] = [:]
            for line in lines.dropFirst() {
                let (name, value) = try field(line)
                guard fields[name] == nil else { throw ServiceFailure.controllerUnavailable }
                fields[name] = value
            }
            guard fields["content-encoding"] == nil || fields["content-encoding"] == "identity" else { throw ServiceFailure.controllerUnavailable }
            if let transfer = fields["transfer-encoding"] {
                guard transfer.lowercased() == "chunked", fields["content-length"] == nil else { throw ServiceFailure.controllerUnavailable }
                framing = .chunks
            } else if let length = fields["content-length"] {
                guard !length.isEmpty, length.utf8.allSatisfy({ (48...57).contains($0) }),
                      let parsed = Int(length), parsed <= Self.maximumBody else { throw ServiceFailure.controllerUnavailable }
                framing = .length(parsed)
            } else { framing = .untilEOF }
            pending.removeSubrange(..<end.upperBound)
        }
        switch framing {
        case .length(let size):
            guard pending.count <= size - body.count else { throw ServiceFailure.controllerUnavailable }
            body.append(pending); pending.removeAll(keepingCapacity: true)
            if body.count == size { framing = .done; return body }
        case .untilEOF:
            try consumeBytes(pending.count)
            if eof { framing = .done; return body }
        case .chunks:
            while true {
                switch chunk {
                case .size:
                    guard let end = pending.range(of: crlf) else {
                        guard pending.count <= 128, !eof else { throw ServiceFailure.controllerUnavailable }; return nil
                    }
                    guard end.lowerBound - pending.startIndex <= 128,
                          let line = String(data: pending[..<end.lowerBound], encoding: .ascii) else { throw ServiceFailure.controllerUnavailable }
                    let size = line.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)[0]
                    guard !size.isEmpty, size.count <= 8,
                          size.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
                          let value = Int(size, radix: 16), value <= Self.maximumBody - body.count else { throw ServiceFailure.controllerUnavailable }
                    pending.removeSubrange(..<end.upperBound)
                    chunk = value == 0 ? .trailers : .payload(value)
                case .payload(let remaining):
                    let count = min(remaining, pending.count)
                    try consumeBytes(count)
                    if count < remaining { chunk = .payload(remaining - count); if eof { throw ServiceFailure.controllerUnavailable }; return nil }
                    chunk = .terminator
                case .terminator:
                    guard pending.count >= 2 else { if eof { throw ServiceFailure.controllerUnavailable }; return nil }
                    guard pending.prefix(2) == crlf else { throw ServiceFailure.controllerUnavailable }
                    pending.removeFirst(2); chunk = .size
                case .trailers:
                    guard let end = pending.range(of: crlf) else {
                        guard pending.count + trailerBytes <= Self.maximumHeader, !eof else { throw ServiceFailure.controllerUnavailable }; return nil
                    }
                    trailerBytes += end.upperBound - pending.startIndex
                    guard trailerBytes <= Self.maximumHeader, trailers < 32 else { throw ServiceFailure.controllerUnavailable }
                    if end.lowerBound == pending.startIndex {
                        pending.removeFirst(2)
                        guard pending.isEmpty else { throw ServiceFailure.controllerUnavailable }
                        framing = .done; return body
                    }
                    guard let line = String(data: pending[..<end.lowerBound], encoding: .ascii) else { throw ServiceFailure.controllerUnavailable }
                    let (name, _) = try field(line)
                    guard !["content-length", "transfer-encoding", "content-encoding"].contains(name) else { throw ServiceFailure.controllerUnavailable }
                    pending.removeSubrange(..<end.upperBound); trailers += 1
                }
            }
        case .done: guard pending.isEmpty else { throw ServiceFailure.controllerUnavailable }; return body
        case .pending: break
        }
        if eof { throw ServiceFailure.controllerUnavailable }; return nil
    }
    private mutating func consumeBytes(_ count: Int) throws {
        guard count <= Self.maximumBody - body.count else { throw ServiceFailure.controllerUnavailable }
        body.append(pending.prefix(count)); pending.removeFirst(count)
    }
    private func field(_ line: String) throws -> (String, String) {
        guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else { throw ServiceFailure.controllerUnavailable }
        let name = String(line[..<colon]).lowercased()
        guard name.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }) else { throw ServiceFailure.controllerUnavailable }
        let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        guard value.utf8.allSatisfy({ $0 == 9 || (32...126).contains($0) }) else { throw ServiceFailure.controllerUnavailable }
        return (name, value)
    }
}

extension BoundedHTTPResponse {
    /// CPU-only fixtures used by the non-root self-check command. No sockets or privileged paths.
    static func runPureChecks() throws {
        let body = Data("{\n\"uploadTotal\":17,\n\"connections\":[]}".utf8)
        let lengthHeader = Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\n\r\n".utf8)
        var chunked = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".utf8)
        // An actual JSON key is deliberately split across DIFFERENT HTTP chunks.
        for part in [Data(body.prefix(7)), Data(body.dropFirst(7).prefix(3)), Data(body.dropFirst(10))] {
            chunked.append(Data((String(part.count, radix: 16) + "\r\n").utf8)); chunked.append(part)
            chunked.append(Data("\r\n".utf8))
        }
        chunked.append(Data("0\r\nX-Root-Check: fixed\r\n\r\n".utf8))
        let untilEOF = Data("HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n".utf8) + body
        for wire in [lengthHeader + body, chunked, untilEOF] {
            for strideSize in [1, 2, 7, 23, 16_384] {
                var parser = Self(), result: Data?
                for offset in stride(from: 0, to: wire.count, by: strideSize) {
                    let packet = Data(wire[offset..<min(offset + strideSize, wire.count)])
                    if let complete = try parser.append(packet) { result = complete }
                }
                let finished = try parser.finish()
                guard (result ?? finished) == body, finished == body else { throw ServiceFailure.backendProofUnavailable }
            }
        }
        let delay = Data("{\"delay\":0}".utf8)
        let delayWire = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"de\r\n7\r\nlay\":0}\r\n0\r\n\r\n".utf8)
        var delayParser = Self(), delayResult: Data?
        for byte in delayWire { if let complete = try delayParser.append(Data([byte])) { delayResult = complete } }
        guard delayResult == delay, try delayParser.finish() == delay else { throw ServiceFailure.backendProofUnavailable }
        let invalid = [
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n",
            "HTTP/1.1 500 Fail\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nG\r\n{}\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}smuggled",
            "HTTP/1.1 200 OK\r\nContent-Len",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 1\r\n\r\n"
        ]
        for wire in invalid {
            do {
                var parser = Self(); _ = try parser.append(Data(wire.utf8)); _ = try parser.finish()
                throw ServiceFailure.backendProofUnavailable
            } catch ServiceFailure.backendProofUnavailable { throw ServiceFailure.backendProofUnavailable }
            catch { /* expected bounded framing rejection */ }
        }
    }
}
