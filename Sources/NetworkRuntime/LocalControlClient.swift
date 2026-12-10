import Foundation
import NetworkPolicy

/// This value never crosses public APIs, logs, or the host IPC boundary.
struct LocalControlAccess: Decodable, Sendable {
    let port: Int
    let secret: String

    static func load(generation: PreparedGeneration, root: URL) throws -> LocalControlAccess {
        guard let port = generation.listeners.controllerPort, generation.controlAccessPath != nil else { throw EngineRuntimeError.controlUnavailable }
        let data = try PrivateRuntimePaths.readControlAccess(generation, root: root)
        guard let value = try? JSONDecoder().decode(Self.self, from: data), value.port == port,
              (1024...65535).contains(port), (16...1024).contains(value.secret.utf8.count),
              value.secret.utf8.allSatisfy({ (33...126).contains($0) }) else { throw EngineRuntimeError.controlUnavailable }
        return value
    }
}

struct LocalControlClient: Sendable {
    let access: LocalControlAccess
    static let maximumResponseBytes = 2 * 1024 * 1024

    func connections() async throws -> ControlConnectionsResponse {
        let data = try await get(path: "/connections")
        do { return try JSONDecoder().decode(ControlConnectionsResponse.self, from: data) }
        catch let error as EngineRuntimeError { throw error }
        catch { throw EngineRuntimeError.controlResponseInvalid }
    }

    func delay(proxyID: UUID, url: URL, expectedStatus: Int? = nil) async throws -> Int {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              ["http", "https"].contains(components.scheme?.lowercased() ?? ""),
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              url.absoluteString.utf8.count <= 4096 else { throw EngineRuntimeError.invalidRequest }
        var query = [URLQueryItem(name: "url", value: url.absoluteString), URLQueryItem(name: "timeout", value: "5000")]
        if let expectedStatus { query.append(URLQueryItem(name: "expected", value: String(expectedStatus))) }
        let data = try await get(path: "/proxies/proxy-\(proxyID.uuidString.lowercased())/delay", query: query, timeout: 7, testingProxy: true)
        struct Delay: Decodable { let delay: Int }
        guard let response = try? JSONDecoder().decode(Delay.self, from: data), response.delay >= 0 else { throw EngineRuntimeError.controlResponseInvalid }
        return response.delay
    }

    func reload(_ config: Data) async throws {
        guard let payload = String(data: config, encoding: .utf8) else { throw EngineRuntimeError.validationFailed }
        struct Input: Encodable { let payload: String }
        let body = try JSONEncoder().encode(Input(payload: payload))
        _ = try await get(path: "/configs", timeout: 5, reloadBody: body)
    }

    private func get(path: String, query: [URLQueryItem] = [], timeout: TimeInterval = 3, testingProxy: Bool = false,
                     reloadBody: Data? = nil) async throws -> Data {
        var components = URLComponents()
        components.scheme = "http"; components.host = "127.0.0.1"; components.port = access.port
        components.path = path; components.queryItems = query.isEmpty ? nil : query
        guard let url = components.url else { throw EngineRuntimeError.invalidRequest }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        request.httpMethod = reloadBody == nil ? "GET" : "PUT"
        request.httpBody = reloadBody
        if reloadBody != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        request.setValue("Bearer " + access.secret, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let configuration = URLSessionConfiguration.ephemeral
        // An explicit empty proxy dictionary overrides the system proxy/PAC configuration.
        configuration.connectionProxyDictionary = [:]
        configuration.urlCache = nil; configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil; configuration.httpShouldSetCookies = false
        configuration.waitsForConnectivity = false
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: configuration, delegate: LocalControlRedirectRefuser(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            try Task.checkCancellation()
            let (bytes, response) = try await session.bytes(for: request)
            guard let response = response as? HTTPURLResponse else { throw EngineRuntimeError.controlUnavailable }
            if testingProxy {
                if response.statusCode == 504 { throw EngineRuntimeError.proxyProbeTimedOut }
                if response.statusCode == 503 { throw EngineRuntimeError.proxyProbeUnsuccessful }
            }
            if reloadBody != nil, response.statusCode == 400 { throw EngineRuntimeError.validationFailed }
            guard response.statusCode == (reloadBody == nil ? 200 : 204) else { throw EngineRuntimeError.controlUnavailable }
            guard response.expectedContentLength <= Int64(Self.maximumResponseBytes) else { throw EngineRuntimeError.controlResponseTooLarge }
            var data = Data()
            for try await byte in bytes {
                guard data.count < Self.maximumResponseBytes else { throw EngineRuntimeError.controlResponseTooLarge }
                data.append(byte)
            }
            return data
        } catch let error as EngineRuntimeError { throw error }
        catch is CancellationError { throw CancellationError() }
        catch let error as URLError where error.code == .cancelled && Task.isCancelled { throw CancellationError() }
        catch let error as URLError where error.code == .timedOut && testingProxy { throw EngineRuntimeError.proxyProbeTimedOut }
        catch { throw EngineRuntimeError.controlUnavailable }
    }
}

private final class LocalControlRedirectRefuser: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        // Never forward a bearer token, even to another loopback endpoint.
        completionHandler(nil)
    }
}
