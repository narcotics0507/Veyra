import Foundation
import NetworkPolicy

public struct FetchedSubscription: Sendable, CustomStringConvertible, CustomReflectable {
    public let body: String
    public let displayHost: String
    public var description: String { "FetchedSubscription(redacted)" }
    public var customMirror: Mirror { Mirror(self, children: ["value": "redacted"]) }
    init(body: String, displayHost: String) { self.body = body; self.displayHost = displayHost }
}

public enum SubscriptionFetchError: Error, Sendable, Equatable, LocalizedError {
    case invalidURL, responseTooLarge, invalidResponse, invalidEncoding, failed, timedOut, cancelled
    case redirectRequiresConfirmation(host: String)
    case insecureRedirect, tooManyRedirects
    public var errorDescription: String? {
        switch self {
        case .invalidURL: "订阅地址无效，仅支持 HTTP 或 HTTPS。"
        case .responseTooLarge: "订阅响应超过 2 MiB 限制。"
        case .invalidResponse: "订阅服务返回了无效响应。"
        case .invalidEncoding: "订阅响应不是有效的 UTF-8 文本。"
        case .failed: "无法获取订阅，请检查网络后重试。"
        case .timedOut: "获取订阅超时，请稍后重试。"
        case .cancelled: "已取消获取订阅。"
        case .redirectRequiresConfirmation: "订阅重定向到其他来源，需要确认。"
        case .insecureRedirect: "已拒绝从 HTTPS 降级到 HTTP 的重定向。"
        case .tooManyRedirects: "订阅重定向次数过多。"
        }
    }
}

public enum SubscriptionFetcher {
    /// Automatic identifies only Veyra; explicit Mihomo adds a format-compatibility marker.
    /// Accept advertises native YAML/link text and JSON (which the importer diagnoses), never HTML.
    /// A fetch performs one request chain only: no UA retries or external format converters.
    public static func fetch(url: URL, allowCrossOriginRedirects: Bool = false, format: SubscriptionFormat = .automatic) async throws -> FetchedSubscription {
        guard let origin = SubscriptionOrigin(url), url.user == nil, url.password == nil else { throw SubscriptionFetchError.invalidURL }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 20
        configuration.timeoutIntervalForResource = 30
        // Deliberately leave connectionProxyDictionary untouched: honor the current OS proxy.
        let delegate = SubscriptionRedirectGuard(origin: origin, allowCrossOrigin: allowCrossOriginRedirects)
        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
            request.setValue(format == .mihomo ? "Veyra/0.5.0 (Mihomo-compatible; Clash.Meta-compatible)" : "Veyra/0.5.0", forHTTPHeaderField: "User-Agent")
            request.setValue("application/yaml, text/yaml, text/plain, application/json;q=0.8, application/octet-stream;q=0.5", forHTTPHeaderField: "Accept")
            let (bytes, response) = try await session.bytes(for: request)
            if let failure = delegate.failure { throw failure }
            guard let response = response as? HTTPURLResponse, (200...299).contains(response.statusCode) else { throw SubscriptionFetchError.invalidResponse }
            let limit = 2 * 1_024 * 1_024
            guard response.expectedContentLength <= limit else { throw SubscriptionFetchError.responseTooLarge }
            var body = Data()
            body.reserveCapacity(min(max(Int(response.expectedContentLength), 0), limit))
            // URLSession yields decompressed response bytes. Bound that stream, not just Content-Length.
            for try await byte in bytes {
                try Task.checkCancellation()
                guard body.count < limit else { throw SubscriptionFetchError.responseTooLarge }
                body.append(byte)
            }
            guard let text = String(data: body, encoding: .utf8) else { throw SubscriptionFetchError.invalidEncoding }
            return FetchedSubscription(body: text, displayHost: origin.host)
        } catch {
            if let failure = delegate.failure { throw failure }
            if let error = error as? SubscriptionFetchError { throw error }
            if error is CancellationError { throw SubscriptionFetchError.cancelled }
            if let error = error as? URLError {
                if error.code == .timedOut { throw SubscriptionFetchError.timedOut }
                if error.code == .cancelled { throw SubscriptionFetchError.cancelled }
            }
            // Never forward NSError/URLError: their userInfo/descriptions may include the complete secret URL.
            throw SubscriptionFetchError.failed
        }
    }
}

struct SubscriptionOrigin: Equatable, Sendable {
    let scheme: String
    let host: String
    let port: Int
    init?(_ url: URL) {
        guard (try? SubscriptionInput.validateURL(url.absoluteString, allowInsecureHTTP: true)) != nil,
              let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme), let host = url.host?.lowercased(), !host.isEmpty, host.utf8.count <= 253,
              host.unicodeScalars.allSatisfy({ CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-:[]").contains($0) }), (url.port ?? 1) > 0, (url.port ?? 1) <= 65535 else { return nil }
        self.scheme = scheme; self.host = host; self.port = url.port ?? (scheme == "https" ? 443 : 80)
    }

    func redirectRejection(for url: URL, responseScheme: String?, allowCrossOrigin: Bool) -> SubscriptionFetchError? {
        guard let destination = SubscriptionOrigin(url), url.user == nil, url.password == nil else { return .invalidURL }
        if (responseScheme?.lowercased() == "https" || scheme == "https") && destination.scheme == "http" { return .insecureRedirect }
        if destination != self && !allowCrossOrigin { return .redirectRequiresConfirmation(host: destination.host) }
        return nil
    }
}

private final class SubscriptionRedirectGuard: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let origin: SubscriptionOrigin
    private let allowCrossOrigin: Bool
    private let lock = NSLock()
    private var rejection: SubscriptionFetchError?
    private var redirectCount = 0
    var failure: SubscriptionFetchError? { lock.withLock { rejection } }
    init(origin: SubscriptionOrigin, allowCrossOrigin: Bool) { self.origin = origin; self.allowCrossOrigin = allowCrossOrigin }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        let accepted = lock.withLock { () -> Bool in
            redirectCount += 1
            guard redirectCount <= 5 else { rejection = .tooManyRedirects; return false }
            guard let url = request.url else { rejection = .invalidURL; return false }
            if let error = origin.redirectRejection(for: url, responseScheme: response.url?.scheme, allowCrossOrigin: allowCrossOrigin) {
                rejection = error; return false
            }
            return true
        }
        completionHandler(accepted ? request : nil)
    }
}
