import Darwin
import Foundation
import NetworkPolicy

public enum SubscriptionInputError: String, Error, Sendable, LocalizedError {
    case missingURL, invalidURL, requiresHTTPS, invalidName, urlInName

    public var errorDescription: String? {
        switch self {
        case .missingURL: "请在订阅地址栏填写完整的 HTTPS 链接。"
        case .invalidURL: "订阅地址格式无效。请检查主机名、端口或多余字符；地址不能包含用户名、密码或片段。"
        case .requiresHTTPS: "添加订阅需要 HTTPS 地址，不会自动更改链接协议。"
        case .invalidName: "订阅名称应为不超过 256 字节的普通文字，不包含链接或不可见字符。"
        case .urlInName: "订阅链接似乎填在了名称栏，请移到上方的安全地址栏。"
        }
    }

    public var safeDiagnosticText: String { "stage=input reason=\(rawValue) requestStarted=false" }
}

public struct ValidatedSubscriptionInput: Sendable, CustomStringConvertible, CustomReflectable {
    public let displayName: String
    private let address: URL

    fileprivate init(displayName: String, address: URL) { self.displayName = displayName; self.address = address }
    public func urlValue() -> URL { address }
    public var description: String { "ValidatedSubscriptionInput(redacted)" }
    public var customMirror: Mirror { Mirror(self, children: ["value": "redacted"]) }
}

public enum SubscriptionInput {
    public static func looksLikeURL(_ text: String) -> Bool {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.contains("://") || value.lowercased().hasPrefix("www.") || value.contains("?") || value.contains("#") || value.contains("@")
            || (value.contains("/") && value.split(separator: "/").first?.contains(".") == true)
    }

    public static func validate(name: String, url: String, allowInsecureHTTP: Bool = false) throws -> ValidatedSubscriptionInput {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !looksLikeURL(name) else { throw SubscriptionInputError.urlInName }
        let address = try validateURL(url, allowInsecureHTTP: allowInsecureHTTP)
        let displayName = name.isEmpty ? (address.host ?? "") : name
        guard SubscriptionSource.isValidDisplayName(displayName) else { throw SubscriptionInputError.invalidName }
        return ValidatedSubscriptionInput(displayName: displayName, address: address)
    }

    public static func validateURL(_ text: String, allowInsecureHTTP: Bool = false) throws -> URL {
        // Trim only surrounding paste whitespace; never decode or rebuild opaque query values.
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { throw SubscriptionInputError.missingURL }
        guard value.utf8.count <= 16_384, !value.unicodeScalars.contains(where: {
            switch $0.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: return true
            default: return CharacterSet.whitespacesAndNewlines.contains($0)
            }
        }), let url = URL(string: value, encodingInvalidCharacters: false),
              let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme),
              url.user == nil, url.password == nil, url.fragment == nil,
              validAuthority(value, scheme: scheme),
              let host = url.host, validHost(host), (1...65_535).contains(url.port ?? (scheme == "https" ? 443 : 80)) else {
            throw SubscriptionInputError.invalidURL
        }
        guard scheme == "https" || allowInsecureHTTP else { throw SubscriptionInputError.requiresHTTPS }
        return url
    }

    private static func validAuthority(_ value: String, scheme: String) -> Bool {
        guard let delimiter = value.range(of: "://"), value[..<delimiter.lowerBound].lowercased() == scheme else { return false }
        let authority = value[delimiter.upperBound...].prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        guard !authority.isEmpty, !authority.contains("@") else { return false }
        if authority.first == "[" {
            guard let end = authority.firstIndex(of: "]") else { return false }
            let literal = String(authority[authority.index(after: authority.startIndex)..<end])
            var address = in6_addr()
            guard literal.contains(":"), literal.withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else { return false }
            let suffix = authority[authority.index(after: end)...]
            return suffix.isEmpty || (suffix.first == ":" && validPort(suffix.dropFirst()))
        }
        guard !authority.contains("["), !authority.contains("]") else { return false }
        let parts = authority.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2, let host = parts.first, validHost(String(host)) else { return false }
        return parts.count == 1 || validPort(parts[1])
    }

    private static func validPort(_ text: Substring) -> Bool {
        !text.isEmpty && text.utf8.allSatisfy { (48...57).contains($0) } && Int(text).map { (1...65_535).contains($0) } == true
    }

    private static func validHost(_ value: String) -> Bool {
        let host = value.hasPrefix("[") && value.hasSuffix("]") ? String(value.dropFirst().dropLast()) : value
        guard !host.isEmpty, host.utf8.count <= 253, host.utf8.allSatisfy({ $0 < 128 }) else { return false }
        if host.contains(":") {
            var address = in6_addr()
            return host.withCString { inet_pton(AF_INET6, $0, &address) } == 1
        }
        if host.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 }) {
            let parts = host.split(separator: ".", omittingEmptySubsequences: false)
            return parts.count == 4 && parts.allSatisfy { part in
                !part.isEmpty && (part.count == 1 || part.first != "0") && Int(part).map { (0...255).contains($0) } == true
            }
        }
        let name = host.hasSuffix(".") ? String(host.dropLast()) : host
        return name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-"
                && label.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }
    }
}
