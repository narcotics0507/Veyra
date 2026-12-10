import Foundation
import NetworkImport
import NetworkPolicy

extension ImportChecks {
    static func subscriptionInputChecks() throws {
        let text = "https://example.invalid/path/%2f?token=A%2Fb%2B%3D&repeat=1&repeat=2"
        let draft = try SubscriptionInput.validate(name: "  个人订阅  ", url: " \n" + text + "\t ")
        try require(draft.displayName == "个人订阅", "subscription name trims only outer whitespace")
        try require(draft.urlValue().absoluteString == text, "subscription preserves opaque path/query bytes and repeated parameters")
        let unnamed = try SubscriptionInput.validate(name: "", url: text)
        try require(unnamed.displayName == "example.invalid", "optional subscription name derives safe host")
        let ipv6 = try SubscriptionInput.validateURL("https://[::1]:8443/fixture")
        try require(ipv6.port == 8443, "subscription accepts strict IPv6 host and valid port")
        let explicitHTTP = try SubscriptionInput.validate(name: "local fixture", url: "http://127.0.0.1:18080/fixture", allowInsecureHTTP: true)
        try require(explicitHTTP.urlValue().scheme == "http", "explicit legacy HTTP policy remains testable without sending request")
        let boundary = try SubscriptionInput.validate(name: String(repeating: "订", count: 85), url: text)
        try require(boundary.displayName.utf8.count == 255, "subscription name bound counts UTF-8 bytes")

        let invalid: [(String, String, SubscriptionInputError)] = [
            (text, "", .urlInName),
            (text, "https://other.invalid/", .urlInName),
            ("www.example.invalid/k/private-token", "", .urlInName),
            ("example.invalid/k/private-token", "", .urlInName),
            ("name?private-token", text, .urlInName),
            ("ordinary", "", .missingURL),
            ("ordinary", "http://example.invalid/", .requiresHTTPS),
            ("ordinary", "https://user:private-token@example.invalid/", .invalidURL),
            ("ordinary", "https://@example.invalid/", .invalidURL),
            ("ordinary", "https://example.invalid:0/", .invalidURL),
            ("ordinary", "https://example.invalid:65536/", .invalidURL),
            ("ordinary", "https://example..invalid/", .invalidURL),
            ("ordinary", "https://-edge.invalid/", .invalidURL),
            ("ordinary", "https://127.001.0.1/", .invalidURL),
            ("ordinary", "https://[not-ipv6]/", .invalidURL),
            ("ordinary", "https://example.invalid/path with space", .invalidURL),
            ("ordinary", "https://example.invalid/%nothex", .invalidURL),
            ("ordinary", "https://example.invalid/?token=private\u{200B}value", .invalidURL),
            ("ordinary", "https://example.invalid/path\nheader", .invalidURL),
            ("ordinary", "https://example.invalid/path#private-token", .invalidURL),
            ("ordinary", "file:///private-token", .invalidURL),
            (String(repeating: "订", count: 86), text, .invalidName),
            ("private\u{200B}name", text, .invalidName)
        ]
        for (name, address, expected) in invalid {
            do {
                _ = try SubscriptionInput.validate(name: name, url: address)
                try require(false, "invalid subscription input must be rejected")
            } catch let error as SubscriptionInputError {
                try require(error == expected, "subscription input has precise closed field error")
                let report = error.localizedDescription + error.safeDiagnosticText
                try require(!report.contains("private-token") && !report.contains("example.invalid") && !report.contains(text), "input errors do not repeat private input")
                try require(error.safeDiagnosticText.contains("requestStarted=false"), "input diagnostics distinguish no-request stage")
            }
        }
        var mirror = ""
        dump(draft, to: &mirror)
        let rendered = mirror + String(describing: draft) + String(reflecting: draft)
        try require(!rendered.contains("token=") && !rendered.contains("个人订阅") && !rendered.contains("example.invalid"), "validated subscription draft is opaque to mirrors and descriptions")
        try require(SubscriptionSource.isValidDisplayName("个人 / 备用"), "ordinary non-URL name separators remain allowed")
        try require(!SubscriptionSource.isValidDisplayName("https://example.invalid/private-token"), "policy rejects URL-shaped persisted subscription name")
        let shape = try NodeCompatibilityShape.report(text: """
        proxies:
          - {name: hidden-private-node, type: anytls, server: hidden-private-host.invalid, port: 443, password: hidden-private-password, _subName: hidden-private-metadata, hidden-private-key: hidden-private-value}
        """)
        try require(shape.contains("shape.node.anytls._subName.string=1"), "no-value shape report uses registered metadata identifier")
        try require(shape.contains("unknownKeyCount=1"), "no-value shape report counts unregistered keys")
        try require(!shape.contains("hidden-private"), "no-value shape report leaks neither known values nor arbitrary key names")
    }
}
