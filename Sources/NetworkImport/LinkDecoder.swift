import Foundation
import NetworkPolicy

enum LinkDecoder {
    static func fields(_ link: String) throws -> [String: SafeValue] {
        var diagnostics: NodeDiagnosticDetails?
        return try fields(link, diagnostics: &diagnostics)
    }
    static func fields(_ link: String, diagnostics: inout NodeDiagnosticDetails?) throws -> [String: SafeValue] {
        guard link.utf8.count <= 32_768, !link.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }), let split = link.range(of: "://") else { throw NodeRejection.invalid }
        let scheme = String(link[..<split.lowerBound]).lowercased()
        guard let kind = ImportProtocolRegistry.kind(scheme) else { throw NodeRejection(reason: .unsupportedProtocol) }
        if kind == .hysteria2 || kind == .anytls { return try modern(link, scheme: scheme, kind: kind, diagnostics: &diagnostics) }
        if scheme == "vmess" {
            let parts = link[split.upperBound...].split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
            var fields = try vmess(String(parts[0]))
            if parts.count == 2 {
                guard let fragment = String(parts[1]).removingPercentEncoding else { throw NodeRejection.invalid }
                fields["name"] = .string(safeLabel(fragment))
            }
            return fields
        }
        var normalized = link
        // Legacy Shadowsocks encodes the entire authority; SIP002 encodes only userinfo.
        if scheme == "ss" {
            let tail = String(link[split.upperBound...])
            let pieces = tail.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
            if !pieces[0].contains("@"), let decoded = decodeBase64(String(pieces[0])), let plain = String(data: decoded, encoding: .utf8), plain.contains("@") {
                guard let at = plain.lastIndex(of: "@"), let colon = plain[..<at].firstIndex(of: ":"), var components = URLComponents(string: "ss://" + plain[plain.index(after: at)...]) else { throw NodeRejection.invalid }
                components.user = String(plain[..<colon])
                components.password = String(plain[plain.index(after: colon)..<at])
                if pieces.count == 2 {
                    guard let fragment = String(pieces[1]).removingPercentEncoding else { throw NodeRejection.invalid }
                    components.fragment = fragment
                }
                guard let string = components.string else { throw NodeRejection.invalid }
                normalized = string
            }
        }
        guard let url = URLComponents(string: normalized), url.scheme?.lowercased() == scheme, let host = url.host, let port = url.port ?? defaultPort(scheme), (1...65535).contains(port), url.path.isEmpty || url.path == "/" else { throw NodeRejection.invalid }
        var f: [String: SafeValue] = ["type": .string(scheme), "server": .string(host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))), "port": .string(String(port))]
        if let name = url.fragment { f["name"] = .string(safeLabel(name)) }
        let user = try decoded(url.percentEncodedUser)
        let password = try decoded(url.percentEncodedPassword)
        switch scheme {
        case "ss":
            guard password == nil else {
                f["cipher"] = .string(user ?? ""); f["password"] = .string(password!)
                return try applyQuery(url, scheme: scheme, fields: f)
            }
            guard let user, let data = decodeBase64(user), let plain = String(data: data, encoding: .utf8), let separator = plain.firstIndex(of: ":") else { throw NodeRejection.invalid }
            f["cipher"] = .string(String(plain[..<separator])); f["password"] = .string(String(plain[plain.index(after: separator)...]))
        case "vless":
            guard let user, password == nil else { throw NodeRejection.invalid }
            f["uuid"] = .string(user)
        case "trojan":
            guard let user, password == nil else { throw NodeRejection.invalid }
            f["password"] = .string(user)
        default:
            if let user { f["username"] = .string(user) }
            if let password { f["password"] = .string(password) }
        }
        return try applyQuery(url, scheme: scheme, fields: f)
    }

    // These intrinsic-TLS protocols do not use the VLESS security/WS query grammar.
    private static func modern(_ link: String, scheme: String, kind: ProxyKind, diagnostics: inout NodeDiagnosticDetails?) throws -> [String: SafeValue] {
        var normalized = link
        var hoppingPorts: String?
        if kind == .hysteria2 {
            // The official URI places the hopping list in the authority, including bracketed IPv6.
            guard let schemeEnd = link.range(of: "://")?.upperBound else { throw NodeRejection.invalid }
            let end = link[schemeEnd...].firstIndex(where: { "/?#".contains($0) }) ?? link.endIndex
            let authority = link[schemeEnd..<end]
            let hostStart = authority.lastIndex(of: "@").map { link.index(after: $0) } ?? schemeEnd
            let hostPort = link[hostStart..<end]
            let separator: String.Index?
            if hostPort.hasPrefix("[") {
                guard let close = hostPort.firstIndex(of: "]") else { throw NodeRejection(reason: .invalidHost) }
                let after = link.index(after: close)
                separator = after < end && link[after] == ":" ? after : nil
            } else { separator = hostPort.lastIndex(of: ":") }
            if let separator {
                let start = link.index(after: separator)
                let ports = String(link[start..<end])
                if ports.contains(",") || ports.contains("-") {
                    guard let first = ports.split(whereSeparator: { $0 == "," || $0 == "-" }).first, let port = Int(first), (1...65535).contains(port) else { throw NodeRejection(reason: .invalidHysteria2Ports) }
                    hoppingPorts = ports
                    normalized.replaceSubrange(start..<end, with: String(port))
                }
            }
        }
        guard let url = URLComponents(string: normalized), url.scheme?.lowercased() == scheme,
              let host = url.host, url.path.isEmpty || url.path == "/" else { throw NodeRejection.invalid }
        let port = url.port ?? 443
        guard (1...65535).contains(port) else { throw NodeRejection(reason: .invalidPort) }
        guard let user = try decoded(url.percentEncodedUser), !user.isEmpty else { throw NodeRejection(reason: .missingModernCredential) }
        let password = try decoded(url.percentEncodedPassword)
        if kind == .anytls, password != nil { throw NodeRejection(reason: .invalidAnyTLSUserinfo) }
        // HY2 userpass authentication is one opaque credential, not a separate username.
        let credential = user + (password.map { ":" + $0 } ?? "")
        var fields: [String: SafeValue] = ["type": .string(kind.rawValue), "server": .string(host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))), "port": .string(String(port)), "password": .string(credential)]
        if let name = url.fragment { fields["name"] = .string(safeLabel(name)) }
        if let hoppingPorts { fields["ports"] = .string(hoppingPorts) }
        var query: [String: String] = [:]
        var queryDetails = NodeDiagnosticDetails(stage: .uriQuery)
        for item in url.queryItems ?? [] {
            if let field = NodeDiagnosticField(rawValue: item.name) {
                if let index = queryDetails.knownFields.firstIndex(where: { $0.knownField == field }) { queryDetails.knownFields[index].count += 1 }
                else { queryDetails.knownFields.append(.init(field, .string, .observed)) }
            } else { queryDetails.unknownKeyCount += 1 }
        }
        diagnostics = queryDetails
        for item in url.queryItems ?? [] {
            guard query[item.name] == nil, let value = item.value else { throw NodeRejection(reason: .duplicateModernQuery) }
            query[item.name] = value
        }
        let keys = Set(query.keys)
        try NodeDecoder.rejectUnmodeledTLS(keys)
        let otherProtocol: Set<String> = kind == .hysteria2
            ? ["idle-session-check-interval", "idle-session-timeout", "min-idle-session", "disable-reuse"]
            : ["obfs", "obfs-password", "up", "down", "ports", "hop-interval"]
        guard keys.isDisjoint(with: otherProtocol) else { throw NodeRejection(reason: .wrongProtocolOption) }
        let common: Set<String> = ["sni", "peer", "alpn", "udp", "insecure", "allowInsecure", "skip-cert-verify"]
        // Hyphenated session keys are the explicitly supported Mihomo extension spelling.
        // The official AnyTLS URI documents no camelCase session aliases: do not invent them.
        let specific: Set<String> = kind == .hysteria2
            ? ["obfs", "obfs-password", "pinSHA256", "up", "down"]
            : ["clientfp", "idle-session-check-interval", "idle-session-timeout", "min-idle-session", "disable-reuse"]
        let unaccepted = keys.subtracting(common.union(specific))
        guard unaccepted.isEmpty else {
            for key in unaccepted {
                if let field = NodeDiagnosticField(rawValue: key) { queryDetails.mark(field, type: .string, category: .unsupportedActive) }
            }
            diagnostics = queryDetails
            throw NodeRejection(reason: kind == .hysteria2 ? .unsupportedHysteria2Option : .unsupportedAnyTLSOption)
        }
        for key in ["insecure", "allowInsecure", "skip-cert-verify"] {
            if let value = query[key], !["false", "0"].contains(value.lowercased()) { throw NodeRejection.insecure }
        }
        if let a = query["sni"], let b = query["peer"], a != b { throw NodeRejection(reason: .invalidSNI) }
        if let value = query["sni"] ?? query["peer"] { fields["servername"] = .string(value) }
        if let value = query["alpn"] { fields["alpn"] = .array(value.split(separator: ",", omittingEmptySubsequences: false).map { .string(String($0)) }) }
        if let value = query["udp"] { fields["udp"] = .string(value) }
        for key in specific {
            if let value = query[key] {
                let target: String
                switch key {
                case "pinSHA256": target = "fingerprint"
                case "clientfp": target = "client-fingerprint"
                default: target = key
                }
                fields[target] = .string(value)
            }
        }
        return fields
    }

    private static func decoded(_ value: String?) throws -> String? {
        guard let value else { return nil }
        guard let decoded = value.removingPercentEncoding else { throw NodeRejection.invalid }
        return decoded
    }
    private static func defaultPort(_ scheme: String) -> Int? {
        switch scheme { case "http": 80; case "https": 443; case "socks5": 1080; default: nil }
    }

    private static func applyQuery(_ url: URLComponents, scheme: String, fields: [String: SafeValue]) throws -> [String: SafeValue] {
        var f = fields, q: [String: String] = [:]
        for item in url.queryItems ?? [] {
            guard q[item.name] == nil, let value = item.value else { throw NodeRejection.unsupported }
            q[item.name] = value
        }
        if q["spx"] != nil { throw NodeRejection(reason: .unsupportedSPX) }
        if q["xudp"] != nil { throw NodeRejection(reason: .ambiguousXUDP) }
        if let udp = q["udp"] { f["udp"] = .string(udp) }
        if let alpn = q["alpn"] { f["alpn"] = .array(alpn.split(separator: ",", omittingEmptySubsequences: false).map { .string(String($0)) }) }
        if let packet = q["packet-encoding"] { f["packet-encoding"] = .string(packet) }
        if let packet = q["packetEncoding"] { f["packetEncoding"] = .string(packet) }
        let common: Set<String> = ["udp", "alpn", "packet-encoding", "packetEncoding"]
        if ["http", "https", "socks5", "ss"].contains(scheme) {
            guard Set(q.keys).isSubset(of: common) else { throw NodeRejection.unsupported }
            return f
        }
        let allowed = common.union(["type", "security", "encryption", "sni", "peer", "fp", "pbk", "sid", "flow", "host", "path", "serviceName", "mode", "headerType", "allowInsecure", "insecure", "skip-cert-verify"])
        guard Set(q.keys).isSubset(of: allowed) else { throw NodeRejection.unsupported }
        for key in ["allowInsecure", "insecure", "skip-cert-verify"] {
            if let value = q[key] {
                guard ["0", "false"].contains(value.lowercased()) else { throw NodeRejection.insecure }
            }
        }
        if let encryption = q["encryption"], encryption != "none" || scheme != "vless" { throw NodeRejection.unsupported }
        if let header = q["headerType"], header != "none" { throw NodeRejection.unsupported }
        let security = q["security"] ?? (scheme == "trojan" ? "tls" : "none")
        guard ["none", "tls", "reality"].contains(security), scheme != "trojan" || security == "tls" else { throw NodeRejection.unsupported }
        f["tls"] = .string(security == "none" ? "false" : "true")
        if let a = q["sni"], let b = q["peer"], a != b { throw NodeRejection.invalid }
        if let sni = q["sni"] ?? q["peer"] { f["servername"] = .string(sni) }
        if let fp = q["fp"] { f["client-fingerprint"] = .string(fp) }
        if let flow = q["flow"] { f["flow"] = .string(flow) }
        let network = q["type"] ?? "tcp"
        f["network"] = .string(network)
        switch network {
        case "tcp": guard q["host"] == nil, q["path"] == nil, q["serviceName"] == nil, q["mode"] == nil else { throw NodeRejection.unsupported }
        case "ws":
            guard q["serviceName"] == nil, q["mode"] == nil else { throw NodeRejection.unsupported }
            var ws: [String: SafeValue] = [:]
            if let path = q["path"] { ws["path"] = .string(path) }
            if let host = q["host"] { ws["headers"] = .object(["Host": .string(host)]) }
            f["ws-opts"] = .object(ws)
        case "grpc":
            guard q["path"] == nil, q["host"] == nil, q["mode"].map({ $0 == "gun" }) ?? true else { throw NodeRejection.unsupported }
            f["grpc-opts"] = .object(q["serviceName"].map { ["grpc-service-name": .string($0)] } ?? [:])
        case "xhttp" where scheme == "vless":
            guard q["serviceName"] == nil else { throw NodeRejection.unsupported }
            var xhttp: [String: SafeValue] = [:]
            for key in ["path", "host", "mode"] {
                if let value = q[key], !value.isEmpty { xhttp[key] = .string(value) }
            }
            f["xhttp-opts"] = .object(xhttp)
        default: throw NodeRejection.unsupported
        }
        if security == "reality" {
            guard scheme == "vless" else { throw NodeRejection.unsupported }
            guard let key = q["pbk"], !key.isEmpty else { throw NodeRejection(reason: .missingRealityKey) }
            var reality: [String: SafeValue] = ["public-key": .string(key)]
            if let sid = q["sid"] { reality["short-id"] = .string(sid) }
            f["reality-opts"] = .object(reality)
        } else if q["pbk"] != nil || q["sid"] != nil { throw NodeRejection.unsupported }
        return f
    }

    private static func vmess(_ payload: String) throws -> [String: SafeValue] {
        guard let data = decodeBase64(payload), let json = String(data: data, encoding: .utf8), json.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{"), let map = try SafeYAML.parse(json).object else { throw NodeRejection.invalid }
        let allowed: Set<String> = ["v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "fp", "allowInsecure"]
        guard Set(map.keys).isSubset(of: allowed), map.values.allSatisfy({ $0.text != nil }) else { throw NodeRejection.unsupported }
        func value(_ key: String) -> String? { map[key]?.text }
        if let version = value("v"), version != "2" { throw NodeRejection.unsupported }
        if let insecure = value("allowInsecure"), !["false", "0", ""].contains(insecure) { throw NodeRejection.insecure }
        if let header = value("type"), !["", "none"].contains(header) { throw NodeRejection.unsupported }
        let tls = value("tls") ?? ""
        guard ["", "none", "tls"].contains(tls) else { throw NodeRejection.unsupported }
        var f: [String: SafeValue] = ["type": .string("vmess"), "tls": .string(tls == "tls" ? "true" : "false")]
        for (source, target) in [("ps", "name"), ("add", "server"), ("port", "port"), ("id", "uuid"), ("aid", "alterId"), ("scy", "cipher"), ("sni", "servername"), ("fp", "client-fingerprint")] {
            if let text = value(source), !text.isEmpty { f[target] = .string(text) }
        }
        let net = value("net") ?? "tcp"
        f["network"] = .string(net)
        if net == "ws" {
            var ws: [String: SafeValue] = [:]
            if let path = value("path") { ws["path"] = .string(path) }
            if let host = value("host"), !host.isEmpty { ws["headers"] = .object(["Host": .string(host)]) }
            f["ws-opts"] = .object(ws)
        } else if net == "grpc" {
            guard value("host")?.isEmpty != false else { throw NodeRejection.unsupported }
            f["grpc-opts"] = .object(value("path").map { ["grpc-service-name": .string($0)] } ?? [:])
        } else {
            guard value("path")?.isEmpty != false, value("host")?.isEmpty != false else { throw NodeRejection.unsupported }
        }
        return f
    }
}
