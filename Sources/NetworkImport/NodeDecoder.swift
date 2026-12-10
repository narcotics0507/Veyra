import Foundation
import CryptoKit
import NetworkPolicy

enum NodeDecoder {
    static func decode(_ value: SafeValue, isLink: Bool) throws -> ImportedNode {
        var context: NodeDiagnosticDetails?
        do {
            let fields: [String: SafeValue]
            if isLink {
                guard let link = value.text else { throw NodeRejection.invalid }
                fields = try LinkDecoder.fields(link, diagnostics: &context)
            } else {
                guard let mapping = value.object else { throw NodeRejection.invalid }
                fields = mapping
                context = .inspect(mapping, stage: .yamlNode)
            }
            return try decodeFields(fields, isLink: isLink)
        } catch let rejection as NodeRejection { throw rejection.addingContext(context) }
    }

    private static func decodeFields(_ fields: [String: SafeValue], isLink: Bool) throws -> ImportedNode {
        guard let rawKind = fields["type"]?.text, let kind = ImportProtocolRegistry.kind(rawKind) else { throw NodeRejection(reason: .unsupportedProtocol) }
        if kind == .hysteria2 || kind == .anytls { return try modern(fields, kind: kind, isLink: isLink) }
        try rejectUnmodeledTLS(Set(fields.keys))
        if !Set(fields.keys).isDisjoint(with: modernOnlyFields) { throw NodeRejection(reason: .wrongProtocolOption) }
        if fields["spx"] != nil { throw NodeRejection(reason: .unsupportedSPX) }
        if fields["xudp"] != nil { throw NodeRejection(reason: .ambiguousXUDP) }
        let allowed: Set<String> = ["name", "type", "server", "port", "username", "password", "uuid", "cipher", "alterId", "tls", "servername", "sni", "skip-cert-verify", "network", "ws-opts", "grpc-opts", "xhttp-opts", "flow", "client-fingerprint", "reality-opts", "udp", "alpn", "packet-encoding", "packetEncoding"]
        guard Set(fields.keys).isSubset(of: allowed) else { throw NodeRejection.unsupported }
        func text(_ key: String) throws -> String? {
            guard let value = fields[key] else { return nil }
            guard let string = value.text, string.utf8.count <= 8_192, !string.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { throw NodeRejection.invalid }
            return string
        }
        func flag(_ key: String) throws -> Bool {
            guard let string = try text(key)?.lowercased() else { return false }
            if ["true", "1", "yes"].contains(string) { return true }
            if ["false", "0", "no"].contains(string) { return false }
            throw NodeRejection.invalid
        }
        guard let server = try text("server"), let portText = try text("port"), let port = Int(portText), (1...65535).contains(port), validHost(server) else { throw NodeRejection.invalid }
        let name = safeLabel(try text("name") ?? "\(kind.rawValue.uppercased()) 节点")
        guard try !flag("skip-cert-verify") else { throw NodeRejection.insecure }
        var options = ProxyOptions()
        if fields["udp"] != nil {
            do { options.udp = try flag("udp") } catch { throw NodeRejection(reason: .invalidUDP) }
        }
        if let alpn = fields["alpn"] {
            guard case let .array(values) = alpn, !values.isEmpty, values.count <= 32 else { throw NodeRejection(reason: .invalidALPN) }
            let tokens = values.compactMap(\.text)
            guard tokens.count == values.count, tokens.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 255 && !$0.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) }) }) else { throw NodeRejection(reason: .invalidALPN) }
            options.alpn = tokens
        }
        let packet = try text("packet-encoding"), packetAlias = try text("packetEncoding")
        if let packet, let packetAlias, packet != packetAlias { throw NodeRejection(reason: .conflictingPacketEncoding) }
        if let raw = packet ?? packetAlias {
            guard let encoding = PacketEncoding(rawValue: raw) else { throw NodeRejection(reason: .invalidPacketEncoding) }
            options.packetEncoding = encoding
        }
        options.tls = try flag("tls") || kind == .https || kind == .trojan
        if (kind == .https || kind == .trojan), fields["tls"] != nil, try !flag("tls") { throw NodeRejection.unsupported }
        options.serverName = try text("servername") ?? text("sni")
        if let a = try text("servername"), let b = try text("sni"), a != b { throw NodeRejection.invalid }
        options.clientFingerprint = try text("client-fingerprint")
        if let fp = options.clientFingerprint, !["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk"].contains(fp) { throw NodeRejection.unsupported }
        if let network = try text("network") {
            guard let transport = NodeTransport(rawValue: network) else { throw NodeRejection.unsupported }
            options.transport = transport
        }
        if let ws = fields["ws-opts"] {
            guard options.transport == .ws, let map = ws.object, Set(map.keys).isSubset(of: ["path", "headers"]) else { throw NodeRejection.unsupported }
            options.wsPath = try scalar(map, "path")
            if let headers = map["headers"] {
                guard let h = headers.object, Set(h.keys).isSubset(of: ["Host", "host"]), h.count <= 1 else { throw NodeRejection.unsupported }
                options.wsHost = try scalar(h, "Host") ?? scalar(h, "host")
            }
        }
        if let grpc = fields["grpc-opts"] {
            guard options.transport == .grpc, let map = grpc.object, Set(map.keys).isSubset(of: ["grpc-service-name"]) else { throw NodeRejection.unsupported }
            options.grpcServiceName = try scalar(map, "grpc-service-name")
        }
        if let xhttp = fields["xhttp-opts"] {
            guard kind == .vless, options.transport == .xhttp, let values = xhttp.object,
                  Set(values.keys).isSubset(of: ["path", "host", "mode"]) else { throw NodeRejection.unsupported }
            options.xhttpPath = try scalar(values, "path")
            options.xhttpHost = try scalar(values, "host")
            if let text = try scalar(values, "mode") {
                guard let mode = XHTTPMode(rawValue: text) else { throw NodeRejection(reason: .invalidTransport) }
                options.xhttpMode = mode
            }
        }
        let flow = try text("flow")
        options.flow = flow == "" ? nil : flow
        if let flow = options.flow, flow != "xtls-rprx-vision" { throw NodeRejection(reason: .invalidFlow) }
        if let reality = fields["reality-opts"] {
            guard let map = reality.object, Set(map.keys).isSubset(of: ["public-key", "short-id"]) else { throw NodeRejection.unsupported }
            guard let key = try scalar(map, "public-key"), !key.isEmpty else { throw NodeRejection(reason: .missingRealityKey) }
            guard kind == .vless, options.tls, key.count == 43, key.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { throw NodeRejection(reason: .invalidRealityKey) }
            options.realityPublicKey = key
            options.realityShortID = try scalar(map, "short-id")
            if let sid = options.realityShortID, sid.count > 16 || sid.count % 2 != 0 || !sid.allSatisfy(\.isHexDigit) { throw NodeRejection(reason: .invalidRealityShortID) }
        }
        var username = ""
        let credential: String?
        switch kind {
        case .http, .https, .socks5:
            guard fields["uuid"] == nil, fields["cipher"] == nil, fields["alterId"] == nil, options.flow == nil, fields["reality-opts"] == nil, options.transport == .tcp, fields["ws-opts"] == nil, fields["grpc-opts"] == nil else { throw NodeRejection.unsupported }
            if kind == .http, options.tls { throw NodeRejection.unsupported }
            if kind == .socks5, options.tls { throw NodeRejection.unsupported }
            username = try text("username") ?? ""
            credential = try text("password")
            if credential != nil && username.isEmpty { throw NodeRejection.invalid }
        case .shadowsocks:
            guard let cipher = try text("cipher"), ["aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"].contains(cipher), fields["uuid"] == nil, fields["username"] == nil, fields["alterId"] == nil, options.flow == nil, !options.tls, options.transport == .tcp else { throw NodeRejection.unsupported }
            options.cipher = cipher
            credential = try text("password")
        case .vmess, .vless:
            guard let id = try text("uuid"), UUID(uuidString: id) != nil, fields["username"] == nil, fields["password"] == nil else { throw NodeRejection.invalid }
            credential = id
            if kind == .vmess {
                options.cipher = try text("cipher") ?? "auto"
                guard ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"].contains(options.cipher!) else { throw NodeRejection.unsupported }
                options.alterID = Int(try text("alterId") ?? "0")
                guard let aid = options.alterID, (0...65535).contains(aid), options.flow == nil, fields["reality-opts"] == nil else { throw NodeRejection.unsupported }
            } else {
                guard fields["cipher"] == nil, fields["alterId"] == nil else { throw NodeRejection.unsupported }
            }
        case .trojan:
            guard fields["uuid"] == nil, fields["username"] == nil, fields["cipher"] == nil, fields["alterId"] == nil, options.flow == nil, fields["reality-opts"] == nil else { throw NodeRejection.unsupported }
            credential = try text("password")
        case .hysteria2, .anytls:
            throw NodeRejection.invalid // Handled by the dedicated intrinsic-TLS decoder above.
        }
        if [.shadowsocks, .vmess, .vless, .trojan].contains(kind), credential?.isEmpty != false { throw NodeRejection.invalid }
        if options.serverName != nil || options.clientFingerprint != nil { guard options.tls else { throw NodeRejection.unsupported } }
        if let flow = options.flow, !flow.isEmpty { guard kind == .vless, options.tls, options.transport == .tcp else { throw NodeRejection.unsupported } }
        if let credential, credential.utf8.count > 4_096 { throw NodeRejection.invalid }
        if kind == .shadowsocks, let cipher = options.cipher, cipher.hasPrefix("2022-") {
            let expected = cipher == "2022-blake3-aes-128-gcm" ? 16 : 32
            guard let credential, let key = Data(base64Encoded: credential), key.count == expected else { throw NodeRejection.invalid }
        }
        let proxy = ProxyEndpoint(name: name, kind: kind, host: server.lowercased(), port: port, username: username, options: options)
        return try finish(proxy: proxy, credential: credential)
    }

    private static let hysteria2Fields: Set<String> = ["obfs", "obfs-password", "up", "down", "ports", "hop-interval"]
    private static let anyTLSFields: Set<String> = ["idle-session-check-interval", "idle-session-timeout", "min-idle-session", "disable-reuse"]
    private static var modernOnlyFields: Set<String> { hysteria2Fields.union(anyTLSFields).union(["fingerprint"]) }

    // Values and unknown field names must never become error text.
    static func rejectUnmodeledTLS(_ keys: Set<String>) throws {
        if !keys.isDisjoint(with: ["ca", "ca-str", "ca-file", "ca-path", "certificate", "certificate-path"]) { throw NodeRejection(reason: .unsupportedCA) }
        if !keys.isDisjoint(with: ["private-key", "private-key-path", "client-key", "client-cert", "client-certificate"]) { throw NodeRejection(reason: .unsupportedPrivateKey) }
        if !keys.isDisjoint(with: ["ech", "ech-opts", "ech-config", "echConfig"]) { throw NodeRejection(reason: .unsupportedECH) }
        if !keys.isDisjoint(with: ["name-cert-verify", "shadow-tls-opts", "restls-opts", "jls-opts"]) { throw NodeRejection(reason: .unsupportedTLSOption) }
    }

    private static func modern(_ inputFields: [String: SafeValue], kind: ProxyKind, isLink: Bool) throws -> ImportedNode {
        var fields = inputFields
        let keys = Set(fields.keys)
        try rejectUnmodeledTLS(keys)
        let common: Set<String> = ["name", "type", "server", "port", "password", "tls", "servername", "sni", "peer", "skip-cert-verify", "udp", "alpn", "client-fingerprint", "fingerprint"]
        let specific = kind == .hysteria2 ? hysteria2Fields : anyTLSFields
        if !keys.isDisjoint(with: kind == .hysteria2 ? anyTLSFields : hysteria2Fields) { throw NodeRejection(reason: .wrongProtocolOption) }
        let allowed = common.union(specific).union(isLink ? [] : CommonNodeOptions.fields.union(CommonNodeOptions.displayMetadataFields))
        let unaccepted = keys.subtracting(allowed)
        guard unaccepted.isEmpty else {
            var details = NodeDiagnosticDetails(stage: isLink ? .uriQuery : .yamlNode)
            for key in unaccepted {
                if let field = NodeDiagnosticField(rawValue: key), let value = fields[key] {
                    details.mark(field, type: value.valueType, category: .unsupportedActive)
                } else { details.unknownKeyCount += 1 }
            }
            throw NodeRejection(reason: kind == .hysteria2 ? .unsupportedHysteria2Option : .unsupportedAnyTLSOption, details: details)
        }
        let metadata = try CommonNodeOptions.removingDisplayMetadata(fields)
        fields = metadata.fields
        var base = try isLink ? CommonNodeOptions.Parsed() : CommonNodeOptions.parse(fields)
        base.diagnostics.mergeCounts(metadata.diagnostics)
        func text(_ key: String, reason: NodeRejectionReason = .invalid) throws -> String? {
            do { return try scalar(fields, key) } catch { throw NodeRejection(reason: reason) }
        }
        func flag(_ key: String) throws -> Bool? {
            guard let raw = try text(key)?.lowercased() else { return nil }
            if ["true", "1", "yes"].contains(raw) { return true }
            if ["false", "0", "no"].contains(raw) { return false }
            throw NodeRejection.invalid
        }
        guard let server = try text("server", reason: .invalidHost), validHost(server) else { throw NodeRejection(reason: .invalidHost) }
        guard let rawPort = try text("port", reason: .invalidPort), let port = Int(rawPort), (1...65535).contains(port) else { throw NodeRejection(reason: .invalidPort) }
        guard let credential = try text("password", reason: .missingModernCredential), !credential.isEmpty, credential.utf8.count <= 4096 else { throw NodeRejection(reason: .missingModernCredential) }
        let name = safeLabel(try text("name") ?? "\(kind.rawValue.uppercased()) 节点")
        if fields["skip-cert-verify"] != nil {
            guard (try? flag("skip-cert-verify")) == false else { throw NodeRejection.insecure }
        }
        if fields["tls"] != nil {
            guard (try? flag("tls")) == true else { throw NodeRejection(reason: .intrinsicTLSRequired) }
        }
        var options = ProxyOptions(tls: true)
        options.ipVersion = base.ipVersion
        var serverNames: [String] = []
        for key in ["servername", "sni", "peer"] {
            if let value = try text(key, reason: .invalidSNI) { serverNames.append(value) }
        }
        guard Set(serverNames).count <= 1 else { throw NodeRejection(reason: .invalidSNI) }
        options.serverName = serverNames.first
        options.clientFingerprint = try text("client-fingerprint", reason: .invalidFingerprint)
        options.certificateFingerprint = try text("fingerprint", reason: .invalidCertificateFingerprint)
        if fields["udp"] != nil {
            do { options.udp = try flag("udp") } catch { throw NodeRejection(reason: .invalidUDP) }
        }
        if kind == .hysteria2, options.udp == false { throw NodeRejection(reason: .hysteria2CannotDisableUDP) }
        if let alpn = fields["alpn"] {
            guard case let .array(values) = alpn, !values.isEmpty, values.count <= 32 else { throw NodeRejection(reason: .invalidALPN) }
            let tokens = values.compactMap(\.text)
            guard tokens.count == values.count, tokens.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 255 && !$0.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) }) }) else { throw NodeRejection(reason: .invalidALPN) }
            options.alpn = tokens
        }
        var obfsCredential: String?
        if kind == .hysteria2 {
            if let mode = try text("obfs", reason: .invalidHysteria2Obfs) {
                guard mode == "salamander" else { throw NodeRejection(reason: .invalidHysteria2Obfs) }
                options.hysteria2Obfs = .salamander
                guard let secret = try text("obfs-password", reason: .missingObfsCredential), !secret.isEmpty, secret.utf8.count <= 4096 else { throw NodeRejection(reason: .missingObfsCredential) }
                obfsCredential = secret
            } else if fields["obfs-password"] != nil { throw NodeRejection(reason: .missingObfsMode) }
            options.hysteria2Up = try text("up", reason: .invalidHysteria2Bandwidth)
            options.hysteria2Down = try text("down", reason: .invalidHysteria2Bandwidth)
            options.hysteria2Ports = try text("ports", reason: .invalidHysteria2Ports)
            options.hysteria2HopInterval = try text("hop-interval", reason: .invalidHysteria2HopInterval)
        } else {
            func integer(_ key: String) throws -> Int? {
                guard let value = try text(key, reason: .invalidAnyTLSSession) else { return nil }
                guard !value.isEmpty, value.allSatisfy({ $0.isASCII && $0.isNumber }), let number = Int(value) else { throw NodeRejection(reason: .invalidAnyTLSSession) }
                return number
            }
            options.anyTLSIdleSessionCheckInterval = try integer("idle-session-check-interval")
            options.anyTLSIdleSessionTimeout = try integer("idle-session-timeout")
            options.anyTLSMinIdleSession = try integer("min-idle-session")
            if fields["disable-reuse"] != nil {
                do { options.anyTLSDisableReuse = try flag("disable-reuse") } catch { throw NodeRejection(reason: .invalidAnyTLSSession) }
            }
        }
        let proxy = ProxyEndpoint(name: name, kind: kind, host: server.lowercased(), port: port, options: options)
        return try finish(proxy: proxy, credential: credential, obfsCredential: obfsCredential, diagnostics: base.diagnostics.knownFields.isEmpty ? nil : base.diagnostics)
    }

    private static func finish(proxy: ProxyEndpoint, credential: String?, obfsCredential: String? = nil, diagnostics: NodeDiagnosticDetails? = nil) throws -> ImportedNode {
        // Reuse the policy boundary without persisting credentials or any preview configuration.
        var validationProxy = proxy
        if credential != nil { validationProxy.credentialReference = "import-preview" }
        if obfsCredential != nil { validationProxy.obfsPasswordReference = "import-preview-obfs" }
        if let failure = PolicyValidator.validate(configuration: .init(proxies: [validationProxy])).first(where: { $0.severity == .error }) {
            throw NodeRejection(reason: policyReason(failure.id))
        }
        // Credential values and usernames are deliberately absent from refresh identity.
        struct Identity: Encodable { let name: String; let kind: String; let server: String; let port: Int; let options: ProxyOptions }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(Identity(name: proxy.name, kind: proxy.kind.rawValue, server: proxy.host, port: proxy.port, options: proxy.options ?? ProxyOptions()))
        let key = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return ImportedNode(proxy: proxy, identityKey: key, credential: credential, obfsCredential: obfsCredential, diagnosticDetails: diagnostics)
    }

    // Only inspect closed field identifiers. Policy messages may contain names or values.
    private static func policyReason(_ id: String) -> NodeRejectionReason {
        guard id.hasPrefix("proxies[0].") else { return .unsupported }
        let field = String(id.dropFirst("proxies[0].".count))
        switch field {
        case "host": return .invalidHost
        case "port": return .invalidPort
        case "name": return .invalidName
        case "username", "username.unsupported": return .invalidUsername
        case "credentialReference": return .invalidCredential
        case "options.realityFingerprint": return .missingRealityFingerprint
        case "options.realityServerName": return .missingRealitySNI
        case "options.realityPublicKey": return .invalidRealityKey
        case "options.realityShortID": return .invalidRealityShortID
        case "options.skipCertificateVerify": return .insecure
        case "options.udp": return .invalidUDP
        case "options.packetEncoding": return .invalidPacketEncoding
        case "options.serverName", "options.serverName.requiresTLS": return .invalidSNI
        case "options.clientFingerprint": return .invalidFingerprint
        case "options.certificateFingerprint": return .invalidCertificateFingerprint
        case "obfsPasswordReference", "options.hysteria2Obfs": return .missingObfsCredential
        case "options.hysteria2Up", "options.hysteria2Down": return .invalidHysteria2Bandwidth
        case "options.hysteria2Ports": return .invalidHysteria2Ports
        case "options.hysteria2HopInterval": return .invalidHysteria2HopInterval
        case "options.anyTLSIdleSessionCheckInterval", "options.anyTLSIdleSessionTimeout", "options.anyTLSMinIdleSession", "options.anyTLSDisableReuse": return .invalidAnyTLSSession
        case "options.hysteria2.unsupported", "options.anytls.unsupported": return .wrongProtocolOption
        case "options.flow": return .invalidFlow
        case "options.wsPath": return .invalidWSPath
        case "options.wsHost": return .invalidWSHost
        case "options.grpcServiceName": return .invalidGRPC
        case "options.cipher", "options.cipher.required", "options.alterID": return .invalidCipher
        case "options.transport", "options.ws", "options.grpc", "options.xhttp", "options.xhttpPath", "options.xhttpHost": return .invalidTransport
        default: return field.hasPrefix("options.alpn") ? .invalidALPN : .unsupported
        }
    }

    private static func scalar(_ map: [String: SafeValue], _ key: String) throws -> String? {
        guard let item = map[key] else { return nil }
        guard let value = item.text, value.utf8.count <= 8_192, !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { throw NodeRejection.invalid }
        return value
    }

    static func validHost(_ host: String) -> Bool {
        !host.isEmpty && host.utf8.count <= 253 && !host.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) }) && !host.contains(where: { "/\\@?#%".contains($0) })
    }
}
