import Foundation
import NetworkImport
import NetworkPolicy

@main struct ImportChecks {
    static func main() async throws {
        if try await AuthorizedImportChecks.runIfRequested() { return }
        do { if try await AuthorizedConnectionChecks.runIfRequested() { return } }
        catch { print(AuthorizedConnectionChecks.safeFailureDiagnostic(error)); exit(1) }
        try parserChecks()
        try subscriptionInputChecks()
        try await fetchChecks()
        print("NetworkImportChecks passed: \(counter.value) assertions; parser/options/diagnostics and loopback-only HTTP headers/redirects/limits")
    }

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        func increment() { lock.withLock { count += 1 } }
        var value: Int { lock.withLock { count } }
    }
    private static let counter = Counter()
    static func require(_ condition: @autoclosure () -> Bool, _ message: String) throws {
        guard condition() else { throw FixtureError.checkFailed(message) }
        counter.increment()
    }

    static func parserChecks() throws {
        let uuid = "12345678-1234-4234-8234-123456789ABC"
        let xhttp = try NodeImporter.preview(text: "vless://\(uuid)@example.invalid:443?encryption=none&security=tls&type=xhttp&host=example.invalid&path=%2Fedge&mode=packet-up#XHTTP")
        try require(xhttp.nodes.first?.proxy.options?.transport == .xhttp &&
                    xhttp.nodes.first?.proxy.options?.xhttpPath == "/edge" &&
                    xhttp.nodes.first?.proxy.options?.xhttpMode == .packetUp, "VLESS URI imports the XHTTP settings")
        let xhttpYaml = try NodeImporter.preview(text: """
        proxies:
          - {name: XHTTP, type: vless, server: example.invalid, port: 443, uuid: \(uuid), tls: true, network: xhttp, xhttp-opts: {path: /edge, host: example.invalid, mode: stream-up}}
        """)
        try require(xhttpYaml.nodes.first?.proxy.options?.xhttpMode == .streamUp, "Mihomo YAML imports XHTTP mode")
        let unsupportedXHTTP = try NodeImporter.preview(text: "vless://\(uuid)@example.invalid:443?type=xhttp&mode=unknown")
        try require(unsupportedXHTTP.nodes.isEmpty, "Unknown XHTTP mode does not silently fall back")
        let ssUser = Data("aes-128-gcm:opaque-password".utf8).base64EncodedString()
        let vmess = Data("{\"v\":\"2\",\"ps\":\"VMess\",\"add\":\"example.invalid\",\"port\":443,\"id\":\"\(uuid)\",\"aid\":0,\"net\":\"ws\",\"type\":\"none\",\"tls\":\"tls\",\"host\":\"edge.invalid\",\"path\":\"/socket\"}".utf8).base64EncodedString()
        let links = """
        socks5://user:opaque-password@example.invalid:1080#SOCKS
        http://example.invalid:8080#HTTP
        https://user:opaque-password@example.invalid#HTTPS
        ss://\(ssUser)@example.invalid:8388#Shadowsocks
        vmess://\(vmess)
        vless://\(uuid)@example.invalid:443?security=reality&sni=example.invalid&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&flow=xtls-rprx-vision#VLESS
        trojan://opaque-password@example.invalid:443?security=tls&type=grpc&serviceName=rpc#Trojan
        hysteria1://unsupported@example.invalid:443
        vless://\(uuid)@example.invalid:443?security=tls&allowInsecure=1#Insecure
        """
        let preview = try NodeImporter.preview(text: links)
        try require(preview.nodes.count == 7 && preview.issues.count == 2, "protocol allowlist and rejected review items")
        try require(preview.nodes.allSatisfy { $0.id == $0.proxy.id }, "node IDs agree")
        try require(preview.nodes.first?.credentialValue() == "opaque-password", "credential opaque accessor")
        try require(preview.nodes.first(where: { $0.proxy.kind == .vless })?.credentialValue() == uuid, "UUID opaque accessor")
        let rendered = String(describing: preview) + String(reflecting: preview)
        try require(!rendered.contains("opaque-password") && !rendered.contains(uuid), "description redaction")
        for node in preview.nodes {
            var dumped = ""; dump(node, to: &dumped)
            try require(!dumped.contains("opaque-password") && !dumped.contains(uuid), "mirror redaction")
            let encoded = try JSONEncoder().encode(node.proxy)
            let options = String(decoding: encoded, as: UTF8.self)
            try require(!options.contains("opaque-password") && !options.contains(uuid), "no plaintext in persisted endpoint")
        }
        let refreshed = try NodeImporter.preview(text: links.replacingOccurrences(of: "opaque-password", with: "changed-password").replacingOccurrences(of: uuid, with: "ABCDEFAB-1234-4234-8234-123456789ABC"))
        try require(preview.nodes.map(\.identityKey) == refreshed.nodes.map(\.identityKey), "identity excludes credentials")
        let base64 = try NodeImporter.preview(text: Data(links.utf8).base64EncodedString())
        try require(base64.format == .base64Links && base64.nodes.count == 7, "base64 list")
        let yaml = """
        mixed-port: 7890
        external-controller: 0.0.0.0:9090
        tun: {enable: true}
        dns: {enable: true}
        rules: [MATCH,DIRECT]
        proxy-providers: {remote: {url: 'https://example.invalid/not-fetched'}}
        proxies:
          - {name: Safe, type: socks5, server: example.invalid, port: 1080}
          - {name: Reject, type: trojan, server: example.invalid, port: 443, password: opaque-password, skip-cert-verify: true}
          - {name: Plugin, type: ss, server: example.invalid, port: 8388, cipher: aes-128-gcm, password: opaque-password, plugin: obfs}
        """
        let yamlPreview = try NodeImporter.preview(text: yaml)
        try require(yamlPreview.nodes.count == 1 && yamlPreview.issues.count == 3, "only proxies imported and rejected node review")
        try focusedDiagnosticsChecks()
        try modernProtocolChecks()
        try commonBaseAndSafeDiagnosticsChecks()
        try subStoreDisplayMetadataChecks()
        for input in ["proxies: [!custom {name: X}]", "proxies: &a [*a]", "proxies:\n - {name: A, name: B}", "proxies: " + String(repeating: "[", count: 33) + "x" + String(repeating: "]", count: 33), String(repeating: "x", count: 2 * 1_024 * 1_024 + 1), "proxies: [" + Array(repeating: "x", count: 10_001).joined(separator: ",") + "]"] {
            var rejected = false
            do { _ = try NodeImporter.preview(text: input) } catch { rejected = true }
            try require(rejected, "invalid/unsafe/oversized input rejected")
        }
    }

    static func focusedDiagnosticsChecks() throws {
        let uuid = "12345678-1234-4234-8234-123456789ABC"
        let base = "vless://\(uuid)@private-server.invalid:443"
        let sensitive = "private-fixture-token"
        let rejected = try NodeImporter.preview(text: "\(base)?security=tls&spx=\(sensitive)#password=\(sensitive)\n\(base)?security=tls&allowInsecure=1#\(uuid)", sourceName: "https://private-source.invalid/sub?token=\(sensitive)")
        try require(!rejected.canImport && rejected.nodes.isEmpty, "all rejected stays noncommittable")
        try require(rejected.candidateCount == 2 && rejected.rejectedCount == 2 && rejected.duplicateCount == 0, "all rejected counts retained")
        try require(rejected.issues.count == 2 && rejected.issues[0].message.contains("spx") && rejected.issues[1].message.contains("TLS"), "all rejected specific reasons retained")
        try require(rejected.issues.map(\.itemName) == ["节点 1", "节点 2"], "credential and UUID review labels replaced by ordinals")
        let copy = rejected.safeDiagnosticText
        for marker in [sensitive, uuid, "private-server.invalid", "private-source.invalid", "password=", "://", "sourceName"] {
            try require(!copy.contains(marker), "copied diagnostics exclude source/node/credential markers")
        }
        try require(copy.contains("unsupportedSPX=1") && copy.contains("insecure=1"), "copy retains static reason counts")

        for (input, kind) in [
            ("", NodeImportDiagnosticKind.emptyResponse), (" \n", .emptyResponse), ("proxies: []", .emptyList),
            ("<!doctype html><html><form>login \(sensitive) https://private-source.invalid</form></html>", .htmlResponse),
            ("<html><title>Verification</title>\(sensitive)</html>", .htmlResponse),
            ("proxy-providers: {remote: {type: http, url: 'https://private-source.invalid?token=\(sensitive)'}}", .providerOnly),
            ("proxies: []\nproxy-providers: {remote: {url: 'https://private-source.invalid'}}", .providerOnly),
            ("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"token\":\"\(sensitive)\"}}]}", .unsupportedJSON),
            ("{\"outbounds\":[{\"type\":\"vless\",\"server\":\"private-server.invalid\"}]}", .unsupportedJSON),
            ("[{\"type\":\"vless\"}]", .unsupportedJSON), ("unrecognized response", .unknown)
        ] {
            let result = try NodeImporter.preview(text: input)
            try require(!result.canImport && result.diagnosticKind == kind, "non-node content classified without import")
            try require(!result.safeDiagnosticText.contains(sensitive) && !result.safeDiagnosticText.contains("private-source.invalid"), "response body absent from diagnostics")
            for depth in 1...2 {
                var wrapped = input
                for _ in 0..<depth { wrapped = Data(wrapped.utf8).base64EncodedString() }
                let decoded = try NodeImporter.preview(text: wrapped)
                try require(decoded.diagnosticKind == kind && !decoded.canImport, "bounded base64 structure redetection")
            }
        }
        var triple = "http://example.invalid:80"
        for _ in 0..<3 { triple = Data(triple.utf8).base64EncodedString() }
        let tooDeep = try NodeImporter.preview(text: triple)
        try require(!tooDeep.canImport && tooDeep.diagnosticKind == .unknown, "base64 decoding limited to two wrappers")
        let wrappedYAML = try NodeImporter.preview(text: Data("proxies: [{name: Wrapped, type: socks5, server: example.invalid, port: 1080}]".utf8).base64EncodedString())
        try require(wrappedYAML.canImport && wrappedYAML.format == .clashYAML, "base64 YAML redetected as YAML")
        let wrappedJSON = try NodeImporter.preview(text: Data("{\"proxies\":[]}".utf8).base64EncodedString())
        try require(!wrappedJSON.canImport && wrappedJSON.diagnosticKind == .emptyList, "base64 JSON proxies redetected")

        for flag in [true, false] {
            let yaml = try NodeImporter.preview(text: "proxies: [{name: UDP, type: socks5, server: example.invalid, port: 1080, udp: \(flag)}]")
            try require(yaml.nodes.count == 1 && yaml.nodes[0].proxy.options?.udp == flag, "YAML preserves true and false UDP")
            let uri = try NodeImporter.preview(text: "socks5://example.invalid:1080?udp=\(flag)")
            try require(uri.nodes.count == 1 && uri.nodes[0].proxy.options?.udp == flag, "URI preserves true and false UDP")
        }
        let unset = try NodeImporter.preview(text: "socks5://example.invalid:1080")
        try require(unset.nodes.first?.proxy.options?.udp == nil, "absent UDP stays unspecified")
        let noHTTPUDP = try NodeImporter.preview(text: "http://example.invalid:80?udp=true")
        try require(!noHTTPUDP.canImport && noHTTPUDP.safeDiagnosticText.contains("invalidUDP=1"), "unsupported HTTP UDP fails closed")
        let httpFalse = try NodeImporter.preview(text: "http://example.invalid:80?udp=false")
        try require(httpFalse.nodes.first?.proxy.options?.udp == false, "HTTP explicit false UDP preserved")

        let emptyFlow = try NodeImporter.preview(text: "\(base)?security=tls&flow=")
        try require(emptyFlow.canImport && emptyFlow.nodes.first?.proxy.options?.flow == nil, "exact empty URI flow normalized")
        let yamlFlow = try NodeImporter.preview(text: "proxies: [{name: Flow, type: vless, server: example.invalid, port: 443, uuid: \(uuid), tls: true, flow: ''}]")
        try require(yamlFlow.canImport && yamlFlow.nodes.first?.proxy.options?.flow == nil, "exact empty YAML flow normalized")
        for value in ["bogus", "%20"] {
            let invalid = try NodeImporter.preview(text: "\(base)?security=tls&flow=\(value)")
            try require(!invalid.canImport && invalid.safeDiagnosticText.contains("invalidFlow=1"), "nonempty flow remains strict")
        }
        let alpn = try NodeImporter.preview(text: "proxies: [{name: ALPN, type: vless, server: example.invalid, port: 443, uuid: \(uuid), tls: true, alpn: [h2, http/1.1], packet-encoding: xudp}]")
        try require(alpn.nodes.count == 1 && alpn.nodes[0].proxy.options?.alpn == ["h2", "http/1.1"] && alpn.nodes[0].proxy.options?.packetEncoding == .xudp, "YAML ALPN and packet encoding retained")
        for key in ["packet-encoding", "packetEncoding"] {
            let uri = try NodeImporter.preview(text: "\(base)?security=tls&alpn=h2,http%2F1.1&\(key)=packetaddr")
            try require(uri.nodes.count == 1 && uri.nodes[0].proxy.options?.alpn == ["h2", "http/1.1"] && uri.nodes[0].proxy.options?.packetEncoding == .packetaddr, "URI comma ALPN and packet aliases retained")
        }
        let matching = try NodeImporter.preview(text: "\(base)?packet-encoding=xudp&packetEncoding=xudp")
        try require(matching.canImport, "matching packet aliases accepted without semantic loss")
        for query in ["packet-encoding=xudp&packetEncoding=packetaddr", "packetEncoding=bogus", "xudp=true", "alpn=h2,", "security=none&alpn=h2", "spx=\(sensitive)", "unknownCritical=\(sensitive)"] {
            let invalid = try NodeImporter.preview(text: "\(base)?\(query)")
            try require(!invalid.canImport && invalid.rejectedCount == 1, "critical options are never silently ignored")
            try require(!invalid.safeDiagnosticText.contains(sensitive), "parameter values absent from reasons")
        }
        let reality = "\(base)?security=reality"
        for (query, reason) in [("&sni=edge.invalid&fp=chrome", "missingRealityKey"), ("&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=edge.invalid", "missingRealityFingerprint"), ("&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome", "missingRealitySNI")] {
            let invalid = try NodeImporter.preview(text: reality + query)
            try require(!invalid.canImport && invalid.safeDiagnosticText.contains(reason + "=1"), "REALITY missing requirement has closed specific reason")
        }

        let partial = try NodeImporter.preview(text: "http://user:one@example.invalid:80#Same\nhttp://user:two@example.invalid:80#Same\nss://bad")
        try require(partial.canImport && partial.candidateCount == 3 && partial.nodes.count == 1 && partial.rejectedCount == 1 && partial.duplicateCount == 1, "partial success accounts for input, unique, duplicates and rejections")
        try require(partial.protocolCounts == ["http": 2, "ss": 1], "protocol counts include all recognized candidates")
        let many = try NodeImporter.preview(text: Array(repeating: "\(base)?spx=\(sensitive)", count: 150).joined(separator: "\n"))
        try require(many.issues.count == 100 && many.rejectedCount == 150 && many.candidateCount == 150, "review issues bounded but candidate counts complete")
        try require(many.safeDiagnosticText.contains("unsupportedSPX=150") && !many.safeDiagnosticText.contains(sensitive), "reason counts complete and static after truncation")
        // Old public initializer remains usable, but arbitrary public issue messages cannot enter copied diagnostics.
        let old = NodeImportPreview(nodes: [], issues: [.init(severity: .rejected, itemName: sensitive, message: sensitive)], format: .links, sourceDescription: sensitive)
        try require(!old.canImport && old.rejectedCount == 1 && !old.safeDiagnosticText.contains(sensitive), "legacy initializer remains compatible and safe")
    }

    static func modernProtocolChecks() throws {
        // Exactly six synthetic provider-like names; names alone never determine protocol.
        let six = """
        proxies:
          - {name: '香港 01 HY2', type: hysteria2, server: hk-one.example.invalid, port: 443, password: primary-fixture-secret}
          - {name: '香港 02 HY2', type: hy2, server: hk-two.example.invalid, port: 8443, password: primary-fixture-secret, obfs: salamander, obfs-password: obfs-fixture-secret, up: '100 Mbps', down: '200 Mbps', ports: '443,8443-8445', hop-interval: '15-30', sni: edge.example.invalid, alpn: [h3], udp: true}
          - {name: '日本 01 HY2', type: HY2, server: jp.example.invalid, port: 443, password: primary-fixture-secret}
          - {name: '香港 03 AnyTLS', type: anytls, server: hk-three.example.invalid, port: 443, password: primary-fixture-secret, client-fingerprint: chrome, idle-session-check-interval: 15, idle-session-timeout: 60, min-idle-session: 2, disable-reuse: false, udp: true, alpn: [h2, http/1.1]}
          - {name: '美国 01 AnyTLS', type: ANYTLS, server: us.example.invalid, port: 443, password: primary-fixture-secret, peer: edge.example.invalid, udp: false}
          - {name: '新加坡 01 AnyTLS', type: anytls, server: sg.example.invalid, port: 443, password: primary-fixture-secret}
        """
        let yaml = try NodeImporter.preview(text: six)
        try require(yaml.candidateCount == 6 && yaml.nodes.count == 6 && yaml.rejectedCount == 0 && yaml.canImport, "six provider-like HY2/AnyTLS fixtures import, not six rejections")
        try require(yaml.protocolCounts == ["hysteria2": 3, "anytls": 3], "six protocol counts canonicalize case and hy2 alias")
        try require(yaml.nodes.allSatisfy { $0.proxy.options?.tls == true }, "HY2/AnyTLS intrinsic TLS")
        try require(yaml.nodes.allSatisfy { $0.proxy.credentialReference == nil && $0.proxy.obfsPasswordReference == nil }, "no preview dummy secret reference escapes validation")
        let hy2 = yaml.nodes[1], anytls = yaml.nodes[3]
        try require(hy2.credentialValue() == "primary-fixture-secret" && hy2.obfsCredentialValue() == "obfs-fixture-secret", "two independent private credentials")
        try require(hy2.proxy.options?.hysteria2Obfs == .salamander && hy2.proxy.options?.hysteria2Up == "100 Mbps" && hy2.proxy.options?.hysteria2Down == "200 Mbps", "HY2 obfs and bandwidth options retained")
        try require(hy2.proxy.options?.hysteria2Ports == "443,8443-8445" && hy2.proxy.options?.hysteria2HopInterval == "15-30", "HY2 hopping fields retained")
        try require(hy2.proxy.options?.serverName == "edge.example.invalid" && hy2.proxy.options?.alpn == ["h3"] && hy2.proxy.options?.udp == true, "HY2 common TLS fields retained")
        try require(anytls.proxy.options?.clientFingerprint == "chrome" && anytls.proxy.options?.anyTLSIdleSessionCheckInterval == 15 && anytls.proxy.options?.anyTLSIdleSessionTimeout == 60, "AnyTLS client fingerprint and session intervals retained")
        try require(anytls.proxy.options?.anyTLSMinIdleSession == 2 && anytls.proxy.options?.anyTLSDisableReuse == false && anytls.proxy.options?.udp == true, "AnyTLS reuse and UDP retained")
        try require(yaml.nodes[4].proxy.options?.udp == false && yaml.nodes[4].proxy.options?.serverName == "edge.example.invalid", "AnyTLS false UDP and peer alias retained")
        try require(yaml.nodes[0].proxy.options?.udp == nil && yaml.nodes[5].proxy.options?.anyTLSDisableReuse == nil, "unspecified optional fields stay absent")
        let previewText = String(describing: yaml) + String(reflecting: yaml) + yaml.safeDiagnosticText
        for node in yaml.nodes {
            var mirror = ""; dump(node, to: &mirror)
            let json = String(decoding: try JSONEncoder().encode(node.proxy), as: UTF8.self)
            for secret in ["primary-fixture-secret", "obfs-fixture-secret"] {
                try require(!previewText.contains(secret) && !mirror.contains(secret) && !json.contains(secret) && !node.identityKey.contains(secret), "both private credentials absent from preview, JSON, mirrors and identity")
            }
        }
        let primaryRotated = try NodeImporter.preview(text: six.replacingOccurrences(of: "primary-fixture-secret", with: "rotated-primary-secret"))
        let obfsRotated = try NodeImporter.preview(text: six.replacingOccurrences(of: "obfs-fixture-secret", with: "rotated-obfs-secret"))
        try require(yaml.nodes.map(\.identityKey) == primaryRotated.nodes.map(\.identityKey), "primary credential rotation preserves every identity")
        try require(yaml.nodes.map(\.identityKey) == obfsRotated.nodes.map(\.identityKey), "obfs credential rotation preserves every identity")
        try require(primaryRotated.nodes[1].credentialValue() != hy2.credentialValue() && obfsRotated.nodes[1].obfsCredentialValue() != hy2.obfsCredentialValue(), "rotation returns fresh private credential values")
        let noObfs = try NodeImporter.preview(text: "proxies: [{name: Stable, type: hy2, server: example.invalid, port: 443, password: primary-fixture-secret}]")
        let withObfs = try NodeImporter.preview(text: "proxies: [{name: Stable, type: hysteria2, server: example.invalid, port: 443, password: primary-fixture-secret, obfs: salamander, obfs-password: obfs-fixture-secret}]")
        try require(noObfs.nodes.count == 1 && withObfs.nodes.count == 1 && noObfs.nodes[0].identityKey != withObfs.nodes[0].identityKey, "obfs connection mode participates in identity")

        let sha256 = String(repeating: "ab", count: 32)
        let links = """
        HY2://user%40name:pa%3Ass%2525@[2001:db8::1]:443?obfs=salamander&obfs-password=obfs%40secret%2525&sni=edge.example.invalid&up=100&down=200&alpn=h3&pinSHA256=\(sha256)#HY2
        hysteria2://opaque%3Apassword@example.invalid#DefaultPort
        ANYTLS://pa%3Ass%40word%2525@[2001:db8::2]:8443?peer=edge.example.invalid&clientfp=firefox&idle-session-check-interval=15&idle-session-timeout=60&min-idle-session=2&disable-reuse=true&udp=false&alpn=h2,http%2F1.1#AnyTLS
        anytls://opaque%2Bpassword@example.invalid#DefaultAnyTLS
        hy2://opaque@example.invalid:443,8443-8445#Hopping
        """
        let uri = try NodeImporter.preview(text: links)
        try require(uri.nodes.count == 5 && uri.rejectedCount == 0 && uri.format == .links, "dedicated modern URI decoder imports both schemes and alias")
        try require(uri.protocolCounts == ["hysteria2": 3, "anytls": 2], "URI counts canonicalize alias and case")
        try require(uri.nodes[0].credentialValue() == "user@name:pa:ss%25" && uri.nodes[0].obfsCredentialValue() == "obfs@secret%25", "HY2 userpass and obfs percent decoding occurs exactly once")
        try require(uri.nodes[0].proxy.username.isEmpty && uri.nodes[0].proxy.host == "2001:db8::1", "HY2 entire auth stays private and IPv6 brackets removed")
        try require(uri.nodes[0].proxy.options?.certificateFingerprint == sha256 && uri.nodes[0].proxy.options?.clientFingerprint == nil, "pinSHA256 is server certificate pin, never client fingerprint")
        try require(uri.nodes[1].proxy.port == 443 && uri.nodes[1].credentialValue() == "opaque:password", "HY2 omitted port defaults to443")
        try require(uri.nodes[2].credentialValue() == "pa:ss@word%25" && uri.nodes[2].proxy.host == "2001:db8::2" && uri.nodes[2].proxy.port == 8443, "AnyTLS encoded password userinfo and IPv6 preserved")
        try require(uri.nodes[2].proxy.options?.clientFingerprint == "firefox" && uri.nodes[2].proxy.options?.anyTLSDisableReuse == true && uri.nodes[2].proxy.options?.udp == false, "actual AnyTLS clientfp plus hyphen session options retained")
        try require(uri.nodes[2].proxy.options?.anyTLSIdleSessionCheckInterval == 15 && uri.nodes[2].proxy.options?.anyTLSIdleSessionTimeout == 60 && uri.nodes[2].proxy.options?.anyTLSMinIdleSession == 2 && uri.nodes[2].proxy.options?.alpn == ["h2", "http/1.1"], "AnyTLS URI interval/count and ALPN retain exact semantics")
        try require(uri.nodes[3].proxy.port == 443 && uri.nodes[3].credentialValue() == "opaque+password", "AnyTLS URI default port and literal plus retained")
        try require(uri.nodes[4].proxy.port == 443 && uri.nodes[4].proxy.options?.hysteria2Ports == "443,8443-8445", "official HY2 authority hopping syntax retained")
        for input in [Data(links.utf8).base64EncodedString(), Data(links.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")] {
            let wrapped = try NodeImporter.preview(text: input)
            try require(wrapped.format == .base64Links && wrapped.nodes.map(\.identityKey) == uri.nodes.map(\.identityKey), "base64 and base64url modern links preserve identities")
        }
        let pinned = try NodeImporter.preview(text: "proxies: [{name: Pinned, type: anytls, server: example.invalid, port: 443, password: opaque, fingerprint: '\(sha256)', client-fingerprint: chrome}]")
        try require(pinned.nodes.first?.proxy.options?.certificateFingerprint == sha256 && pinned.nodes.first?.proxy.options?.clientFingerprint == "chrome", "certificate and client fingerprints remain separate")
        let secureFlags = try NodeImporter.preview(text: "anytls://opaque+password@example.invalid?udp=true&insecure=0&allowInsecure=false&skip-cert-verify=0&sni=edge.example.invalid&peer=edge.example.invalid&idle-session-check-interval=0&idle-session-timeout=0&min-idle-session=0&disable-reuse=false")
        try require(secureFlags.nodes.first?.credentialValue() == "opaque+password" && secureFlags.nodes.first?.proxy.options?.udp == true && secureFlags.nodes.first?.proxy.options?.anyTLSIdleSessionCheckInterval == 0 && secureFlags.nodes.first?.proxy.options?.anyTLSDisableReuse == false, "secure explicit verification, literal plus, zero-default session values and true AnyTLS UDP")
        let safeYAMLFlags = try NodeImporter.preview(text: "proxies: [{name: Secure, type: HYSTERIA2, server: example.invalid, port: 443, password: opaque, tls: true, skip-cert-verify: false, servername: edge.example.invalid, sni: edge.example.invalid, peer: edge.example.invalid}]")
        try require(safeYAMLFlags.nodes.first?.proxy.options?.tls == true && safeYAMLFlags.nodes.first?.proxy.options?.serverName == "edge.example.invalid", "matching SNI aliases and secure YAML flags accepted")
        let publicCounts = NodeImportPreview(nodes: [], issues: [], format: .links, sourceDescription: "Fixture", protocolCounts: ["hy2": 2, "HYSTERIA2": 1, "ANYTLS": 4, "untrusted-type-fixture": 8])
        try require(publicCounts.protocolCounts == ["hysteria2": 3, "anytls": 4] && !publicCounts.safeDiagnosticText.contains("untrusted-type-fixture"), "public preview initializer uses same closed canonical registry")
        let aliases = try NodeImporter.preview(text: "hy2://one@example.invalid#Same\nHYSTERIA2://two@example.invalid#Same")
        try require(aliases.nodes.count == 1 && aliases.duplicateCount == 1 && aliases.protocolCounts == ["hysteria2": 2], "HY2 alias and secret rotation deduplicate consistently")

        let invalidYAML: [(String, String)] = [
            ("type: hy2", "missingModernCredential"),
            ("type: anytls, password: ''", "missingModernCredential"),
            ("type: hy2, password: opaque, obfs: salamander", "missingObfsCredential"),
            ("type: hy2, password: opaque, obfs-password: obfs-fixture-secret", "missingObfsMode"),
            ("type: hy2, password: opaque, obfs: gecko, obfs-password: obfs-fixture-secret", "invalidHysteria2Obfs"),
            ("type: hy2, password: opaque, obfs: ''", "invalidHysteria2Obfs"),
            ("type: anytls, password: opaque, obfs: salamander, obfs-password: obfs-fixture-secret", "wrongProtocolOption"),
            ("type: trojan, password: opaque, obfs-password: obfs-fixture-secret", "wrongProtocolOption"),
            ("type: hy2, password: opaque, idle-session-timeout: 30", "wrongProtocolOption"),
            ("type: anytls, password: opaque, up: 100", "wrongProtocolOption"),
            ("type: hy2, password: opaque, udp: false", "hysteria2CannotDisableUDP"),
            ("type: anytls, password: opaque, udp: invalid", "invalidUDP"),
            ("type: hy2, password: opaque, tls: false", "intrinsicTLSRequired"),
            ("type: anytls, password: opaque, skip-cert-verify: true", "insecure"),
            ("type: hy2, password: opaque, fingerprint: chrome", "invalidCertificateFingerprint"),
            ("type: hy2, password: opaque, client-fingerprint: chrome", "invalidFingerprint"),
            ("type: hy2, password: opaque, up: invalid", "invalidHysteria2Bandwidth"),
            ("type: hy2, password: opaque, ports: '0,443'", "invalidHysteria2Ports"),
            ("type: hy2, password: opaque, hop-interval: 30", "invalidHysteria2HopInterval"),
            ("type: anytls, password: opaque, idle-session-timeout: -1", "invalidAnyTLSSession"),
            ("type: anytls, password: opaque, min-idle-session: 2147483648", "invalidAnyTLSSession"),
            ("type: anytls, password: opaque, disable-reuse: invalid", "invalidAnyTLSSession"),
            ("type: hy2, password: opaque, ca: private-fixture-path", "unsupportedCA"),
            ("type: anytls, password: opaque, private-key: private-fixture-path", "unsupportedPrivateKey"),
            ("type: hy2, password: opaque, ech-opts: {enable: true}", "unsupportedECH"),
            ("type: anytls, password: opaque, name-cert-verify: private-fixture-value", "unsupportedTLSOption"),
            ("type: hy2, password: opaque, provider-critical: private-fixture-value", "unsupportedHysteria2Option"),
            ("type: anytls, password: opaque, client-metadata: private-fixture-value", "unsupportedAnyTLSOption"),
            ("type: hy2, password: opaque, network: ws", "unsupportedHysteria2Option"),
            ("type: anytls, password: opaque, reality-opts: {}", "unsupportedAnyTLSOption")
        ]
        for (fields, reason) in invalidYAML {
            let result = try NodeImporter.preview(text: "proxies: [{name: Rejected, server: example.invalid, port: 443, \(fields)}]")
            try require(!result.canImport && result.candidateCount == 1 && result.rejectedCount == 1, "invalid modern YAML rejects without partial semantic loss")
            try require(result.safeDiagnosticText.contains(reason + "=1"), "invalid modern YAML receives closed option-specific reason: " + reason)
            try require(!result.safeDiagnosticText.contains("private-fixture") && !result.safeDiagnosticText.contains("obfs-fixture-secret"), "rejected option values never reach copy diagnostics")
        }
        let invalidLinks: [(String, String)] = [
            ("hy2://example.invalid", "missingModernCredential"),
            ("anytls://@example.invalid", "missingModernCredential"),
            ("anytls://user:password@example.invalid", "invalidAnyTLSUserinfo"),
            ("hy2://opaque@example.invalid?obfs=salamander", "missingObfsCredential"),
            ("hy2://opaque@example.invalid?obfs-password=obfs-fixture-secret", "missingObfsMode"),
            ("hy2://opaque@example.invalid?udp=false", "hysteria2CannotDisableUDP"),
            ("anytls://opaque@example.invalid?clientfp=invalid", "invalidFingerprint"),
            ("anytls://opaque@example.invalid?idleSessionTimeout=60", "unsupportedAnyTLSOption"),
            ("anytls://opaque@example.invalid?sessionTicket=true", "unsupportedAnyTLSOption"),
            ("anytls://opaque@example.invalid?obfs-password=obfs-fixture-secret", "wrongProtocolOption"),
            ("hy2://opaque@example.invalid?idle-session-timeout=60", "wrongProtocolOption"),
            ("hy2://opaque@example.invalid?type=ws&path=private-fixture-value", "unsupportedHysteria2Option"),
            ("anytls://opaque@example.invalid?security=reality", "unsupportedAnyTLSOption"),
            ("hy2://opaque@example.invalid?insecure=1", "insecure"),
            ("anytls://opaque@example.invalid?skip-cert-verify=true", "insecure"),
            ("hy2://opaque@example.invalid?ech=private-fixture-value", "unsupportedECH"),
            ("anytls://opaque@example.invalid?sni=a.invalid&peer=b.invalid", "invalidSNI"),
            ("anytls://opaque@example.invalid?udp=true&udp=false", "duplicateModernQuery"),
            ("hy2://opaque@example.invalid?pinSHA256=chrome", "invalidCertificateFingerprint"),
            ("hy2://opaque@example.invalid?obfs=gecko&obfs-password=obfs-fixture-secret", "invalidHysteria2Obfs")
        ]
        for (input, reason) in invalidLinks {
            let result = try NodeImporter.preview(text: input)
            try require(!result.canImport && result.rejectedCount == 1 && result.safeDiagnosticText.contains(reason + "=1"), "invalid modern URI receives closed reason: " + reason)
            try require(!result.safeDiagnosticText.contains("private-fixture") && !result.safeDiagnosticText.contains("obfs-fixture-secret"), "modern URI errors are value-free")
        }
        let malformed = try NodeImporter.preview(text: "HY2:broken\nHYSTERIA2:broken\nANYTLS:broken")
        try require(!malformed.canImport && malformed.candidateCount == 3 && malformed.rejectedCount == 3 && malformed.protocolCounts == ["hysteria2": 2, "anytls": 1], "known malformed schemes still counted through shared registry")
        let mixed = try NodeImporter.preview(text: "hy2://opaque@example.invalid#Good\nanytls://example.invalid#MissingAuth\nUnTrustedSensitiveScheme://opaque@example.invalid")
        try require(mixed.canImport && mixed.nodes.count == 1 && mixed.rejectedCount == 2 && mixed.protocolCounts == ["hysteria2": 1, "anytls": 1], "mixed supported and bad nodes retain candidate and known-protocol counts")
        try require(!mixed.safeDiagnosticText.lowercased().contains("untrustedsensitivescheme"), "unknown protocol text never enters copied diagnostics")
        let unknown = try NodeImporter.preview(text: "proxies: [{name: LooksLikeHY2, type: UnTrustedSensitiveScheme, server: example.invalid, port: 443}]")
        try require(!unknown.canImport && unknown.protocolCounts.isEmpty && !unknown.safeDiagnosticText.lowercased().contains("untrustedsensitivescheme"), "unknown YAML kind remains unknown regardless of name")
        let bounded = try NodeImporter.preview(text: Array(repeating: "anytls://example.invalid", count: 150).joined(separator: "\n"))
        try require(bounded.issues.count == 100 && bounded.protocolCounts == ["anytls": 150] && bounded.safeDiagnosticText.contains("missingModernCredential=150"), "modern rejection counts survive review truncation")
        try require(yaml.safeDiagnosticText.hasPrefix("Veyra/0.5.0 import"), "diagnostic version is 0.5.0")
    }

    static func commonBaseAndSafeDiagnosticsChecks() throws {
        func preview(_ kind: String, _ extra: String = "", password: String = "common-fixture-secret") throws -> NodeImportPreview {
            try NodeImporter.preview(text: "proxies: [{name: Stable, type: \(kind), server: common.example.invalid, port: 443, password: \(password)\(extra.isEmpty ? "" : ", " + extra)}]")
        }
        let neutral = "tfo: false, mptcp: false, routing-mark: 0, interface-name: '', dialer-proxy: ''"
        // Reproduces only the reported count/reason signature. These keys are deliberately FAKE;
        // neither the original URL nor any real provider configuration is available to this test.
        let rejectedSix = try NodeImporter.preview(text: "proxies: [" + (0..<6).map { index in
            "{type: \(index < 3 ? "anytls" : "hy2"), port: invalid, ip-version: invented, fake-schema-\(index): fake-value}"
        }.joined(separator: ",") + "]")
        try require(rejectedSix.candidateCount == 6 && rejectedSix.nodes.count == 0 && rejectedSix.rejectedCount == 6 && !rejectedSix.canImport, "synthetic six rejected signature stays noncommittable")
        try require(rejectedSix.protocolCounts == ["anytls": 3, "hysteria2": 3], "synthetic six rejected protocol signature")
        try require(rejectedSix.safeDiagnosticText.contains("unsupportedAnyTLSOption=3") && rejectedSix.safeDiagnosticText.contains("unsupportedHysteria2Option=3"), "unknown top-level keys precede value validation")
        try require(rejectedSix.diagnosticDetails.first?.unknownKeyCount == 6 && !rejectedSix.safeDiagnosticText.contains("fake-schema") && !rejectedSix.safeDiagnosticText.contains("fake-value"), "only unknown-key count retained")

        let versions: [NodeIPVersion?] = [nil, .dual, .ipv4, .ipv6, .ipv4Prefer, .ipv6Prefer]
        let acceptedSix = try NodeImporter.preview(text: "proxies: [" + versions.enumerated().map { index, version in
            "{name: Neutral\(index), type: \(index < 3 ? "anytls" : "hy2"), server: common.example.invalid, port: 443, password: common-fixture-secret, \(neutral)\(version.map { ", ip-version: " + $0.rawValue } ?? "")}"
        }.joined(separator: ",") + "]")
        try require(acceptedSix.candidateCount == 6 && acceptedSix.nodes.count == 6 && acceptedSix.rejectedCount == 0 && acceptedSix.canImport, "six synthetic neutral and IP-family cases import")
        try require(acceptedSix.protocolCounts == ["anytls": 3, "hysteria2": 3] && acceptedSix.nodes.map { $0.proxy.options?.ipVersion } == versions, "all five IP choices and missing retain exact semantics")
        try require(acceptedSix.safeDiagnosticText.contains("defaultNormalized=30:") && acceptedSix.issues.count == 6 && acceptedSix.issues.allSatisfy { $0.severity == .warning }, "neutral normalization is explicit with complete counts and static notes")
        let defaults: [(String, String, NodeDiagnosticValueType)] = [("tfo", "false", .boolean), ("mptcp", "false", .boolean), ("routing-mark", "0", .integer), ("interface-name", "''", .string), ("dialer-proxy", "''", .string)]
        for kind in ["anytls", "hy2"] {
            let missing = try preview(kind)
            try require(missing.nodes.count == 1 && missing.nodes[0].proxy.options?.ipVersion == nil && missing.diagnosticDetails.isEmpty, "missing common fields do not synthesize values or notes")
            for (field, value, type) in defaults {
                let normalized = try preview(kind, "\(field): \(value)")
                try require(normalized.nodes.count == 1 && normalized.nodes[0].identityKey == missing.nodes[0].identityKey, "validated neutral default preserves unspecified runtime identity")
                let entries = normalized.diagnosticDetails.first?.knownFields ?? []
                try require(entries.count == 1 && entries[0].knownField.rawValue == field && entries[0].valueType == type && entries[0].category == .defaultNormalized && entries[0].count == 1, "single neutral default has closed field/type/category count")
            }
            let allDefaults = try preview(kind, neutral)
            try require(allDefaults.nodes.count == 1 && allDefaults.nodes[0].proxy.options == missing.nodes[0].proxy.options && allDefaults.nodes[0].identityKey == missing.nodes[0].identityKey, "neutral normalization preserves all model options and identity")
            var neutralEndpoint = allDefaults.nodes[0].proxy; neutralEndpoint.credentialReference = "fixture-reference-only"
            let neutralOutput = try ConfigurationCompiler.compile(profile: .init(name: "Fixture", defaultAction: .proxy, defaultProxyID: neutralEndpoint.id), proxies: [neutralEndpoint]).mihomo
            try require(!neutralOutput.contains("ip-version:") && !neutralOutput.contains("tfo:") && !neutralOutput.contains("mptcp:") && !neutralOutput.contains("routing-mark:") && !neutralOutput.contains("interface-name:") && !neutralOutput.contains("dialer-proxy:"), "missing IP and normalized defaults do not activate runtime options")
            var familyIdentities = Set<String>()
            for version in NodeIPVersion.allCases {
                let parsed = try preview(kind, "ip-version: \(version.rawValue)")
                try require(parsed.nodes.count == 1 && parsed.nodes[0].proxy.options?.ipVersion == version, "every IP-family choice accepted for both new kinds")
                let node = parsed.nodes[0]
                familyIdentities.insert(node.identityKey)
                try require(node.identityKey != missing.nodes[0].identityKey, "explicit dual and all family choices differ from missing in refresh identity")
                let rotated = try preview(kind, "ip-version: \(version.rawValue)", password: "rotated-common-secret")
                try require(node.identityKey == rotated.nodes.first?.identityKey, "IP-aware identity still excludes credentials")
                let data = try JSONEncoder().encode(node.proxy)
                let restored = try JSONDecoder().decode(ProxyEndpoint.self, from: data)
                try require(restored.options?.ipVersion == version && restored.options == node.proxy.options, "JSON roundtrip preserves IP family")
                var endpoint = node.proxy; endpoint.credentialReference = "fixture-reference-only"
                let generated = try ConfigurationCompiler.compile(profile: .init(name: "Fixture", defaultAction: .proxy, defaultProxyID: endpoint.id), proxies: [endpoint]).mihomo
                try require(generated.contains("ip-version: \"\(version.rawValue)\"") && !generated.contains("common-fixture-secret"), "preview code generation renders exact family without credential")
            }
            try require(familyIdentities.count == 5, "distinct IP choices never deduplicate")
            let missingData = try JSONEncoder().encode(missing.nodes[0].proxy)
            try require(!String(decoding: missingData, as: UTF8.self).contains("ipVersion"), "old absent IP JSON remains absent")

            let active = [("tfo: true", "unsupportedTFO", "tfo"), ("mptcp: true", "unsupportedMPTCP", "mptcp"), ("routing-mark: 8", "unsupportedRoutingMark", "routing-mark"), ("interface-name: en-fixture", "unsupportedInterface", "interface-name"), ("dialer-proxy: chained-fixture", "unsupportedDialerProxy", "dialer-proxy")]
            for (option, reason, field) in active {
                let parsed = try preview(kind, option)
                try require(!parsed.canImport && parsed.safeDiagnosticText.contains(reason + "=1"), "active common option rejected with specific closed reason")
                try require(parsed.diagnosticDetails.first?.knownFields.contains { $0.knownField.rawValue == field && $0.category == .unsupportedActive } == true, "active option diagnostic distinguishes unsupported semantics")
            }
            let wrongTypes: [(String, [String])] = [
                ("tfo", ["'false'", "0", "null", "[]", "{}", "yes"]),
                ("mptcp", ["'false'", "'0'", "0", "null", "[]", "{}"]),
                ("routing-mark", ["'0'", "false", "0.0", "0e0", "null", "[]", "{}", "0x0"]),
                ("interface-name", ["0", "false", "null", "[]", "{}"]),
                ("dialer-proxy", ["0", "false", "null", "[]", "{}"]),
                ("ip-version", ["invented", "''", "DUAL", "ipv4_prefer", "0", "false", "null", "[]", "{}"])
            ]
            for (field, values) in wrongTypes {
                for value in values {
                    let parsed = try preview(kind, "\(field): \(value)")
                    try require(!parsed.canImport && parsed.rejectedCount == 1, "invalid or wrong-type common option cannot silently normalize")
                    try require(parsed.diagnosticDetails.first?.knownFields.contains { $0.knownField.rawValue == field && $0.category == .typeInvalid } == true, "invalid common option includes closed type-only diagnosis")
                }
            }
            for extra in ["skip-cert-verify: true", "tls: false", "ca: fake-ca", "private-key: fake-key", "ech-opts: {}"] {
                let parsed = try preview(kind, neutral + ", " + extra)
                try require(!parsed.canImport, "common defaults never weaken TLS or key-material guards")
            }
            let metadata = try preview(kind, "client-metadata: {}")
            try require(!metadata.canImport && metadata.diagnosticDetails.first?.unknownKeyCount == 0 && metadata.safeDiagnosticText.contains("unsupportedActive.client-metadata.object=1"), "client-metadata is session data, not ignorable display metadata")
            for query in ["ip-version=dual", "tfo=false", "mptcp=false", "routing-mark=0", "interface-name=", "dialer-proxy="] {
                let parsed = try NodeImporter.preview(text: "\(kind)://fixture@example.invalid?\(query)")
                try require(!parsed.canImport && parsed.diagnosticDetails.first?.stage == .uriQuery && parsed.diagnosticDetails.first?.unknownKeyCount == 0, "no speculative URI aliases introduced for YAML common fields")
            }
        }

        let aggregate = try preview("anytls", "tfo: true, mptcp: true, routing-mark: '0', interface-name: 0, dialer-proxy: chain-fixture, ip-version: invented")
        let badFields = aggregate.diagnosticDetails.first?.knownFields.filter { $0.category != .observed } ?? []
        try require(!aggregate.canImport && badFields.count == 6 && Set(badFields.map(\.knownField.rawValue)).count == 6, "all known bad common fields aggregate within a fixed six-field bound")
        let oldOptions = try JSONDecoder().decode(ProxyOptions.self, from: Data("{}".utf8))
        try require(oldOptions.ipVersion == nil, "old options JSON remains compatible")
        for json in ["{\"ipVersion\":\"invented-private-value\"}", "{\"ipVersion\":false}", "{\"ipVersion\":0}"] {
            var rejected = false
            do { _ = try JSONDecoder().decode(ProxyOptions.self, from: Data(json.utf8)) } catch { rejected = true }
            try require(rejected, "model JSON never silently defaults unknown or wrong-type IP family to dual")
        }
        let secretKey = "unknown-key-credential-8b8aa18b", secretValue = "unknown-value-credential-dc7ca6dd"
        let yaml = try preview("anytls", "'\(secretKey)': '\(secretValue)', tfo: false, idle-session-timeout: 87654321, interface-name: private-interface")
        let uri = try NodeImporter.preview(text: "hy2://private-user@private-host.invalid?\(secretKey)=\(secretValue)&up=87654321&sni=private-sni.invalid", sourceName: "private-source")
        for result in [yaml, uri] {
            let encoded = String(decoding: try JSONEncoder().encode(result.diagnosticDetails), as: UTF8.self)
            var mirror = ""; dump(result, to: &mirror)
            let output = result.safeDiagnosticText + String(reflecting: result.diagnosticDetails) + encoded + mirror
            for marker in [secretKey, secretValue, "87654321", "private-interface", "private-user", "private-host.invalid", "private-sni.invalid", "fixture-reference-only"] {
                try require(!output.contains(marker), "secret unknown keys/values and known scalar values never enter report, mirrors or diagnostic JSON")
            }
            try require(!result.canImport && result.nodes.isEmpty && result.diagnosticDetails.first?.unknownKeyCount == 1, "unknown fields stay blocked and counted only")
            try require(output.contains("knownField") && output.contains("valueType"), "diagnostic JSON contains schema-only identifiers")
        }
        let many = try NodeImporter.preview(text: Array(repeating: "anytls://fixture@example.invalid?\(secretKey)=\(secretValue)", count: 150).joined(separator: "\n"))
        try require(many.issues.count == 100 && many.diagnosticDetails.count == 1 && many.diagnosticDetails[0].unknownKeyCount == 150 && many.safeDiagnosticText.contains("unsupportedAnyTLSOption=150"), "diagnostic aggregation bounded independently of full rejection counts")
        for json in ["{\"proxies\":[{\"type\":\"anytls\",\"server\":\"example.invalid\",\"port\":443,\"password\":\"fixture\",\"tfo\":false,\"routing-mark\":0,\"interface-name\":\"\",\"dialer-proxy\":\"\"}]}", "{\"proxies\":[{\"type\":\"hy2\",\"server\":\"example.invalid\",\"port\":443,\"password\":\"fixture\",\"mptcp\":false,\"ip-version\":\"ipv6-prefer\"}]}"] {
            let parsed = try NodeImporter.preview(text: json)
            try require(parsed.canImport, "JSON scalar types preserved for strict neutral parsing")
        }
    }

    static func subStoreDisplayMetadataChecks() throws {
        let keys = ["_collectionDisplayName", "_collectionName", "_subDisplayName", "_subName"]
        let privateURL = "https://metadata.example.invalid/private?token=metadata-url-secret"
        let privateToken = "metadata-token-secret-9cd4c96b"
        let values = [privateURL, privateToken, "来源标签", "subscription-fixture"]
        func metadata(_ values: [String]) -> String {
            zip(keys, values).map { "\($0): '\($1)'" }.joined(separator: ", ")
        }
        func fixture(_ extra: String = "") -> String {
            "proxies: [" + (0..<6).map { index in
                "{name: Metadata\(index), type: \(index < 3 ? "anytls" : "hy2"), server: metadata-node.example.invalid, port: 443, password: primary-fixture-secret\(extra.isEmpty ? "" : ", " + extra)}"
            }.joined(separator: ",") + "]"
        }
        let without = try NodeImporter.preview(text: fixture())
        let accepted = try NodeImporter.preview(text: fixture(metadata(values)))
        let changed = try NodeImporter.preview(text: fixture(metadata(Array(repeating: "changed-display-secret", count: 4))))
        try require(accepted.candidateCount == 6 && accepted.nodes.count == 6 && accepted.rejectedCount == 0 && accepted.canImport, "six synthetic nodes accept all four exact Sub-Store labels")
        try require(accepted.protocolCounts == ["anytls": 3, "hysteria2": 3], "metadata fixture retains exact 3 plus 3 protocol signature")
        try require(accepted.nodes.map(\.identityKey) == without.nodes.map(\.identityKey) && accepted.nodes.map(\.identityKey) == changed.nodes.map(\.identityKey), "discarded metadata is absent from identity and credential refresh semantics")
        try require(accepted.nodes.map { $0.proxy.options } == without.nodes.map { $0.proxy.options }, "metadata never enters modeled runtime options")
        try require(accepted.safeDiagnosticText.contains("displayMetadataIgnored=24:") && accepted.issues.count == 6 && accepted.issues.allSatisfy { $0.severity == .warning }, "four ignored fields per node produce explicit static notes and total 24")
        let details = accepted.diagnosticDetails.first
        try require(details?.stage == .yamlNode && details?.unknownKeyCount == 0 && details?.knownFields.count == 4, "only exact known field identifiers retained in metadata diagnostics")
        for key in keys {
            try require(details?.knownFields.contains { $0.knownField.rawValue == key && $0.valueType == .string && $0.category == .displayMetadataIgnored && $0.count == 6 } == true, "each ignored metadata code has string type and exact six-node count")
        }
        let diagnosticJSON = String(decoding: try JSONEncoder().encode(accepted.diagnosticDetails), as: UTF8.self)
        var mirror = ""; dump(accepted, to: &mirror)
        var output = accepted.safeDiagnosticText + diagnosticJSON + mirror + String(reflecting: accepted)
        for node in accepted.nodes {
            let endpointJSON = String(decoding: try JSONEncoder().encode(node.proxy), as: UTF8.self)
            output += endpointJSON + node.identityKey
            for key in keys { try require(!endpointJSON.contains(key), "no display metadata key or value persisted into endpoint JSON") }
        }
        for value in values + ["metadata.example.invalid", "metadata-url-secret", "token="] {
            try require(!output.contains(value), "metadata URLs/tokens/labels absent from diagnostics, JSON, mirrors and identity")
        }
        for kind in ["anytls", "hy2"] {
            func preview(_ extra: String) throws -> NodeImportPreview {
                try NodeImporter.preview(text: "proxies: [{name: ShapeFixture, type: \(kind), server: example.invalid, port: 443, password: fixture, \(extra)}]")
            }
            for key in keys {
                for value in ["''", "'false'", "'0'", "'\(privateURL)'", "'\(String(repeating: "a", count: 4096))'", "'\(String(repeating: "订", count: 1365))a'"] {
                    let parsed = try preview("\(key): \(value)")
                    try require(parsed.canImport && parsed.diagnosticDetails.first?.knownFields.first?.category == .displayMetadataIgnored, "metadata accepts bounded strings only, including empty and URL/token-looking labels")
                }
                for value in ["null", "{}", "[]", "false", "0", "0.0", "'\(String(repeating: "a", count: 4097))'", "'\(String(repeating: "订", count: 1366))'", "\"line\\nsecret\"", "\"format\\u200Bsecret\""] {
                    let parsed = try preview("\(key): \(value)")
                    try require(!parsed.canImport && parsed.rejectedCount == 1 && parsed.safeDiagnosticText.contains("invalidDisplayMetadata=1"), "null/collections/nonstring/oversize/control metadata fail closed")
                    try require(parsed.diagnosticDetails.first?.knownFields.contains { $0.knownField.rawValue == key && $0.category == .typeInvalid } == true, "invalid metadata retains fixed field and type-only shape diagnosis")
                    try require(!parsed.safeDiagnosticText.contains("line\\nsecret") && !parsed.safeDiagnosticText.contains("format\\u200Bsecret"), "metadata errors never repeat rejected label contents")
                }
            }
            for unknown in ["_collectionDisplayNameExtra", "_collectionname", "_subname", "_arbitrary-secret-key"] {
                let parsed = try preview(metadata(values) + ", '\(unknown)': '\(privateToken)'")
                try require(!parsed.canImport && parsed.diagnosticDetails.first?.unknownKeyCount == 1 && !parsed.safeDiagnosticText.contains(unknown) && !parsed.safeDiagnosticText.contains(privateToken), "no underscore wildcard or case-insensitive metadata alias")
            }
            for (critical, reason) in [("skip-cert-verify: true", "insecure"), ("tls: false", "intrinsicTLSRequired"), ("ca: 'private-ca'", "unsupportedCA"), ("private-key: 'private-key-value'", "unsupportedPrivateKey"), ("ech-opts: {}", "unsupportedECH"), ("tfo: true", "unsupportedTFO"), ("mptcp: true", "unsupportedMPTCP"), ("interface-name: en-fixture", "unsupportedInterface"), ("client-metadata: {}", kind == "hy2" ? "unsupportedHysteria2Option" : "unsupportedAnyTLSOption")] {
                let parsed = try preview(metadata(values) + ", " + critical)
                try require(!parsed.canImport && parsed.safeDiagnosticText.contains(reason + "=1"), "display metadata never weakens transport, TLS, key-material or session guards")
            }
            let uri = try NodeImporter.preview(text: "\(kind)://fixture@example.invalid?_subName=metadata-token-secret")
            try require(!uri.canImport && uri.diagnosticDetails.first?.stage == .uriQuery && !uri.safeDiagnosticText.contains("metadata-token-secret"), "YAML provenance metadata is not a speculative URI extension")
            let malformed = try preview("_collectionDisplayName: null, _collectionName: {}, _subDisplayName: [], _subName: false")
            try require(!malformed.canImport && malformed.diagnosticDetails.first?.knownFields.filter { $0.category == .typeInvalid }.count == 4, "all four malformed known fields aggregate within fixed bounds")
        }
        let repeated = try NodeImporter.preview(text: "proxies: [{name: Stable, type: anytls, server: example.invalid, port: 443, password: first, " + metadata(values) + "}, {name: Stable, type: anytls, server: example.invalid, port: 443, password: second, " + metadata(Array(repeating: "rotated-label", count: 4)) + "}]")
        try require(repeated.nodes.count == 1 && repeated.duplicateCount == 1 && repeated.safeDiagnosticText.contains("displayMetadataIgnored=8:"), "metadata changes neither deduplication nor complete ignored-field counts")
    }

    static func fetchChecks() async throws {
        // All URLs here point to explicitly-created loopback HTTP fixtures. No real subscriptions or proxies.
        let body = Data("http://example.invalid:8080#Fixture".utf8)
        let compressedBomb = Data(base64Encoded: "H4sIAAAAAAAC/+3BMQEAAADCoGzrX8oYPkAB" + String(repeating: "A", count: 2708) + "nA0jsJzLAQAgAA==")!
        let target = try LocalHTTPFixture { path in
            if path == "/large" { return LocalHTTPFixture.response(Data(repeating: 65, count: 2 * 1_024 * 1_024 + 1)) }
            if path == "/gzip" { return LocalHTTPFixture.response(compressedBomb, headers: "Content-Encoding: gzip\r\n") }
            if path == "/status" { return LocalHTTPFixture.response(Data(), status: "503 Unavailable") }
            if path == "/invalid" { return LocalHTTPFixture.response(Data([0xff])) }
            if path == "/same" { return LocalHTTPFixture.response(Data(), status: "302 Found", headers: "Location: /ok\r\n") }
            if path == "/loop" { return LocalHTTPFixture.response(Data(), status: "302 Found", headers: "Location: /loop\r\n") }
            return LocalHTTPFixture.response(body)
        }
        defer { target.stop() }
        let targetURL = target.url("/ok?token=private-fixture-token")
        let redirect = try LocalHTTPFixture { _ in
            LocalHTTPFixture.response(Data(), status: "302 Found", headers: "Location: \(targetURL.absoluteString)\r\n")
        }
        defer { redirect.stop() }
        let fetched = try await SubscriptionFetcher.fetch(url: target.url("/same"))
        try require(fetched.body == String(decoding: body, as: UTF8.self) && fetched.displayHost == "127.0.0.1", "same-origin redirect")
        try require(!String(reflecting: fetched).contains("example.invalid"), "fetched body redaction")
        do {
            _ = try await SubscriptionFetcher.fetch(url: redirect.url("/?token=private-fixture-token"))
            throw FixtureError.checkFailed("cross-origin redirect was not rejected")
        } catch let error as SubscriptionFetchError {
            try require(error == .redirectRequiresConfirmation(host: "127.0.0.1"), "sanitized redirect confirmation")
            try require(!String(reflecting: error).contains("private-fixture-token"), "redirect error URL redaction")
        }
        let allowed = try await SubscriptionFetcher.fetch(url: redirect.url(), allowCrossOriginRedirects: true)
        try require(allowed.body == fetched.body, "explicit cross-origin confirmation")
        for (path, expected) in [("/large", SubscriptionFetchError.responseTooLarge), ("/gzip", .responseTooLarge), ("/status", .invalidResponse), ("/invalid", .invalidEncoding), ("/loop", .tooManyRedirects)] {
            do {
                _ = try await SubscriptionFetcher.fetch(url: target.url(path))
                throw FixtureError.checkFailed("failed response was accepted")
            } catch let error as SubscriptionFetchError {
                try require(error == expected, "bounded decoded bytes, status, encoding, and redirects")
            }
        }
        for string in ["file:///etc/passwd", "javascript:alert(1)", "ftp://127.0.0.1/file"] {
            do {
                _ = try await SubscriptionFetcher.fetch(url: URL(string: string)!)
                throw FixtureError.checkFailed("non-HTTP URL accepted")
            } catch let error as SubscriptionFetchError { try require(error == .invalidURL, "scheme allowlist") }
        }
        let dead = try LocalHTTPFixture { _ in LocalHTTPFixture.response(body) }
        let deadURL = dead.url("/?token=private-fixture-token"); dead.stop()
        do {
            _ = try await SubscriptionFetcher.fetch(url: deadURL)
            throw FixtureError.checkFailed("closed fixture accepted")
        } catch let error as SubscriptionFetchError {
            try require(error == .failed, "failed fetch has fixed error")
            try require(!String(reflecting: error).contains("private-fixture-token"), "failed fetch URL redaction")
        }
        let requests = Counter()
        let formatServer = try LocalHTTPFixture(requestHandler: { _, headers in
            requests.increment()
            let userAgent = headers["user-agent"] ?? ""
            let accept = headers["accept"] ?? ""
            guard accept.contains("application/yaml"), accept.contains("text/plain"), !accept.contains("text/html"),
                  !headers.values.contains(where: { $0.contains("private-fixture-token") || $0.contains("://") }) else {
                return LocalHTTPFixture.response(Data(), status: "400 Bad Request")
            }
            if userAgent == "Veyra/0.5.0" {
                return LocalHTTPFixture.response(Data("<!doctype html><html><title>Choose a format</title>private-fixture-token</html>".utf8))
            }
            if userAgent == "Veyra/0.5.0 (Mihomo-compatible; Clash.Meta-compatible)" {
                return LocalHTTPFixture.response(Data("proxies: [{name: Format, type: socks5, server: example.invalid, port: 1080, udp: true}]".utf8))
            }
            return LocalHTTPFixture.response(Data(), status: "400 Bad Request")
        })
        defer { formatServer.stop() }
        let automatic = try await SubscriptionFetcher.fetch(url: formatServer.url("/sub?token=private-fixture-token"))
        let automaticPreview = try NodeImporter.preview(text: automatic.body)
        try require(!automaticPreview.canImport && automaticPreview.diagnosticKind == .htmlResponse, "automatic honest UA yields diagnosable HTML from local format server")
        try require(requests.value == 1, "automatic fetch never retries alternative UAs")
        let explicit = try await SubscriptionFetcher.fetch(url: formatServer.url("/sub?token=private-fixture-token"), format: .mihomo)
        let explicitPreview = try NodeImporter.preview(text: explicit.body)
        try require(explicitPreview.canImport && explicitPreview.nodes.first?.proxy.options?.udp == true, "explicit Mihomo preference negotiates native YAML locally")
        try require(requests.value == 2, "explicit format adds exactly one request without converters")
        try require(!automaticPreview.safeDiagnosticText.contains("private-fixture-token") && !explicitPreview.safeDiagnosticText.contains("example.invalid"), "network body and URL values absent from copied diagnostics")
        let empty = try LocalHTTPFixture { _ in LocalHTTPFixture.response(Data()) }
        defer { empty.stop() }
        let emptyFetched = try await SubscriptionFetcher.fetch(url: empty.url())
        let emptyPreview = try NodeImporter.preview(text: emptyFetched.body)
        try require(!emptyPreview.canImport && emptyPreview.diagnosticKind == .emptyResponse, "empty HTTP response reaches importer diagnostics")
        // Keeping prior successful state on refresh failure is intentionally the caller/store's responsibility.
    }
}
