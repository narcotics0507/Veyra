import Foundation
import XCTest
import NetworkPolicy
@testable import NetworkImport
@testable import NetworkImportChecks

final class NodeImporterTests: XCTestCase {
func test_emptyInputIsNoncommittable() throws {
    let preview = try NodeImporter.preview(text: "")
    XCTAssertFalse(preview.canImport)
    XCTAssertEqual(preview.diagnosticKind, .emptyResponse)
    XCTAssertEqual(preview.candidateCount, 0)
}

func test_parserRegressionChecks() throws { try ImportChecks.parserChecks() }

func test_loopbackHTTPRegressionChecks() async throws { try await ImportChecks.fetchChecks() }

func test_HY2AndAnyTLSProtocolRegressionChecks() throws { try ImportChecks.modernProtocolChecks() }

func test_strictCommonBaseAndClosedDiagnosticRegressionChecks() throws { try ImportChecks.commonBaseAndSafeDiagnosticsChecks() }

func test_verifiedSubStoreDisplayMetadataRegressionChecks() throws { try ImportChecks.subStoreDisplayMetadataChecks() }

func test_displayMetadataValuesArePhysicallyRemovedBeforeNodeDecoding() throws {
    let fields = try XCTUnwrap(SafeYAML.parse("{_collectionDisplayName: '', _collectionName: 'https://metadata.example.invalid?token=private', _subDisplayName: 'private-label', _subName: 'private-token', type: anytls}").object)
    let normalized = try CommonNodeOptions.removingDisplayMetadata(fields)
    XCTAssertEqual(normalized.fields.count, 1)
    XCTAssertEqual(normalized.fields["type"]?.text, "anytls")
    XCTAssertEqual(normalized.diagnostics.knownFields.count, 4)
    XCTAssertTrue(normalized.diagnostics.knownFields.allSatisfy { $0.category == .displayMetadataIgnored && $0.valueType == .string })
    var mirror = ""; dump(normalized.diagnostics, to: &mirror)
    XCTAssertFalse(mirror.contains("private"))
    XCTAssertThrowsError(try CommonNodeOptions.removingDisplayMetadata(["_subName": .array([])]))
}

func test_YAMLScalarTypesAndCompatibleDecoderAPI() throws {
    let value = try SafeYAML.parse("quoted: 'false'\nflag: false\ninteger: 0\nfraction: 0.0\nmissing: null\nitems: []")
    let map = try XCTUnwrap(value.object)
    XCTAssertTrue(map["quoted"]?.isStringScalar == true)
    XCTAssertEqual(map["flag"]?.valueType, .boolean)
    XCTAssertEqual(map["integer"]?.valueType, .integer)
    XCTAssertEqual(map["fraction"]?.valueType, .number)
    XCTAssertEqual(map["missing"]?.valueType, .null)
    XCTAssertEqual(map["flag"]?.text, "false")
    XCTAssertEqual(map["items"]?.array?.count, 0)
    let oldRejection = NodeRejection(reason: .invalid)
    XCTAssertNil(oldRejection.details)
    let node = try NodeDecoder.decode(SafeYAML.parse("{type: anytls, server: example.invalid, port: 443, password: fixture, ip-version: ipv4-prefer}"), isLink: false)
    XCTAssertEqual(node.proxy.options?.ipVersion, .ipv4Prefer)
}

func test_modernPrivateCredentialAPIRetainsSecretsOutsideEndpoint() throws {
    let result = try NodeImporter.preview(text: "hy2://primary%3Apassword@[2001:db8::1]?obfs=salamander&obfs-password=secondary%40password#Fixture")
    let node = try XCTUnwrap(result.nodes.first)
    XCTAssertEqual(node.credentialValue(), "primary:password")
    XCTAssertEqual(node.obfsCredentialValue(), "secondary@password")
    XCTAssertNil(node.proxy.credentialReference)
    XCTAssertNil(node.proxy.obfsPasswordReference)
    XCTAssertEqual(node.proxy.options?.hysteria2Obfs, .salamander)
    XCTAssertTrue(PolicyValidator.validate(configuration: .init(proxies: [node.proxy])).contains { $0.severity == .error })
    let json = String(decoding: try JSONEncoder().encode(node.proxy), as: UTF8.self)
    var mirror = ""; dump(result, to: &mirror)
    for secret in ["primary:password", "secondary@password"] {
        XCTAssertFalse(json.contains(secret))
        XCTAssertFalse(mirror.contains(secret))
        XCTAssertFalse(result.safeDiagnosticText.contains(secret))
    }
}

func test_publicProtocolCountsOnlyUseClosedCanonicalKinds() {
    let preview = NodeImportPreview(nodes: [], issues: [], format: .links, sourceDescription: "Fixture", protocolCounts: ["hy2": 2, "HYSTERIA2": 1, "ANYTLS": 4, "untrusted-type-fixture": 8])
    XCTAssertEqual(preview.protocolCounts, ["hysteria2": 3, "anytls": 4])
    XCTAssertFalse(preview.safeDiagnosticText.contains("untrusted-type-fixture"))
    XCTAssertFalse(preview.canImport)
}

func test_importsYAMLProtocolOptionsWithoutSecretsInEndpoints() throws {
    let yaml = """
    proxies:
      - {name: SOCKS, type: socks5, server: example.invalid, port: 1080, username: user, password: secret-password}
      - {name: HTTP, type: http, server: example.invalid, port: 80}
      - {name: HTTPS, type: https, server: example.invalid, port: 443, sni: edge.invalid}
      - {name: SS, type: ss, server: example.invalid, port: 8388, cipher: aes-256-gcm, password: secret-password}
      - name: VMess
        type: vmess
        server: example.invalid
        port: 443
        uuid: 12345678-1234-4234-8234-123456789ABC
        cipher: auto
        alterId: 0
        tls: true
        network: ws
        ws-opts: {path: /socket, headers: {Host: edge.invalid}}
      - name: VLESS
        type: vless
        server: example.invalid
        port: 443
        uuid: 12345678-1234-4234-8234-123456789ABC
        tls: true
        client-fingerprint: chrome
        servername: edge.invalid
        reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: abcd}
        flow: xtls-rprx-vision
      - name: Trojan
        type: trojan
        server: example.invalid
        port: 443
        password: secret-password
        network: grpc
        grpc-opts: {grpc-service-name: rpc}
    """
    let result = try NodeImporter.preview(text: yaml)
    XCTAssertTrue(result.nodes.count == 7)
    XCTAssertTrue(result.issues.isEmpty)
    XCTAssertTrue(result.nodes[4].proxy.options?.wsPath == "/socket")
    XCTAssertTrue(result.nodes[4].proxy.options?.wsHost == "edge.invalid")
    XCTAssertTrue(result.nodes[5].proxy.options?.realityShortID == "abcd")
    XCTAssertTrue(result.nodes[6].proxy.options?.grpcServiceName == "rpc")
    XCTAssertTrue(result.nodes[6].proxy.options?.tls == true)
    XCTAssertTrue(result.nodes.allSatisfy { $0.proxy.credentialReference == nil && $0.proxy.sourceID == nil })
}

func test_unsupportedCriticalOptionsAreRejectedIndividually() throws {
    let yaml = """
    proxies:
      - {name: Good, type: http, server: example.invalid, port: 80}
      - {name: UnsupportedProtocol, type: wireguard, server: example.invalid, port: 443}
      - {name: Plugin, type: ss, server: example.invalid, port: 8388, cipher: aes-128-gcm, password: secret, plugin: obfs}
      - {name: Insecure, type: trojan, server: example.invalid, port: 443, password: secret, skip-cert-verify: true}
      - {name: Headers, type: vmess, server: example.invalid, port: 443, uuid: 12345678-1234-4234-8234-123456789ABC, network: ws, ws-opts: {headers: {Authorization: secret}}}
      - {name: H2, type: vless, server: example.invalid, port: 443, uuid: 12345678-1234-4234-8234-123456789ABC, network: h2}
      - {name: UnknownOption, type: http, server: example.invalid, port: 80, dialer-proxy: secret}
    """
    let result = try NodeImporter.preview(text: yaml)
    XCTAssertTrue(result.nodes.count == 1)
    XCTAssertTrue(result.issues.count == 6)
    XCTAssertTrue(result.issues.allSatisfy { $0.severity == .rejected && !$0.message.contains("secret") })
}

func test_identitiesExcludeAllCredentialKinds() throws {
    let uuid1 = "12345678-1234-4234-8234-123456789ABC", uuid2 = "ABCDEFAB-1234-4234-8234-123456789ABC"
    for type in ["http", "https", "socks5", "ss", "trojan", "vmess", "vless"] {
        let credentialField = ["vmess", "vless"].contains(type) ? "uuid" : "password"
        let extra = type == "ss" ? ", cipher: aes-128-gcm" : (["http", "https", "socks5"].contains(type) ? ", username: user" : "")
        func make(_ secret: String) throws -> ImportedNode {
            try NodeImporter.preview(text: "proxies: [{name: Stable, type: \(type), server: example.invalid, port: 443, \(credentialField): \(secret)\(extra)}]").nodes[0]
        }
        let a = try make(credentialField == "uuid" ? uuid1 : "password-a")
        let b = try make(credentialField == "uuid" ? uuid2 : "password-b")
        XCTAssertTrue(a.identityKey == b.identityKey)
        XCTAssertTrue(a.credentialValue() != b.credentialValue())
    }
}

func test_base64URLSafeAndFragmentsAreBounded() throws {
    let plain = "http://example.invalid:80#" + String(repeating: "长", count: 200) + "%0A%1B"
    let b64 = Data(plain.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    let result = try NodeImporter.preview(text: b64)
    XCTAssertTrue(result.format == .base64Links)
    XCTAssertTrue(result.nodes[0].proxy.name.count <= 80)
    XCTAssertTrue(!result.nodes[0].proxy.name.contains("\n"))
}

func test_duplicateIdentityGetsReviewWarning() throws {
    let result = try NodeImporter.preview(text: "http://user:password-a@example.invalid:80#A\nhttp://user:password-b@example.invalid:80#A")
    XCTAssertTrue(result.nodes.count == 1)
    XCTAssertTrue(result.issues.first?.severity == .warning)
}

func test_fixedErrorsDoNotExposePayloads() {
    let token = "sensitive-fixture-token"
    for source in ["proxies: [!\(token) x]", "proxies: [{password: \(token)}]", "vless://\(token)@example.invalid:443?security=bad"] {
        do {
            let result = try NodeImporter.preview(text: source)
            XCTAssertFalse(result.canImport)
            XCTAssertFalse(result.safeDiagnosticText.contains(token))
        } catch {
            XCTAssertTrue(!error.localizedDescription.contains(token))
            XCTAssertTrue(!String(reflecting: error).contains(token))
        }
    }
}

func test_YAMLHasRealDepthAndCountBoundsBeforeComposition() {
    let inputs = [
        "proxies: " + String(repeating: "[", count: 5000) + "x" + String(repeating: "]", count: 5000),
        "proxies: &nodes [*nodes]",
        "%TAG !x! tag:example.invalid,2026:\n---\nproxies: [!x!test hi]",
        "proxies: [!!str x]",
        "proxies: []\n---\nproxies: []"
    ]
    for text in inputs { XCTAssertThrowsError(try NodeImporter.preview(text: text)) }
}

func test_malformedAndUnsupportedURIsDoNotSilentlyDropQueryOptions() throws {
    let uuid = "12345678-1234-4234-8234-123456789ABC"
    let invalid = [
        "vless://\(uuid)@example.invalid:443?security=tls&security=none",
        "vless://\(uuid)@example.invalid:443?security=tls&alpn=h2,",
        "vless://\(uuid)@example.invalid:443?security=none&pbk=AAAA",
        "vless://\(uuid)@example.invalid:443?security=tls&type=ws&host=x&serviceName=y",
        "trojan://secret@example.invalid:443?security=none",
        "trojan://secret@example.invalid:443?allowInsecure=1",
        "ss://YWVzLTEyOC1nY206c2VjcmV0@example.invalid:8388?plugin=obfs-local",
        "socks5://user:secret@example.invalid:1080?tls=1",
        "http://example.invalid:80/config.json",
        "vless://not-a-uuid@example.invalid:443"
    ]
    let preview = try NodeImporter.preview(text: (["http://example.invalid:80#Good"] + invalid).joined(separator: "\n"))
    XCTAssertTrue(preview.nodes.count == 1)
    XCTAssertTrue(preview.issues.count == invalid.count)
}

func test_redirectPolicyRejectsDowngradesEvenAfterExplicitCrossOriginConfirmation() throws {
    let https = try XCTUnwrap(SubscriptionOrigin(URL(string: "https://example.invalid/sub?token=secret")!))
    let http = try XCTUnwrap(SubscriptionOrigin(URL(string: "http://example.invalid/sub?token=secret")!))
    let downgrade = URL(string: "http://other.invalid/sub?token=secret")!
    XCTAssertEqual(https.redirectRejection(for: downgrade, responseScheme: "https", allowCrossOrigin: true), .insecureRedirect)
    XCTAssertEqual(http.redirectRejection(for: downgrade, responseScheme: "https", allowCrossOrigin: true), .insecureRedirect)
    XCTAssertEqual(https.redirectRejection(for: URL(string: "https://other.invalid/sub?token=secret")!, responseScheme: "https", allowCrossOrigin: false), .redirectRequiresConfirmation(host: "other.invalid"))
    XCTAssertEqual(https.redirectRejection(for: URL(string: "file:///etc/passwd")!, responseScheme: "https", allowCrossOrigin: true), .invalidURL)
    XCTAssertNil(https.redirectRejection(for: URL(string: "https://example.invalid:443/new?token=secret")!, responseScheme: "https", allowCrossOrigin: false))
}

func test_supportedLegacySSAndIPv6() throws {
    let legacy = Data("aes-128-gcm:secret@example.invalid:8388".utf8).base64EncodedString()
    let result = try NodeImporter.preview(text: "ss://\(legacy)#Legacy\nsocks5://[::1]:1080#IPv6")
    XCTAssertTrue(result.nodes.count == 2)
    XCTAssertTrue(result.nodes[0].credentialValue() == "secret")
    XCTAssertTrue(result.nodes[1].proxy.host == "::1")
}
}
