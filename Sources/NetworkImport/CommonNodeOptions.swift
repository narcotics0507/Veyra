import Foundation
import NetworkPolicy

public enum NodeDiagnosticStage: String, Codable, Sendable { case yamlNode, uriQuery }
public enum NodeDiagnosticValueType: String, Codable, Sendable { case string, boolean, integer, number, null, array, object, otherScalar }
public enum NodeDiagnosticCategory: String, Codable, Sendable { case observed, defaultNormalized, displayMetadataIgnored, unsupportedActive, typeInvalid }

/// This closed registry is the only source of field identifiers in diagnostic output.
/// An arbitrary input key must never be retained, printed or hashed.
public enum NodeDiagnosticField: String, Codable, Sendable, CaseIterable {
    case name, type, server, port, password, tls, servername, sni, peer, udp, alpn, fingerprint
    case skipCertificateVerify = "skip-cert-verify", clientFingerprint = "client-fingerprint"
    case tfo, mptcp, routingMark = "routing-mark", interfaceName = "interface-name", dialerProxy = "dialer-proxy", ipVersion = "ip-version"
    case clientMetadata = "client-metadata"
    case collectionDisplayName = "_collectionDisplayName", collectionName = "_collectionName"
    case subDisplayName = "_subDisplayName", subName = "_subName"
    case obfs, obfsPassword = "obfs-password", up, down, ports, hopInterval = "hop-interval"
    case idleSessionCheckInterval = "idle-session-check-interval", idleSessionTimeout = "idle-session-timeout", minIdleSession = "min-idle-session", disableReuse = "disable-reuse"
    case ca, caString = "ca-str", caFile = "ca-file", caPath = "ca-path", certificate, certificatePath = "certificate-path"
    case privateKey = "private-key", privateKeyPath = "private-key-path", clientKey = "client-key", clientCert = "client-cert", clientCertificate = "client-certificate"
    case ech, echOptions = "ech-opts", echConfig = "ech-config", echConfigAlias = "echConfig"
    case nameCertVerify = "name-cert-verify", shadowTLSOptions = "shadow-tls-opts", restlsOptions = "restls-opts", jlsOptions = "jls-opts"
    case network, realityOptions = "reality-opts", wsOptions = "ws-opts", grpcOptions = "grpc-opts", xhttpOptions = "xhttp-opts"
    case username, uuid, cipher, alterID = "alterId", flow, packetEncoding = "packet-encoding", packetEncodingAlias = "packetEncoding", spx, xudp
    // Existing, explicitly supported URI spellings; registry membership does not grant acceptance.
    case insecure, allowInsecure, pinSHA256, clientfp, security, encryption, fp, pbk, sid, host, path, serviceName, mode, headerType
}

public struct NodeKnownFieldDiagnostic: Codable, Equatable, Sendable {
    public let knownField: NodeDiagnosticField
    public let valueType: NodeDiagnosticValueType
    public let category: NodeDiagnosticCategory
    public var count: Int
    init(_ field: NodeDiagnosticField, _ type: NodeDiagnosticValueType, _ category: NodeDiagnosticCategory, count: Int = 1) {
        knownField = field; valueType = type; self.category = category; self.count = count
    }
}

/// Contains no input strings, source labels, names, references, URLs or scalar values.
public struct NodeDiagnosticDetails: Codable, Equatable, Sendable {
    public let stage: NodeDiagnosticStage
    public var knownFields: [NodeKnownFieldDiagnostic]
    public var unknownKeyCount: Int
    init(stage: NodeDiagnosticStage, knownFields: [NodeKnownFieldDiagnostic] = [], unknownKeyCount: Int = 0) {
        self.stage = stage; self.knownFields = knownFields; self.unknownKeyCount = unknownKeyCount
    }
    static func inspect(_ fields: [String: SafeValue], stage: NodeDiagnosticStage) -> Self {
        var result = Self(stage: stage)
        for (key, value) in fields {
            if let field = NodeDiagnosticField(rawValue: key) {
                result.knownFields.append(.init(field, value.valueType, .observed))
            } else { result.unknownKeyCount += 1 }
        }
        result.knownFields.sort { $0.knownField.rawValue < $1.knownField.rawValue }
        return result
    }
    mutating func mark(_ field: NodeDiagnosticField, type: NodeDiagnosticValueType, category: NodeDiagnosticCategory) {
        knownFields.removeAll { $0.knownField == field }
        knownFields.append(.init(field, type, category))
    }
    mutating func mergeCounts(_ other: Self) {
        unknownKeyCount += other.unknownKeyCount
        for entry in other.knownFields {
            if let index = knownFields.firstIndex(where: { $0.knownField == entry.knownField && $0.valueType == entry.valueType && $0.category == entry.category }) {
                knownFields[index].count += entry.count
            } else { knownFields.append(entry) }
        }
    }
    func addingContext(_ context: Self?) -> Self {
        guard let context, context.stage == stage else { return self }
        var result = context
        for entry in knownFields { result.mark(entry.knownField, type: entry.valueType, category: entry.category) }
        result.unknownKeyCount = max(unknownKeyCount, context.unknownKeyCount)
        return result
    }
}

enum CommonNodeOptions {
    static let fields: Set<String> = ["tfo", "mptcp", "routing-mark", "interface-name", "dialer-proxy", "ip-version"]
    static let displayMetadata: [NodeDiagnosticField] = [.collectionDisplayName, .collectionName, .subDisplayName, .subName]
    static let displayMetadataFields = Set(displayMetadata.map(\.rawValue))
    static let maximumDisplayMetadataBytes = 4096

    /// Exact provenance labels assigned from subscription/collection .name/.displayName by
    /// Sub-Store's compareCollection/compareSub; these are not transport/session options.
    /// https://github.com/sub-store-org/Sub-Store/blob/c16086ba70a780243ccb74cfcce82dab84f00398/backend/src/restful/preview.js
    /// Pinned Mihomo adapter/parser.go and common/structure/structure.go ignore these unmatched
    /// fields; BasicOption/Hysteria2Option/AnyTLSOption have no matching field or remain capture.
    /// Do not generalize this list to an underscore prefix or to client-metadata.
    static func removingDisplayMetadata(_ input: [String: SafeValue]) throws -> (fields: [String: SafeValue], diagnostics: NodeDiagnosticDetails) {
        var fields = input
        var diagnostics = NodeDiagnosticDetails(stage: .yamlNode)
        var invalid = false
        for key in displayMetadata {
            guard let value = fields.removeValue(forKey: key.rawValue) else { continue }
            guard value.isStringScalar, let text = value.text, text.utf8.count <= maximumDisplayMetadataBytes,
                  !text.unicodeScalars.contains(where: {
                      CharacterSet.controlCharacters.contains($0) || CharacterSet.illegalCharacters.contains($0)
                          || $0.properties.generalCategory == .format || $0.properties.generalCategory == .lineSeparator
                          || $0.properties.generalCategory == .paragraphSeparator
                  }) else {
                invalid = true
                diagnostics.mark(key, type: value.valueType, category: .typeInvalid)
                continue
            }
            // Even URL/token-looking label values are discarded, never displayed or persisted.
            diagnostics.mark(key, type: .string, category: .displayMetadataIgnored)
        }
        if invalid { throw NodeRejection(reason: .invalidDisplayMetadata, details: diagnostics) }
        return (fields, diagnostics)
    }
    struct Parsed {
        var ipVersion: NodeIPVersion?
        var diagnostics = NodeDiagnosticDetails(stage: .yamlNode)
    }
    /// Only modern YAML nodes use BasicOption. No new URI aliases are implied.
    static func parse(_ fields: [String: SafeValue]) throws -> Parsed {
        var result = Parsed()
        var failure: NodeRejectionReason?
        func mark(_ key: NodeDiagnosticField, _ value: SafeValue, _ category: NodeDiagnosticCategory, _ reason: NodeRejectionReason? = nil) {
            result.diagnostics.mark(key, type: value.valueType, category: category)
            if failure == nil { failure = reason }
        }
        for key in [NodeDiagnosticField.tfo, .mptcp] {
            guard let value = fields[key.rawValue] else { continue }
            guard value.valueType == .boolean, let text = value.text?.lowercased(), ["true", "false"].contains(text) else {
                mark(key, value, .typeInvalid, .invalidCommonOption); continue
            }
            if text == "false" { mark(key, value, .defaultNormalized) }
            else { mark(key, value, .unsupportedActive, key == .tfo ? .unsupportedTFO : .unsupportedMPTCP) }
        }
        if let value = fields["routing-mark"] {
            if value.valueType == .integer, let text = value.text,
               text.range(of: #"^-?(?:0|[1-9][0-9]*)$"#, options: .regularExpression) != nil, let number = Int(text) {
                if number == 0 { mark(.routingMark, value, .defaultNormalized) }
                else { mark(.routingMark, value, .unsupportedActive, .unsupportedRoutingMark) }
            } else { mark(.routingMark, value, .typeInvalid, .invalidCommonOption) }
        }
        for key in [NodeDiagnosticField.interfaceName, .dialerProxy] {
            guard let value = fields[key.rawValue] else { continue }
            guard value.valueType == .string, let text = value.text,
                  text.utf8.count <= 8192, !text.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
                mark(key, value, .typeInvalid, .invalidCommonOption); continue
            }
            if text.isEmpty { mark(key, value, .defaultNormalized) }
            else { mark(key, value, .unsupportedActive, key == .interfaceName ? .unsupportedInterface : .unsupportedDialerProxy) }
        }
        if let value = fields["ip-version"] {
            if value.valueType == .string, let raw = value.text, let version = NodeIPVersion(rawValue: raw) { result.ipVersion = version }
            else { mark(.ipVersion, value, .typeInvalid, .invalidIPVersion) }
        }
        if let failure { throw NodeRejection(reason: failure, details: result.diagnostics) }
        return result
    }
}
