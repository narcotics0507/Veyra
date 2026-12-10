import Foundation
import NetworkPolicy

// The only accepted protocol/alias registry. Decoding, malformed-link classification and
// diagnostic counts deliberately share this closed set; never report an untrusted type.
enum ImportProtocolRegistry {
    private static let kinds: [String: ProxyKind] = [
        "http": .http, "https": .https, "socks5": .socks5, "ss": .shadowsocks,
        "vmess": .vmess, "vless": .vless, "trojan": .trojan,
        "hysteria2": .hysteria2, "hy2": .hysteria2, "anytls": .anytls
    ]
    static func kind(_ raw: String) -> ProxyKind? { kinds[raw.lowercased()] }
    static func linkKind(_ text: String) -> ProxyKind? {
        guard let colon = text.firstIndex(of: ":") else { return nil }
        return kind(String(text[..<colon]))
    }
}

public enum NodeImportFormat: String, Sendable { case clashYAML, links, base64Links, unknown }
public enum NodeImportDiagnosticKind: String, Sendable {
    case nodes, emptyResponse, emptyList, htmlResponse, providerOnly, unsupportedJSON, unknown
}

public struct NodeImportIssue: Identifiable, Sendable {
    public enum Severity: String, Sendable { case warning, rejected }
    public let id: UUID
    public let severity: Severity
    public let itemName: String?
    public let message: String
    let reason: NodeRejectionReason?
    public init(severity: Severity, itemName: String? = nil, message: String) {
        self.id = UUID(); self.severity = severity; self.itemName = itemName; self.message = message; self.reason = nil
    }
    init(reason: NodeRejectionReason, itemName: String?) {
        self.id = UUID(); self.severity = .rejected; self.itemName = itemName; self.message = reason.message; self.reason = reason
    }
}

public struct ImportedNode: Identifiable, Sendable, CustomStringConvertible, CustomReflectable {
    public var id: UUID
    public let proxy: ProxyEndpoint
    public let identityKey: String
    private let credential: String?
    private let obfsCredential: String?
    let diagnosticDetails: NodeDiagnosticDetails?
    init(proxy: ProxyEndpoint, identityKey: String, credential: String?, obfsCredential: String? = nil, diagnosticDetails: NodeDiagnosticDetails? = nil) {
        self.id = proxy.id; self.proxy = proxy; self.identityKey = identityKey; self.credential = credential; self.obfsCredential = obfsCredential; self.diagnosticDetails = diagnosticDetails
    }
    public func credentialValue() -> String? { credential }
    public func obfsCredentialValue() -> String? { obfsCredential }
    public var description: String { "ImportedNode(redacted)" }
    public var customMirror: Mirror { Mirror(self, children: ["value": "redacted"]) }
}

public struct NodeImportPreview: Identifiable, Sendable {
    public let id: UUID
    public let nodes: [ImportedNode]
    public fileprivate(set) var automaticGroups: [AutomaticProxyGroup] = []
    public let issues: [NodeImportIssue]
    public let format: NodeImportFormat
    public let sourceDescription: String
    public let candidateCount: Int
    public let rejectedCount: Int
    public let duplicateCount: Int
    /// Counts all candidates with a recognized protocol, including rejected and duplicate candidates.
    public let protocolCounts: [String: Int]
    public let diagnosticKind: NodeImportDiagnosticKind
    var reasonCounts: [NodeRejectionReason: Int]
    public private(set) var diagnosticDetails: [NodeDiagnosticDetails] = []
    mutating func record(_ details: NodeDiagnosticDetails?) {
        guard let details else { return }
        if let index = diagnosticDetails.firstIndex(where: { $0.stage == details.stage }) { diagnosticDetails[index].mergeCounts(details) }
        else { diagnosticDetails.append(details) }
    }
    public var canImport: Bool { !nodes.isEmpty }

    public init(nodes: [ImportedNode], issues: [NodeImportIssue], format: NodeImportFormat, sourceDescription: String,
                candidateCount: Int? = nil, rejectedCount: Int? = nil, duplicateCount: Int = 0,
                protocolCounts: [String: Int] = [:], diagnosticKind: NodeImportDiagnosticKind = .nodes) {
        self.id = UUID(); self.nodes = nodes; self.issues = Array(issues.prefix(100)); self.format = format; self.sourceDescription = sourceDescription
        let rejected = max(0, rejectedCount ?? issues.filter { $0.severity == .rejected }.count)
        self.rejectedCount = rejected; self.duplicateCount = max(0, duplicateCount)
        self.candidateCount = max(0, candidateCount ?? (nodes.count + rejected + max(0, duplicateCount)))
        self.protocolCounts = protocolCounts.reduce(into: [:]) { counts, entry in
            if let kind = ImportProtocolRegistry.kind(entry.key), entry.value > 0 { counts[kind.rawValue, default: 0] += entry.value }
        }
        self.diagnosticKind = diagnosticKind
        self.reasonCounts = issues.reduce(into: [:]) { counts, issue in
            if let reason = issue.reason { counts[reason, default: 0] += 1 }
        }
    }

    public var summary: String {
        let classification: String
        switch diagnosticKind {
        case .nodes: classification = canImport ? "节点预览" : "没有可安全导入的节点"
        case .emptyResponse: classification = "订阅响应为空"
        case .emptyList: classification = "proxies 列表为空"
        case .htmlResponse: classification = "响应是网页、登录或验证页面，不是节点订阅"
        case .providerOnly: classification = "配置仅包含提供商引用；不会展开或获取提供商"
        case .unsupportedJSON: classification = "不支持此 JSON 结构；请提供 Mihomo proxies 或节点链接"
        case .unknown: classification = "无法识别节点订阅格式"
        }
        return "\(classification)；候选 \(candidateCount)，可导入 \(nodes.count)，拒绝 \(rejectedCount)，重复 \(duplicateCount)。"
    }

    /// Copyable diagnostics are built exclusively from closed codes/messages and numeric counts.
    /// Never incorporate source labels, node fields, issue.message or underlying parser/network errors.
    public var safeDiagnosticText: String {
        var lines = ["Veyra/0.5.0 import", "kind=\(diagnosticKind.rawValue) format=\(format.rawValue)", summary]
        for key in protocolCounts.keys.sorted() { lines.append("protocol.\(key)=\(protocolCounts[key]!)") }
        for reason in reasonCounts.keys.sorted(by: { $0.rawValue < $1.rawValue }) {
            lines.append("\(reason.rawValue)=\(reasonCounts[reason]!): \(reason.message)")
        }
        for details in diagnosticDetails.sorted(by: { $0.stage.rawValue < $1.stage.rawValue }) {
            lines.append("detail.\(details.stage.rawValue).unknownKeys=\(details.unknownKeyCount)")
            for entry in details.knownFields.sorted(by: {
                ($0.knownField.rawValue, $0.category.rawValue, $0.valueType.rawValue) < ($1.knownField.rawValue, $1.category.rawValue, $1.valueType.rawValue)
            }) {
                lines.append("detail.\(details.stage.rawValue).\(entry.category.rawValue).\(entry.knownField.rawValue).\(entry.valueType.rawValue)=\(entry.count)")
            }
        }
        let normalized = diagnosticDetails.flatMap(\.knownFields).filter { $0.category == .defaultNormalized }.reduce(0) { $0 + $1.count }
        if normalized > 0 { lines.append("defaultNormalized=\(normalized): 已验证的中性通用默认值已规范化；不启用接口绑定、代理链或连接选项。") }
        let metadata = diagnosticDetails.flatMap(\.knownFields).filter { $0.category == .displayMetadataIgnored }.reduce(0) { $0 + $1.count }
        if metadata > 0 { lines.append("displayMetadataIgnored=\(metadata): 已忽略经验证的 Sub-Store 来源显示元数据；值不会显示、保存或用于节点身份。") }
        if issues.count == 100 { lines.append("review.limit=100；完整原因计数见上方。") }
        return lines.joined(separator: "\n")
    }
}

public enum NodeImportError: Error, Sendable, LocalizedError {
    case inputTooLarge, invalidInput, excessiveComplexity, unsafeYAML, noValidNodes
    public var errorDescription: String? {
        switch self {
        case .inputTooLarge: "导入内容超过 2 MiB 限制。"
        case .invalidInput: "无法识别导入内容。"
        case .excessiveComplexity: "导入内容过于复杂。"
        case .unsafeYAML: "不支持 YAML 标签、锚点或别名。"
        case .noValidNodes: "没有可安全导入的节点。"
        }
    }
}

public enum NodeImporter {
    public static func preview(text: String, sourceName: String = "粘贴内容") throws -> NodeImportPreview {
        guard text.utf8.count <= 2 * 1_024 * 1_024 else { throw NodeImportError.inputTooLarge }
        let classified = try classify(text, depth: 0)
        var issues: [NodeImportIssue] = classified.hasOtherConfiguration ? [.init(severity: .warning, message: "导入节点和自动选择组。来源中的规则、DNS、TUN 和提供商设置不会应用。")] : []
        var nodes: [ImportedNode] = [], identities = Set<String>()
        var rejected = 0, duplicates = 0, protocols: [String: Int] = [:], reasons: [NodeRejectionReason: Int] = [:]
        var details: [NodeDiagnosticDetails] = []
        func record(_ detail: NodeDiagnosticDetails?) {
            guard let detail else { return }
            if let index = details.firstIndex(where: { $0.stage == detail.stage }) { details[index].mergeCounts(detail) }
            else { details.append(detail) }
        }
        for (index, item) in classified.items.enumerated() {
            if let kind = knownProtocol(item, isLink: classified.isLink) { protocols[kind, default: 0] += 1 }
            do {
                let node = try NodeDecoder.decode(item, isLink: classified.isLink)
                record(node.diagnosticDetails)
                if let note = node.diagnosticDetails {
                    let defaults = note.knownFields.filter { $0.category == .defaultNormalized }.reduce(0) { $0 + $1.count }
                    let metadata = note.knownFields.filter { $0.category == .displayMetadataIgnored }.reduce(0) { $0 + $1.count }
                    if defaults > 0, issues.count < 100 {
                        issues.append(.init(severity: .warning, message: "已验证并规范化 \(defaults) 个中性通用默认值；未启用接口绑定、代理链或连接选项。"))
                    }
                    if metadata > 0, issues.count < 100 {
                        issues.append(.init(severity: .warning, message: "已忽略 \(metadata) 个经验证的 Sub-Store 来源显示元数据字段；值不会显示、保存或用于节点身份。"))
                    }
                }
                if identities.insert(node.identityKey).inserted { nodes.append(node) }
                else {
                    duplicates += 1
                    if issues.count < 100 { issues.append(.init(severity: .warning, itemName: safeLabel(node.proxy.name, fallback: "节点 \(index + 1)"), message: "重复节点已忽略；同一来源内以非凭据信息识别节点。")) }
                }
            } catch {
                let reason = (error as? NodeRejection)?.reason ?? .invalid
                record((error as? NodeRejection)?.details)
                rejected += 1; reasons[reason, default: 0] += 1
                if issues.count < 100 { issues.append(.init(reason: reason, itemName: reviewName(item, ordinal: index + 1))) }
            }
        }
        var result = NodeImportPreview(nodes: nodes, issues: issues, format: classified.format, sourceDescription: safeLabel(sourceName, fallback: "粘贴内容"), candidateCount: classified.items.count, rejectedCount: rejected, duplicateCount: duplicates, protocolCounts: protocols, diagnosticKind: classified.kind)
        let byName = Dictionary(grouping: nodes, by: { $0.proxy.name })
        var groupNames = Set<String>()
        for item in classified.groups.prefix(64) {
            guard let group = item.object, let name = group["name"]?.text,
                  name == safeLabel(name), SubscriptionSource.isValidDisplayName(name),
                  let type = group["type"]?.text, let strategy = AutomaticProxyGroup.Strategy(rawValue: type),
                  group["use"] == nil, group["filter"] == nil, group["exclude-filter"] == nil,
                  group["exclude-type"] == nil, groupNames.insert(name).inserted else { continue }
            let members = group["proxies"]?.array?.compactMap(\.text) ?? []
            var candidates = members.compactMap { name in byName[name]?.count == 1 ? byName[name]?.first : nil }
            if group["include-all"]?.text == "true" || group["include-all-proxies"]?.text == "true" { candidates += nodes }
            var seen = Set<UUID>()
            let ids = candidates.map(\.id).filter { seen.insert($0).inserted }
            guard !ids.isEmpty, ids.count <= 1024 else { continue }
            let interval = min(3600, max(30, (group["interval"]?.text).flatMap(Int.init) ?? 300))
            let tolerance = min(1000, max(0, (group["tolerance"]?.text).flatMap(Int.init) ?? 50))
            result.automaticGroups.append(.init(name: name, strategy: strategy, members: ids, interval: interval, tolerance: tolerance))
        }
        result.reasonCounts = reasons
        for detail in details { result.record(detail) }
        return result
    }

    private struct Classification {
        var items: [SafeValue] = []
        var format: NodeImportFormat = .unknown
        var kind: NodeImportDiagnosticKind
        var isLink = false
        var hasOtherConfiguration = false
        var groups: [SafeValue] = []
    }

    private static func classify(_ text: String, depth: Int) throws -> Classification {
        guard text.utf8.count <= 2 * 1_024 * 1_024 else { throw NodeImportError.inputTooLarge }
        let input = text.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}")))
        if input.isEmpty { return .init(kind: .emptyResponse) }
        // Check structure before URI heuristics: web pages and JSON often contain embedded URLs.
        if input.range(of: #"(?is)^(?:<!--.*?-->\s*)*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<form\b|<title\b|<script\b|<\?xml\b|<div\b)"#, options: .regularExpression) != nil {
            return .init(kind: .htmlResponse)
        }
        // Known broken schemes are reviewable nodes too, before YAML can interpret the colon.
        if ImportProtocolRegistry.linkKind(input) != nil, !input.contains("://") {
            let lines = input.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            guard lines.count <= 10_000 else { throw NodeImportError.excessiveComplexity }
            return .init(items: lines.map { .string($0) }, format: .links, kind: .nodes, isLink: true)
        }
        let structured = input.hasPrefix("{") || input.hasPrefix("[") || input.range(of: #"(?m)^[ \t]*(?:[A-Za-z][A-Za-z0-9_-]*[ \t]*:[ \t]*(?:$|[^/])|---(?:[ \t]|$)|%YAML|%TAG)"#, options: .regularExpression) != nil
        if structured {
            let root = try SafeYAML.parse(input)
            guard let mapping = root.object else {
                return .init(kind: input.hasPrefix("[") || input.hasPrefix("{") ? .unsupportedJSON : .unknown)
            }
            if let value = mapping["proxies"] {
                guard case let .array(proxies) = value else { throw NodeImportError.invalidInput }
                let providerOnly = proxies.isEmpty && mapping["proxy-providers"] != nil
                return .init(items: proxies, format: .clashYAML, kind: providerOnly ? .providerOnly : (proxies.isEmpty ? .emptyList : .nodes),
                             isLink: false, hasOtherConfiguration: mapping.keys.contains { $0 != "proxies" && $0 != "proxy-groups" },
                             groups: mapping["proxy-groups"]?.array ?? [])
            }
            if mapping["proxy-providers"] != nil { return .init(format: .clashYAML, kind: .providerOnly) }
            return .init(kind: input.hasPrefix("{") || mapping["outbounds"] != nil || mapping["inbounds"] != nil ? .unsupportedJSON : .unknown)
        }
        if input.contains("://") {
            let lines = input.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            guard lines.count <= 10_000 else { throw NodeImportError.excessiveComplexity }
            return .init(items: lines.map { .string($0) }, format: .links, kind: .nodes, isLink: true)
        }
        if depth < 2, let data = decodeBase64(input), let decoded = String(data: data, encoding: .utf8) {
            var result = try classify(decoded, depth: depth + 1)
            if result.isLink { result.format = .base64Links }
            return result
        }
        return .init(kind: .unknown)
    }

    private static func knownProtocol(_ item: SafeValue, isLink: Bool) -> String? {
        let raw: String?
        if isLink, let value = item.text, let colon = value.firstIndex(of: ":") { raw = String(value[..<colon]).lowercased() }
        else { raw = item.object?["type"]?.text?.lowercased() }
        guard let raw else { return nil }
        return ImportProtocolRegistry.kind(raw)?.rawValue
    }
}

private func reviewName(_ item: SafeValue, ordinal: Int) -> String {
    let fallback = "节点 \(ordinal)"
    if let name = item.object?["name"]?.text { return safeLabel(name, fallback: fallback) }
    if let link = item.text, let hash = link.lastIndex(of: "#"), let name = String(link[link.index(after: hash)...]).removingPercentEncoding { return safeLabel(name, fallback: fallback) }
    return fallback
}

func safeLabel(_ text: String, fallback: String = "导入节点") -> String {
    let lower = text.lowercased()
    let markers = ["://", "password", "passwd", "token", "secret", "uuid", "authorization", "bearer", "credential", "private-key", "public-key", "?", "@", "=", "&"]
    guard !markers.contains(where: lower.contains), text.range(of: #"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_+/=-]{32,}"#, options: .regularExpression) == nil else { return fallback }
    var clean = String(text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && !CharacterSet(charactersIn: "\u{202A}\u{202B}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}").contains($0) }.prefix(80)).trimmingCharacters(in: .whitespacesAndNewlines)
    while clean.utf8.count > 240 { clean.removeLast() }
    return clean.isEmpty ? fallback : clean
}

func decodeBase64(_ string: String) -> Data? {
    let value = string.filter { !$0.isWhitespace }.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    guard value.utf8.count <= 2 * 1_024 * 1_024, value.count % 4 != 1 else { return nil }
    return Data(base64Encoded: value + String(repeating: "=", count: (4 - value.count % 4) % 4))
}
