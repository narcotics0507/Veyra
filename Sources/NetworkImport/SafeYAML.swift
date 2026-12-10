import Foundation
import Yams
import CYaml

// Values never invoke YAML constructors or dynamic type resolution.
indirect enum SafeValue {
    case string(String), scalar(String, type: NodeDiagnosticValueType), object([String: SafeValue]), array([SafeValue])
    // Legacy decoders keep their scalar-text API; strict common options also inspect valueType.
    var text: String? {
        switch self { case let .string(value), let .scalar(value, _): value; default: nil }
    }
    var object: [String: SafeValue]? { if case let .object(value) = self { value } else { nil } }
    var mapping: [String: SafeValue]? { object }
    var array: [SafeValue]? { if case let .array(value) = self { value } else { nil } }
    var isStringScalar: Bool { valueType == .string }
    var valueType: NodeDiagnosticValueType {
        switch self {
        case .string: .string
        case let .scalar(_, type): type
        case .object: .object
        case .array: .array
        }
    }
}

enum SafeYAML {
    static func parse(_ text: String) throws -> SafeValue {
        // Event parsing is iterative. Reject expansion features and excessive nesting BEFORE compose.
        try preflight(text)
        do {
            guard let root = try Yams.Parser(yaml: text, encoding: .utf8).singleRoot() else { throw NodeImportError.invalidInput }
            return try convert(root)
        } catch let error as NodeImportError { throw error }
        catch { throw NodeImportError.invalidInput } // Yams errors include source excerpts: never expose them.
    }

    private static func preflight(_ text: String) throws {
        var parser = yaml_parser_t()
        guard yaml_parser_initialize(&parser) != 0 else { throw NodeImportError.invalidInput }
        defer { yaml_parser_delete(&parser) }
        try Array(text.utf8).withUnsafeBufferPointer { buffer in
            yaml_parser_set_input_string(&parser, buffer.baseAddress, buffer.count)
            var depth = 0, count = 0, documents = 0
            while true {
                var event = yaml_event_t()
                guard yaml_parser_parse(&parser, &event) != 0 else { throw NodeImportError.invalidInput }
                defer { yaml_event_delete(&event) }
                switch event.type {
                case YAML_ALIAS_EVENT: throw NodeImportError.unsafeYAML
                case YAML_SCALAR_EVENT:
                    guard event.data.scalar.anchor == nil, event.data.scalar.tag == nil else { throw NodeImportError.unsafeYAML }
                    count += 1
                    guard depth + 1 <= 32 else { throw NodeImportError.excessiveComplexity }
                case YAML_SEQUENCE_START_EVENT:
                    guard event.data.sequence_start.anchor == nil, event.data.sequence_start.tag == nil else { throw NodeImportError.unsafeYAML }
                    depth += 1; count += 1
                case YAML_MAPPING_START_EVENT:
                    guard event.data.mapping_start.anchor == nil, event.data.mapping_start.tag == nil else { throw NodeImportError.unsafeYAML }
                    depth += 1; count += 1
                case YAML_SEQUENCE_END_EVENT, YAML_MAPPING_END_EVENT: depth -= 1
                case YAML_DOCUMENT_START_EVENT:
                    guard event.data.document_start.tag_directives.start == event.data.document_start.tag_directives.end else { throw NodeImportError.unsafeYAML }
                    documents += 1
                    guard documents == 1 else { throw NodeImportError.invalidInput }
                case YAML_STREAM_END_EVENT: return
                default: break
                }
                guard depth <= 32, count <= 10_000 else { throw NodeImportError.excessiveComplexity }
            }
        }
    }

    private static func convert(_ node: Yams.Node) throws -> SafeValue {
        switch node {
        case let .scalar(scalar):
            // Resolved tags are inspected, never constructed. Quoted numbers/bools stay strings.
            let type: NodeDiagnosticValueType
            switch Tag.Name(rawValue: node.tag.rawValue) {
            case .str: return .string(scalar.string)
            case .bool: type = .boolean
            case .int: type = .integer
            case .float: type = .number
            case .null: type = .null
            default: type = .otherScalar
            }
            return .scalar(scalar.string, type: type)
        case let .sequence(sequence): return .array(try sequence.map(convert))
        case let .mapping(mapping):
            var result: [String: SafeValue] = [:]
            for (key, value) in mapping {
                guard case let .scalar(scalar) = key, scalar.string != "<<", result[scalar.string] == nil else { throw NodeImportError.invalidInput }
                result[scalar.string] = try convert(value)
            }
            return .object(result)
        case .alias: throw NodeImportError.unsafeYAML
        }
    }
}

enum NodeRejectionReason: String, Sendable {
    case invalid, unsupported, insecure, unsupportedSPX, ambiguousXUDP
    case invalidCommonOption, invalidIPVersion, invalidDisplayMetadata, unsupportedTFO, unsupportedMPTCP, unsupportedInterface, unsupportedDialerProxy, unsupportedRoutingMark
    case unsupportedProtocol, unsupportedHysteria2Option, unsupportedAnyTLSOption, wrongProtocolOption
    case unsupportedCA, unsupportedPrivateKey, unsupportedECH, unsupportedTLSOption
    case missingModernCredential, intrinsicTLSRequired, invalidAnyTLSUserinfo, duplicateModernQuery
    case invalidHysteria2Obfs, missingObfsCredential, missingObfsMode, hysteria2CannotDisableUDP
    case invalidHysteria2Bandwidth, invalidHysteria2Ports, invalidHysteria2HopInterval, invalidAnyTLSSession, invalidCertificateFingerprint
    case invalidUDP, invalidALPN, invalidPacketEncoding, conflictingPacketEncoding, invalidFlow
    case missingRealitySNI, missingRealityFingerprint, missingRealityKey, invalidRealityKey, invalidRealityShortID
    case invalidSNI, invalidFingerprint, invalidWSPath, invalidWSHost, invalidGRPC, invalidHost, invalidPort, invalidUsername, invalidName, invalidCredential, invalidCipher, invalidTransport
    var message: String {
        switch self {
        case .invalid: "节点格式或必要字段无效，未导入。"
        case .invalidCommonOption: "通用选项类型或格式无效；布尔值、整数和字符串不会相互转换，未导入。"
        case .invalidDisplayMetadata: "Sub-Store 来源显示元数据必须是至多 4096 字节且无控制字符的字符串；不支持其他类型，未导入。"
        case .invalidIPVersion: "ip-version 必须是 dual、ipv4、ipv6、ipv4-prefer 或 ipv6-prefer，未导入。"
        case .unsupportedTFO: "不支持启用 tfo；当前固定核心与应用模型未验证支持此协议的 TCP Fast Open，未导入。"
        case .unsupportedMPTCP: "不支持启用 mptcp；不会忽略活动连接选项，未导入。"
        case .unsupportedInterface: "不支持活动 interface-name 接口绑定；此字段不是显示元数据，未导入。"
        case .unsupportedDialerProxy: "不支持活动 dialer-proxy 代理链；此字段不是显示元数据，未导入。"
        case .unsupportedRoutingMark: "macOS 不支持非零 routing-mark，未导入。"
        case .unsupported: "节点包含不支持的协议或关键选项，未导入。"
        case .unsupportedProtocol: "节点协议不在支持列表中，未导入。"
        case .unsupportedHysteria2Option: "Hysteria2 包含不支持的关键选项；不会忽略提供商参数，未导入。"
        case .unsupportedAnyTLSOption: "AnyTLS 包含不支持的关键选项；不会忽略提供商参数，未导入。"
        case .wrongProtocolOption: "Hysteria2 obfs/up/down/ports/hop-interval 或 AnyTLS idle-session/disable-reuse 选项用于错误协议，未导入。"
        case .unsupportedCA: "不支持 CA/证书文件或内联 CA 选项；不会读取本地文件，未导入。"
        case .unsupportedPrivateKey: "不支持客户端证书/私钥或密钥路径选项；不会读取本地文件，未导入。"
        case .unsupportedECH: "不支持 ECH 选项；未建模参数不会忽略，未导入。"
        case .unsupportedTLSOption: "不支持 name-cert-verify/ShadowTLS/Restls/JLS 选项，未导入。"
        case .missingModernCredential: "Hysteria2/AnyTLS 缺少有效的必需 password 凭据，未导入。"
        case .intrinsicTLSRequired: "Hysteria2/AnyTLS 固有使用 TLS；不支持 tls:false，未导入。"
        case .invalidAnyTLSUserinfo: "AnyTLS URI 的完整密码必须编码在 userinfo 用户名部分；不支持独立用户名/密码对，未导入。"
        case .duplicateModernQuery: "Hysteria2/AnyTLS URI 包含重复或缺少值的查询参数，未导入。"
        case .invalidHysteria2Obfs: "Hysteria2 obfs 仅支持 salamander 模式；不支持其他模式或空模式，未导入。"
        case .missingObfsCredential: "Hysteria2 salamander 缺少有效的必需 obfs-password 凭据，未导入。"
        case .missingObfsMode: "Hysteria2 obfs-password 缺少必需的 obfs:salamander 模式，未导入。"
        case .hysteria2CannotDisableUDP: "Hysteria2 不支持 udp:false；核心无法通过该字段禁用 UDP，未导入。"
        case .invalidHysteria2Bandwidth: "Hysteria2 up/down 带宽格式或范围无效，未导入。"
        case .invalidHysteria2Ports: "Hysteria2 ports 跳跃端口列表无效，未导入。"
        case .invalidHysteria2HopInterval: "Hysteria2 hop-interval 跳跃间隔无效，未导入。"
        case .invalidAnyTLSSession: "AnyTLS idle-session-check-interval/idle-session-timeout/min-idle-session/disable-reuse 无效，未导入。"
        case .invalidCertificateFingerprint: "参数 fingerprint/pinSHA256 必须是服务器证书 SHA-256 指纹，而非客户端指纹，未导入。"
        case .insecure: "节点要求跳过 TLS 证书验证，已拒绝导入。"
        case .unsupportedSPX: "不支持参数 spx；无法安全保留其语义，未导入。"
        case .ambiguousXUDP: "不支持旧式参数 xudp；请明确使用 packet-encoding，未导入。"
        case .invalidUDP: "参数 udp 无效或此协议不支持启用 UDP，未导入。"
        case .invalidALPN: "参数 alpn 无效；仅支持 TLS VMess、VLESS、Trojan、Hysteria2、AnyTLS 的非空标识列表，未导入。"
        case .invalidPacketEncoding: "参数 packet-encoding 无效；仅支持 VMess、VLESS 的 xudp 或 packetaddr，未导入。"
        case .conflictingPacketEncoding: "参数 packet-encoding 与 packetEncoding 冲突，未导入。"
        case .invalidFlow: "参数 flow 仅支持 TCP/TLS VLESS 的 xtls-rprx-vision；非空无效值不会忽略。"
        case .missingRealitySNI: "REALITY 缺少必需的服务器名称 SNI，未导入。"
        case .missingRealityFingerprint: "REALITY 缺少必需的客户端指纹 fp，未导入。"
        case .missingRealityKey: "REALITY 缺少必需的公钥 public-key，未导入。"
        case .invalidRealityKey: "REALITY 公钥 public-key 无效；仅支持 TLS VLESS 的 43 字节 Base64URL 公钥。"
        case .invalidRealityShortID: "REALITY short-id 无效；必须是最多 16 位偶数长度十六进制。"
        case .invalidSNI: "参数 servername/SNI 无效或需要 TLS，未导入。"
        case .invalidFingerprint: "参数 client-fingerprint 不受支持或需要 TLS；Hysteria2 不支持客户端指纹，未导入。"
        case .invalidWSPath: "参数 ws-opts.path 无效，未导入。"
        case .invalidWSHost: "参数 ws-opts.headers.Host 无效，未导入。"
        case .invalidGRPC: "参数 grpc-service-name 无效，未导入。"
        case .invalidHost: "节点服务器地址无效，未导入。"
        case .invalidPort: "节点端口无效，未导入。"
        case .invalidUsername: "节点用户名无效或此协议不支持用户名，未导入。"
        case .invalidName: "节点名称无效，未导入。"
        case .invalidCredential: "节点凭据字段无效，未导入。"
        case .invalidCipher: "参数 cipher/alterId 无效或不受支持，未导入。"
        case .invalidTransport: "参数 network 或传输相关选项无效或不受支持，未导入。"
        }
    }
}

struct NodeRejection: Error {
    let reason: NodeRejectionReason
    let details: NodeDiagnosticDetails?
    init(reason: NodeRejectionReason, details: NodeDiagnosticDetails? = nil) { self.reason = reason; self.details = details }
    func addingContext(_ context: NodeDiagnosticDetails?) -> Self {
        Self(reason: reason, details: details?.addingContext(context) ?? context)
    }
    var message: String { reason.message }
    static let invalid = Self(reason: .invalid)
    static let unsupported = Self(reason: .unsupported)
    static let insecure = Self(reason: .insecure)
}

