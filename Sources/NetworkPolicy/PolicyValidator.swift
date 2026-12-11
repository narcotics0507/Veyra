import Foundation

public enum ValidationSeverity: String, Sendable {
    case error, warning
}

public struct ValidationIssue: Identifiable, Equatable, Sendable {
    public let id: String
    public let severity: ValidationSeverity
    public let message: String

    public init(id: String, severity: ValidationSeverity, message: String) {
        self.id = id
        self.severity = severity
        self.message = message
    }
}

/// Pure validation. Lower priority numbers run first; equal priorities retain array order.
public struct PolicyValidator: Sendable {
    public init() {}

    public static func validate(profile: NetworkProfile, proxies: [ProxyEndpoint]) -> [ValidationIssue] {
        var result = ValidationCollector()
        result.proxies(proxies)
        result.profile(profile, proxies: proxies, path: "profile")
        return result.issues
    }

    static func validateForCompilation(profile: NetworkProfile, proxies: [ProxyEndpoint], activeProxyIDs: Set<UUID>) -> [ValidationIssue] {
        var result = ValidationCollector()
        result.proxies(proxies.filter { activeProxyIDs.contains($0.id) })
        result.profile(profile, proxies: proxies, path: "profile")
        return result.issues
    }

    public static func validate(configuration: AppConfiguration) -> [ValidationIssue] {
        var result = ValidationCollector()
        if ![1, 2].contains(configuration.schemaVersion) {
            result.add("schemaVersion", "仅支持配置架构版本 1 与 2，不能忽略未知版本的语义。")
        }
        result.limit(configuration.profiles.count, maximum: 100, path: "profiles.count")
        result.limit(configuration.automations.count, maximum: 1_000, path: "automations.count")
        result.subscriptions(configuration.subscriptions)
        if let selection = configuration.preferences.defaultProxySelection {
            let ids = configuration.proxyIDs(for: selection)
            if ids.isEmpty || !Set(ids).isSubset(of: Set(configuration.proxies.map(\.id))) {
                result.add("preferences.defaultProxySelection", "全局默认出口不存在，请选择其他节点。")
            }
        }
        let sourceIDs = Set(configuration.subscriptions.map(\.id))
        for (index, proxy) in configuration.proxies.enumerated() {
            if let sourceID = proxy.sourceID, !sourceIDs.contains(sourceID) {
                result.add("proxies[\(index)].sourceID", "节点引用的订阅源不存在。")
            }
        }
        result.preferences(configuration.preferences, profileIDs: Set(configuration.profiles.map(\.id)))
        result.proxies(configuration.proxies)
        result.identities(configuration.profiles.map { ($0.id, $0.name) }, path: "profiles", validateNames: false)
        if configuration.profiles.isEmpty {
            result.add("profiles.empty", "配置中没有网络方案，不会自动应用任何策略。", .warning)
        }
        for (index, profile) in configuration.profiles.enumerated() {
            result.profile(profile, proxies: configuration.proxies, path: "profiles[\(index)]")
        }
        let profileIDs = Set(configuration.profiles.map(\.id))
        if let selected = configuration.selectedProfileID {
            if !profileIDs.contains(selected) {
                result.add("selectedProfileID", "选中的默认方案不存在。")
            }
        } else if !configuration.profiles.isEmpty {
            result.add("selectedProfileID", "尚未选择默认方案；不会隐式选择第一个方案。", .warning)
        }
        result.identities(configuration.automations.map { ($0.id, $0.name) }, path: "automations")
        var automationKeys = Set<String>()
        for (index, rule) in configuration.automations.enumerated() {
            let path = "automations[\(index)]"
            if !profileIDs.contains(rule.profileID) {
                result.add(path + ".profileID", "自动化规则引用的方案不存在。")
            }
            if let ssid = rule.wifiSSID,
               ssid.isEmpty || ssid.utf8.count > 32 || !PolicySyntax.isSafeText(ssid, maximum: 32) {
                result.add(path + ".wifiSSID", "Wi-Fi 名称必须是 1～32 字节的安全文本。")
            }
            result.priority(rule.priority, path: path + ".priority")
            if let group = rule.conditions {
                result.conditions(group, path: path + ".conditions")
                if group.conditions.isEmpty {
                    result.add(path + ".conditions.empty", "空条件不是通配符，不会自动切换。", .warning)
                }
            }
            if rule.requiresReview || rule.conditions == nil {
                result.add(path + ".review", "旧规则或待复核规则不会自动切换。", .warning)
            }
            // Legacy duplicate metadata remains a compatibility diagnostic, not executable intent.
            if rule.enabled && rule.conditions == nil {
                let key = rule.context.rawValue + "|" + (rule.wifiSSID.map { "ssid:" + $0 } ?? "any")
                if !automationKeys.insert(key).inserted {
                    result.add(path + ".ambiguous", "存在条件相同的旧自动化规则，请先人工复核。")
                }
            }
        }
        return result.issues
    }
}

private struct ValidationCollector {
    var issues: [ValidationIssue] = []

    mutating func add(_ id: String, _ message: String, _ severity: ValidationSeverity = .error) {
        issues.append(ValidationIssue(id: id, severity: severity, message: message))
    }

    mutating func name(_ value: String, path: String) {
        if PolicySyntax.nameKey(value).isEmpty || !PolicySyntax.isSafeText(value, maximum: 256) {
            add(path, "名称不能为空，且不得包含控制字符、换行或不可见格式字符（最多 256 字节）。")
        }
    }

    mutating func identities(_ values: [(UUID, String)], path: String, validateNames: Bool = true, duplicateNameSeverity: ValidationSeverity = .error) {
        var ids = Set<UUID>()
        var names = Set<String>()
        for (index, value) in values.enumerated() {
            let item = "\(path)[\(index)]"
            if !ids.insert(value.0).inserted { add(item + ".id", "标识符重复，引用将产生歧义。") }
            if validateNames { name(value.1, path: item + ".name") }
            if !names.insert(PolicySyntax.nameKey(value.1)).inserted {
                add(item + ".name.duplicate", "名称重复（忽略首尾空白和大小写）；引用始终使用唯一标识符。", duplicateNameSeverity)
            }
        }
    }

    mutating func proxies(_ proxies: [ProxyEndpoint]) {
        limit(proxies.count, maximum: 10_000, path: "proxies.count")
        identities(proxies.map { ($0.id, $0.name) }, path: "proxies", duplicateNameSeverity: .warning)
        for (index, proxy) in proxies.enumerated() {
            let path = "proxies[\(index)]"
            if PolicySyntax.host(proxy.host) == nil { add(path + ".host", "代理地址必须是合法的主机名、IPv4 或 IPv6，不得包含 URL、端口或配置片段。") }
            if !PolicySyntax.port(proxy.port) { add(path + ".port", "代理端口必须在 1～65535 之间。") }
            if !PolicySyntax.isSafeText(proxy.username, maximum: 255) {
                add(path + ".username", "代理用户名过长或包含不安全控制字符。")
            }
            if let reference = proxy.credentialReference {
                if reference.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !PolicySyntax.isSafeText(reference, maximum: 1_024) {
                    add(path + ".credentialReference", "凭据引用不能为空或包含不安全控制字符。")
                } else {
                    add(path + ".credentials", "预览不读取凭据引用、不包含密码；实际认证与引擎验证待完成。", .warning)
                }
            } else if !proxy.username.isEmpty {
                add(path + ".credentials", "代理已设置用户名但没有凭据引用；预览不包含密码，认证尚未验证。", .warning)
            }
            if let reference = proxy.obfsPasswordReference,
               reference.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !PolicySyntax.isSafeText(reference, maximum: 1_024) {
                add(path + ".obfsPasswordReference", "混淆密码引用不能为空或包含不安全控制字符。")
            }
            if ![.socks5, .http, .https].contains(proxy.kind) && !proxy.username.isEmpty {
                add(path + ".username.unsupported", "此协议不使用用户名；密码或 UUID 必须通过私有凭据引用提供。")
            }
            if let identity = proxy.sourceIdentity,
               identity.utf8.count != 64 || !identity.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) {
                add(path + ".sourceIdentity", "订阅节点身份必须为 64 字节的小写十六进制摘要。")
            }
            options(proxy, path: path + ".options")
        }
    }

    mutating func profile(_ profile: NetworkProfile, proxies: [ProxyEndpoint], path: String) {
        name(profile.name, path: path + ".name")
        limit(profile.rules.count, maximum: 10_000, path: path + ".rules.count")
        limit(profile.dnsPolicies.count, maximum: 256, path: path + ".dnsPolicies.count")
        if let icon = profile.icon,
           icon.isEmpty || icon.utf8.count > 128 || !icon.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 46 || $0 == 45 || $0 == 95 }) {
            add(path + ".icon", "图标必须是最多 128 字节的符号名称。")
        }
        if let tint = profile.tint {
            let named = ["blue", "cyan", "teal", "green", "mint", "indigo", "purple", "pink", "red", "orange", "yellow", "gray", "grey", "graphite", "ocean", "violet", "amber", "coral"]
            let hex = tint.hasPrefix("#") && [7, 9].contains(tint.utf8.count) && tint.dropFirst().utf8.allSatisfy { (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }
            if !named.contains(tint) && !hex { add(path + ".tint", "颜色必须为支持的颜色名称或 #RRGGBB / #RRGGBBAA。") }
        }
        let proxyIDs = Set(proxies.map(\.id))
        let dnsIDs = Set(profile.dnsPolicies.map(\.id))
        if let id = profile.defaultProxyID, !proxyIDs.contains(id) {
            add(path + ".defaultProxyID", "默认代理引用不存在。")
        }
        if profile.defaultAction == .proxy && profile.defaultProxyID == nil && profile.defaultProxyGroup == nil {
            add(path + ".defaultProxyID.required", "默认路由选择代理时必须明确指定代理；不能自动降级为直连。")
        }
        if let group = profile.defaultProxyGroup, profile.defaultAction == .proxy {
            if !SubscriptionSource.isValidDisplayName(group.name) ||
                group.members.isEmpty || group.members.count > 1024 || Set(group.members).count != group.members.count ||
                !Set(group.members).isSubset(of: proxyIDs) || !(30...3600).contains(group.interval) ||
                !(0...1000).contains(group.tolerance) {
                add(path + ".defaultProxyGroup", "自动选择的节点或测速设置有误。")
            }
        }
        if profile.defaultAction != .proxy && profile.defaultProxyID != nil {
            add(path + ".defaultProxyID.unused", "默认路由不是代理，已设置的默认代理引用不会使用。", .warning)
        }
        identities(profile.rules.map { ($0.id, $0.name) }, path: path + ".rules")
        identities(profile.dnsPolicies.map { ($0.id, $0.name) }, path: path + ".dnsPolicies")
        var matches = Set<String>()
        var priorities = Set<Int>()
        var catchAllSeen = false
        for (index, rule) in profile.rules.enumerated() {
            let item = "\(path).rules[\(index)]"
            priority(rule.priority, path: item + ".priority.bounds")
            if let port = rule.match.destinationPort, !PolicySyntax.port(port) {
                add(item + ".port", "目标端口必须在 1～65535 之间。")
            }
            if rule.match.kind != .ipCIDR && rule.match.noResolve != nil {
                add(item + ".noResolve", "no-resolve 仅适用于目标 IP CIDR 规则，其他规则不能设置此选项。")
            }
            if PolicySyntax.matchKey(rule.match) == nil {
                let requirement: String
                switch rule.match.kind {
                case .domain: requirement = "完整域名（ASCII 或显式 Punycode）"
                case .domainSuffix: requirement = "域名后缀，不支持通配符；可使用单个前导点"
                case .domainWildcard: requirement = "域名通配符，例如 *.example.com 或 api?.example.com"
                case .application: requirement = "应用 bundle identifier（例如 com.apple.Safari），不是进程名或路径"
                case .ipCIDR: requirement = "合法 IPv4/IPv6 CIDR，例如 10.0.0.0/8 或 2001:db8::/32"
                case .mihomo: requirement = "受支持的 Mihomo 匹配条件，例如 GEOSITE,cn"
                case .all: requirement = "空字符串或 *；全部匹配不能附带其他匹配值"
                }
                add(item + ".match", "匹配值无效，需要" + requirement + "。")
            }
            if rule.match.kind == .mihomo && (rule.match.destinationPort != nil || rule.match.transport != .any || rule.dnsPolicyID != nil) {
                add(item + ".mihomo", "Mihomo 条件自带端口和协议条件，请在条件中填写。DNS 请在场景 DNS 中设置。")
            }
            if rule.match.kind == .application,
               rule.match.applicationBundlePath.flatMap(PolicySyntax.applicationBundlePath) == nil {
                add(item + ".application", "请重新选择本机的应用。", .warning)
            }
            if rule.captureAllAppTraffic == true {
                let node = proxies.first { $0.id == rule.proxyID }
                if rule.match.kind != .application || rule.match.applicationBundlePath == nil ||
                    rule.match.applicationBundlePath?.contains(where: { ";,*?".contains($0) }) == true || rule.action != .proxy ||
                    rule.match.transport != .any || rule.match.destinationPort != nil ||
                    node == nil || node?.kind == .http || node?.kind == .https || node?.options?.udp == false {
                    add(item + ".appTraffic", "应用全流量需要选择支持 UDP 的节点，匹配范围须包括全部端口和协议。")
                }
            }
            if let id = rule.proxyID, !proxyIDs.contains(id) {
                add(item + ".proxyID", "规则引用的代理不存在。")
            }
            if rule.action == .proxy && rule.proxyID == nil {
                add(item + ".proxyID.required", "代理规则必须明确指定代理；不会借用默认代理或降级直连。")
            }
            if rule.action != .proxy && rule.proxyID != nil {
                add(item + ".proxyID.unused", "该规则不是代理动作，代理引用不会使用。", .warning)
            }
            if let id = rule.dnsPolicyID, !dnsIDs.contains(id) {
                add(item + ".dnsPolicyID", "规则引用的 DNS 策略不存在。")
            }
            if rule.enabled {
                if let key = PolicySyntax.matchKey(rule.match), !matches.insert(key).inserted {
                    add(item + ".duplicateMatch", "已启用规则具有完全相同的匹配条件，后续规则永远无法生效。")
                }
                if !priorities.insert(rule.priority).inserted {
                    add(item + ".priority", "规则优先级相同；数值越小越先执行，同值严格保持原始列表顺序。", .warning)
                }
            }
        }
        for (index, rule) in PolicySyntax.orderedRules(profile.rules).enumerated() {
            if catchAllSeen {
                add(path + ".rules.shadowed[\(index)]", "规则“\(rule.name)”位于无条件规则之后，无法命中。", .warning)
            }
            if rule.match.kind == .all && rule.match.destinationPort == nil && rule.match.transport == .any {
                catchAllSeen = true
            }
        }
        var zones = Set<String>()
        for (index, policy) in profile.dnsPolicies.enumerated() {
            dns(policy, path: "\(path).dnsPolicies[\(index)]", zones: &zones)
        }
        if !zones.contains(".") {
            add(path + ".dns.default", "未配置根域 DNS 策略；预览对未匹配域名返回 REFUSED，不会隐式使用公共 DNS。", .warning)
        }
    }

    mutating func limit(_ count: Int, maximum: Int, path: String) {
        if count > maximum { add(path, "数量超出安全上限 \(maximum)。") }
    }

    mutating func priority(_ value: Int, path: String) {
        if !(0...1_000_000).contains(value) { add(path, "优先级必须在 0～1000000 之间。") }
    }

    func validReference(_ value: String) -> Bool {
        !value.isEmpty && value == value.trimmingCharacters(in: .whitespacesAndNewlines)
            && PolicySyntax.isSafeText(value, maximum: 512)
            && !value.contains(where: { $0.isWhitespace })
            && !value.lowercased().hasPrefix("https:") && !value.lowercased().hasPrefix("http:")
            && !value.contains("?") && !value.contains("#") && !value.contains("@")
    }

    mutating func subscriptions(_ sources: [SubscriptionSource]) {
        limit(sources.count, maximum: 256, path: "subscriptions.count")
        identities(sources.map { ($0.id, $0.name) }, path: "subscriptions")
        for (index, source) in sources.enumerated() {
            let path = "subscriptions[\(index)]"
            if !SubscriptionSource.isValidDisplayName(source.name) { add(path + ".name.publicMetadata", "订阅名称必须是最多 256 字节的安全显示文本，不能包含 URL、路径式主机名或认证信息。") }
            if PolicySyntax.host(source.displayHost) == nil { add(path + ".displayHost", "订阅仅保存显示主机名；不能保存 URL、路径、令牌或用户信息。") }
            if let reference = source.urlReference, !validReference(reference) { add(path + ".urlReference", "订阅地址必须通过安全的私有引用保存，不能直接保存 URL。") }
            if !source.refreshInterval.isFinite || !(300...2_592_000).contains(source.refreshInterval) { add(path + ".refreshInterval", "订阅刷新间隔必须在 300～2592000 秒之间。") }
            if let error = source.lastError,
               !PolicySyntax.isSafeText(error, maximum: 512) || error.contains("://") || error.contains("?") || error.contains("@") {
                add(path + ".lastError", "订阅错误必须是脱敏的简短文本，不能含 URL 或认证信息。")
            }
        }
    }

    mutating func preferences(_ preferences: ProductPreferences, profileIDs: Set<UUID>) {
        if !["system", "light", "dark"].contains(preferences.appearance) { add("preferences.appearance", "外观只能为 system、light 或 dark。") }
        if let id = preferences.manualProfileLockID, !profileIDs.contains(id) { add("preferences.manualProfileLockID", "手动锁定的方案不存在。") }
        do { try preferences.listeners.validate() }
        catch { add("preferences.listeners", "监听端口必须互不相同且在 1024～65535 之间。") }
        do { try preferences.systemAccess.validate() }
        catch { add("preferences.systemAccess", "系统隧道须配合全局断网保护，MTU 必须在 1280～1500 之间；本地代理模式不表示已武装系统保护。") }
    }

    mutating func conditions(_ group: NetworkConditionGroup, path: String) {
        limit(group.conditions.count, maximum: 32, path: path + ".count")
        for (index, condition) in group.conditions.enumerated() {
            let item = "\(path)[\(index)]"
            switch condition {
            case .interface: break
            case .ssid(let ssid), .otherSSID(let ssid):
                if ssid.isEmpty || ssid.utf8.count > 32 || !PolicySyntax.isSafeText(ssid, maximum: 32) { add(item + ".ssid", "Wi-Fi 名称必须是 1～32 字节安全文本。") }
            case .reachable(let host, let port):
                if PolicySyntax.host(host) == nil { add(item + ".host", "连通性探测必须使用合法主机名或 IP，不能包含 URL。") }
                if !PolicySyntax.port(port) { add(item + ".port", "探测端口必须在 1～65535 之间。") }
            }
        }
    }

    mutating func options(_ proxy: ProxyEndpoint, path: String) {
        let options = proxy.options ?? .init()
        let intrinsicTLS = [.https, .trojan, .hysteria2, .anytls].contains(proxy.kind)
        let secure = intrinsicTLS || options.tls
        let modern = [.vmess, .vless, .trojan].contains(proxy.kind)
        let newTLS = proxy.kind == .hysteria2 || proxy.kind == .anytls
        if options.ipVersion != nil && !newTLS {
            add(path + ".ipVersion", "IP 地址族选项当前仅验证支持 Hysteria2 与 AnyTLS，不能静默应用到其他协议。")
        }
        func invalidText(_ value: String?, maximum: Int = 256) -> Bool {
            value.map { $0.isEmpty || !PolicySyntax.isSafeText($0, maximum: maximum) } ?? false
        }
        if options.skipCertificateVerify { add(path + ".skipCertificateVerify", "不允许关闭 HTTPS/TLS 证书验证。") }
        if [.http, .https].contains(proxy.kind) && options.udp == true {
            add(path + ".udp", "HTTP/HTTPS 代理不支持 UDP，不能声明启用 UDP。")
        }
        // Mihomo v1.19.34 also declares ALPN on the intrinsically TLS HY2/AnyTLS options.
        if let alpn = options.alpn {
            if !(modern || newTLS) || !secure { add(path + ".alpn.requiresTLS", "ALPN 仅支持启用 TLS 的 VMess、VLESS、Trojan、Hysteria2 或 AnyTLS 节点。") }
            limit(alpn.count, maximum: 32, path: path + ".alpn.count")
            for (index, value) in alpn.enumerated() {
                if invalidText(value, maximum: 255) || value.contains(where: { $0.isWhitespace }) {
                    add(path + ".alpn[\(index)]", "ALPN 标识必须是 1～255 字节、不含空白或控制字符的安全文本。")
                }
            }
        }
        // Only VMess/VLESS declare packet-encoding in the pinned engine; the enum
        // restricts output to its actual xudp and packetaddr modes, never aliases.
        if options.packetEncoding != nil && ![.vmess, .vless].contains(proxy.kind) {
            add(path + ".packetEncoding", "packet-encoding 仅支持 VMess 与 VLESS。")
        }
        if let sni = options.serverName, PolicySyntax.host(sni) == nil { add(path + ".serverName", "TLS 名称必须是合法主机名或 IP。") }
        if options.serverName != nil && !secure { add(path + ".serverName.requiresTLS", "TLS 名称不能用于非 TLS 节点。") }
        if proxy.kind == .socks5 || proxy.kind == .shadowsocks {
            if options.tls || options.serverName != nil || options.clientFingerprint != nil { add(path + ".tls.unsupported", "此协议当前不支持额外 TLS 选项。") }
        }
        if proxy.kind == .http && options.tls { add(path + ".tls.kind", "TLS HTTP 代理必须明确选择 HTTPS 类型。") }
        if !modern && options.transport != .tcp { add(path + ".transport", "此协议不支持 WebSocket 或 gRPC 传输。") }
        if options.transport != .ws && (options.wsPath != nil || options.wsHost != nil) { add(path + ".ws", "WebSocket 参数需要 ws 传输，不能静默忽略。") }
        if options.transport != .grpc && options.grpcServiceName != nil { add(path + ".grpc", "gRPC 参数需要 grpc 传输，不能静默忽略。") }
        if options.transport == .xhttp {
            if proxy.kind != .vless { add(path + ".xhttp", "当前内核的 XHTTP 传输仅适用于 VLESS。") }
        } else if options.xhttpPath != nil || options.xhttpHost != nil || options.xhttpMode != nil {
            add(path + ".xhttp", "XHTTP 参数需要使用 xhttp 传输。")
        }
        if let value = options.xhttpPath, !value.hasPrefix("/") || !PolicySyntax.isSafeText(value, maximum: 2048) {
            add(path + ".xhttpPath", "XHTTP 路径应以 / 开头，最长 2048 字节。")
        }
        if let host = options.xhttpHost, PolicySyntax.host(host) == nil {
            add(path + ".xhttpHost", "XHTTP Host 需要合法域名或 IP。")
        }
        if let value = options.wsPath,
           invalidText(value, maximum: 2_048) || !value.hasPrefix("/") || value.contains(where: { $0.isWhitespace }) { add(path + ".wsPath", "WebSocket 路径必须是最多 2048 字节的安全绝对路径。") }
        if let host = options.wsHost, PolicySyntax.host(host) == nil { add(path + ".wsHost", "WebSocket Host 必须是合法主机名或 IP。") }
        if invalidText(options.grpcServiceName, maximum: 256) { add(path + ".grpcServiceName", "gRPC 服务名无效或过长。") }
        if let cipher = options.cipher {
            let supported: [String]
            switch proxy.kind {
            case .shadowsocks: supported = ["aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"]
            case .vmess: supported = ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"]
            default: supported = []
            }
            if !supported.contains(cipher) { add(path + ".cipher", "此节点的加密方法不受支持，不能替换或忽略。") }
        } else if proxy.kind == .shadowsocks { add(path + ".cipher.required", "Shadowsocks 必须明确提供支持的加密方法。") }
        if let alterID = options.alterID, proxy.kind != .vmess || !(0...65_535).contains(alterID) { add(path + ".alterID", "alterId 仅适用于 VMess，且必须在 0～65535 之间。") }
        if let flow = options.flow, !flow.isEmpty,
           proxy.kind != .vless || flow != "xtls-rprx-vision" || !secure || options.transport != .tcp { add(path + ".flow", "仅支持 TCP/TLS VLESS 的 xtls-rprx-vision flow。") }
        if let fingerprint = options.clientFingerprint {
            let supported = ["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk"]
            if !(modern || proxy.kind == .anytls) || !secure || !supported.contains(fingerprint) { add(path + ".clientFingerprint", "TLS 客户端指纹不受支持或节点未启用 TLS；Hysteria2 不支持 uTLS 客户端指纹。") }
        }
        if let key = options.realityPublicKey {
            if proxy.kind != .vless || !secure || key.utf8.count != 43 || !key.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }) { add(path + ".realityPublicKey", "REALITY 仅支持 TLS VLESS，公钥必须为 43 字节 Base64URL。") }
            if options.clientFingerprint == nil { add(path + ".realityFingerprint", "REALITY 必须明确提供受支持的客户端指纹。") }
            if options.serverName == nil { add(path + ".realityServerName", "REALITY 必须明确提供服务器名称。") }
        }
        if let shortID = options.realityShortID {
            if options.realityPublicKey == nil || shortID.utf8.count > 16 || shortID.utf8.count % 2 != 0 || !shortID.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) { add(path + ".realityShortID", "REALITY short-id 必须为最多 16 位偶数长度十六进制，且必须有公钥。") }
        }
        if newTLS && options.flow != nil {
            add(path + ".flow.unsupported", "Hysteria2 与 AnyTLS 不支持 VLESS flow，即使为空也不能设置。")
        }
        if let fingerprint = options.certificateFingerprint {
            let bytes = fingerprint.replacingOccurrences(of: ":", with: "").utf8
            let plain = fingerprint.utf8.count == 64
            let pairs = fingerprint.split(separator: ":", omittingEmptySubsequences: false)
            let colonSeparated = pairs.count == 32 && pairs.allSatisfy { $0.utf8.count == 2 }
            if !newTLS || !(plain || colonSeparated) || bytes.count != 64 || !bytes.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) {
                add(path + ".certificateFingerprint", "证书固定仅支持 Hysteria2/AnyTLS 的 SHA-256：64 位十六进制或 32 组冒号分隔字节，不是浏览器指纹。")
            }
        }
        let hasHY2 = options.hysteria2Obfs != nil || options.hysteria2Up != nil || options.hysteria2Down != nil || options.hysteria2Ports != nil || options.hysteria2HopInterval != nil
        if proxy.kind != .hysteria2 && (hasHY2 || proxy.obfsPasswordReference != nil) {
            add(path + ".hysteria2.unsupported", "Hysteria2 参数与混淆密码引用不能用于其他协议。")
        }
        if proxy.kind == .hysteria2 {
            // The pinned core hard-codes both Base.UDP=true and UDPDisabled=false.
            if options.udp == false { add(path + ".udp", "固定版本 Hysteria2 核心不能禁用 UDP；不能声称 udp:false 已生效。") }
            if (options.hysteria2Obfs == nil) != (proxy.obfsPasswordReference == nil) {
                add(path + ".hysteria2Obfs", "salamander 混淆与非空私有混淆密码引用必须同时设置；不会降级为无混淆连接。")
            }
            for (key, value) in [("hysteria2Up", options.hysteria2Up), ("hysteria2Down", options.hysteria2Down)] {
                if let value, !validHY2Bandwidth(value) { add(path + "." + key, "带宽必须是最多 64 字节的核心支持格式：整数（默认 Mbps）或整数与 bps/Bps、K/M/G/T 前缀，不能溢出。") }
            }
            if let ports = options.hysteria2Ports, !validHY2Ports(ports) {
                add(path + ".hysteria2Ports", "跳跃端口必须是 1～65535 的端口或递增范围，以逗号或 / 分隔，最多 28 段与 1024 字节。")
            }
            if let hop = options.hysteria2HopInterval {
                if options.hysteria2Ports == nil || !validHY2Hop(hop) {
                    add(path + ".hysteria2HopInterval", "跳跃间隔需要显式端口列表；使用 0（核心默认 30 秒）或 5～2147483647 秒及递增范围。")
                }
            }
        }
        let sessions: [(String, Int?)] = [("anyTLSIdleSessionCheckInterval", options.anyTLSIdleSessionCheckInterval), ("anyTLSIdleSessionTimeout", options.anyTLSIdleSessionTimeout), ("anyTLSMinIdleSession", options.anyTLSMinIdleSession)]
        if proxy.kind != .anytls && (sessions.contains { $0.1 != nil } || options.anyTLSDisableReuse != nil) {
            add(path + ".anytls.unsupported", "AnyTLS 会话参数不能用于其他协议。")
        }
        for (key, value) in sessions {
            if let value, !(0...2_147_483_647).contains(value) { add(path + "." + key, "AnyTLS 会话参数必须是 0～2147483647 的整数；时间单位为秒，最小空闲会话为数量。0 保留核心默认语义。") }
        }
    }

    /// Match StringToBps's integer/unit grammar. Explicit 0 retains core defaults;
    /// malformed strings must not silently become that default, and products must not overflow.
    private func validHY2Bandwidth(_ value: String) -> Bool {
        guard !value.isEmpty, PolicySyntax.isSafeText(value, maximum: 64) else { return false }
        let digits = value.prefix { $0.isASCII && $0.isNumber }
        guard !digits.isEmpty, let amount = UInt64(digits) else { return false }
        let suffix = value.dropFirst(digits.count)
        var multiplier: UInt64 = 1_000_000
        if suffix.isEmpty {
            guard amount <= UInt64(Int64.max) else { return false }
        } else {
            let unit = suffix.drop(while: { $0 == " " })
            let units: [String: UInt64] = ["bps": 1, "Bps": 1, "Kbps": 1_000, "KBps": 1_000, "Mbps": 1_000_000, "MBps": 1_000_000, "Gbps": 1_000_000_000, "GBps": 1_000_000_000, "Tbps": 1_000_000_000_000, "TBps": 1_000_000_000_000]
            guard let scale = units[String(unit)] else { return false }
            multiplier = scale
        }
        return !amount.multipliedReportingOverflow(by: multiplier).overflow
    }

    private func unsignedRange(_ text: Substring, maximum: Int) -> (Int, Int)? {
        let parts = text.split(separator: "-", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count) else { return nil }
        let values = parts.compactMap { part -> Int? in
            let value = part.trimmingCharacters(in: CharacterSet(charactersIn: " "))
            guard !value.isEmpty, value.utf8.allSatisfy({ (48...57).contains($0) }), let number = Int(value), number <= maximum else { return nil }
            return number
        }
        guard values.count == parts.count, let first = values.first, let last = values.last, first <= last else { return nil }
        return (first, last)
    }

    private func validHY2Ports(_ value: String) -> Bool {
        guard !value.isEmpty, PolicySyntax.isSafeText(value, maximum: 1_024) else { return false }
        let ranges = value.replacingOccurrences(of: ",", with: "/").split(separator: "/", omittingEmptySubsequences: false)
        return ranges.count <= 28 && ranges.allSatisfy { part in
            guard let (start, _) = unsignedRange(part, maximum: 65_535) else { return false }
            return start >= 1
        }
    }

    private func validHY2Hop(_ value: String) -> Bool {
        guard !value.isEmpty, PolicySyntax.isSafeText(value, maximum: 64), let (start, end) = unsignedRange(value[...], maximum: 2_147_483_647) else { return false }
        // 0 is the core's default sentinel; mixed zero ranges are rejected to avoid clamping semantics.
        return (start == 0 && end == 0) || start >= 5
    }

    mutating func dns(_ policy: DNSPolicy, path: String, zones: inout Set<String>) {
        limit(policy.domains.count, maximum: 1_000, path: path + ".domains.count")
        limit(policy.internalResolvers.count, maximum: 64, path: path + ".internalResolvers.count")
        limit(policy.publicResolvers.count, maximum: 64, path: path + ".publicResolvers.count")
        if policy.domains.isEmpty { add(path + ".domains", "DNS 策略至少需要一个域名范围；根域使用 . 显式声明。") }
        for (index, value) in policy.domains.enumerated() {
            guard let zone = PolicySyntax.domain(value, root: true) else {
                add("\(path).domains[\(index)]", "DNS 范围必须是合法域名或根域 .，不支持通配符或配置片段。")
                continue
            }
            if !zones.insert(zone).inserted {
                add("\(path).domains[\(index)].duplicate", "DNS 范围完全重复；仅允许以更具体子域明确覆盖上级域。")
            }
        }
        if policy.minimumTTL < 0 || policy.maximumTTL < 1
            || policy.minimumTTL > policy.maximumTTL || policy.maximumTTL > 2_147_483_647 {
            add(path + ".ttl", "TTL 必须满足 0 ≤ 最小值 ≤ 最大值 ≤ 2147483647，且最大值至少为 1 秒。")
        }
        resolvers(policy.internalResolvers, path: path + ".internalResolvers")
        resolvers(policy.publicResolvers, path: path + ".publicResolvers")
        switch policy.mode {
        case .internalFirst:
            if policy.internalResolvers.isEmpty { add(path + ".internalResolvers.required", "内网优先必须设置内网解析器，不能隐式退化为仅公共 DNS。") }
            if policy.publicResolvers.isEmpty {
                add(path + ".fallback", "内网优先未设置公共解析器，不会进行公共回退。", .warning)
            }
        case .internalOnly:
            if policy.internalResolvers.isEmpty { add(path + ".internalResolvers.required", "仅内网 DNS 必须设置内网解析器。") }
            if !policy.publicResolvers.isEmpty {
                add(path + ".publicResolvers.unused", "仅内网模式绝不使用已填写的公共解析器。", .warning)
            }
        case .publicOnly:
            if policy.publicResolvers.isEmpty { add(path + ".publicResolvers.required", "仅公共 DNS 必须显式设置公共解析器。") }
            if !policy.internalResolvers.isEmpty {
                add(path + ".internalResolvers.unused", "仅公共模式不使用已填写的内网解析器。", .warning)
            }
        }
        if policy.mode == .internalFirst {
            let internals = Set(policy.internalResolvers.compactMap { ResolverAddress($0)?.key })
            if policy.publicResolvers.compactMap({ ResolverAddress($0)?.key }).contains(where: { internals.contains($0) }) {
                add(path + ".resolverOverlap", "同一解析器不能同时作为内网与公共回退，无法表达独立回退边界。")
            }
        }
    }

    mutating func resolvers(_ values: [String], path: String) {
        var seen = Set<String>()
        for (index, value) in values.enumerated() {
            guard let resolver = ResolverAddress(value) else {
                add("\(path)[\(index)]", "解析器格式无效；需要 IP、主机名或 dns/tls/https/tcp/udp URL 与合法端口，不允许凭据、查询参数或配置注入。")
                continue
            }
            if !seen.insert(resolver.key).inserted {
                add("\(path)[\(index)].duplicate", "解析器重复（已规范化地址和默认端口）。")
            }
            if resolver.transport == .https || resolver.transport == .tcp || resolver.transport == .udp {
                add("\(path)[\(index)].unsupported", "该解析器传输功能可识别，但当前编译器不能无损表达；使用中的策略将拒绝编译。", .warning)
            }
        }
    }
}
