import Foundation

/// A closed vocabulary: even unknown key names can be secrets, so they are never returned.
public enum NodeCompatibilityShape {
    public static func report(text: String) throws -> String {
        guard text.utf8.count <= 2 * 1_024 * 1_024 else { throw NodeImportError.inputTooLarge }
        guard let root = try SafeYAML.parse(text).object else { throw NodeImportError.invalidInput }
        let fields: Set<String> = [
            "_collectionDisplayName", "_collectionName", "_subDisplayName", "_subName",
            "name", "type", "server", "port", "password", "uuid", "username", "tls", "sni", "servername", "peer",
            "udp", "udp-over-tcp", "udp-over-tcp-version", "tfo", "fast-open", "mptcp", "interface-name", "routing-mark", "ip-version", "dialer-proxy",
            "skip-cert-verify", "fingerprint", "client-fingerprint", "alpn", "certificate", "private-key", "ca", "ca-str", "ca-sha256", "disable-sni",
            "obfs", "obfs-password", "obfs-opts", "up", "down", "ports", "hop-interval", "hop-interval-max", "hop-interval-min",
            "recv-window", "recv-window-conn", "recv-window-conn-max", "recv-window-max", "max-idle-timeout", "disable-mtu-discovery",
            "idle-session-check-interval", "idle-session-timeout", "min-idle-session", "disable-reuse", "client-metadata",
            "network", "ws-opts", "grpc-opts", "http-opts", "h2-opts", "smux", "multiplex", "packet-encoding", "xudp",
            "ech-opts", "ech", "reality-opts", "flow", "timeout", "connect-timeout", "keep-alive", "keep-alive-interval",
            "proxies", "use", "url", "interval", "tolerance", "lazy", "expected-status", "filter", "exclude-filter", "exclude-type", "include-all", "include-all-proxies", "include-all-providers", "icon", "hidden", "test-url"
        ]
        let protocols: Set<String> = ["socks5", "http", "https", "ss", "vmess", "vless", "trojan", "hysteria2", "hy2", "anytls"]
        let groupTypes: Set<String> = ["select", "url-test", "fallback", "load-balance", "relay"]
        let ruleKinds: Set<String> = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "DST-PORT", "SRC-PORT", "NETWORK", "MATCH", "GEOIP", "GEOSITE", "RULE-SET", "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "AND", "OR", "NOT", "IN-PORT", "DSCP"]
        var counts: [String: Int] = [:]
        for (list, category, vocabulary) in [("proxies", "node", protocols), ("proxy-groups", "group", groupTypes)] {
            for item in root[list]?.array ?? [] {
                guard let object = item.object else { counts["shape.\(category).invalid", default: 0] += 1; continue }
                let raw = object["type"]?.text?.lowercased() ?? ""
                let kind = vocabulary.contains(raw) ? raw : "other"
                counts["shape.\(category).\(kind).count", default: 0] += 1
                for (key, value) in object {
                    if fields.contains(key) {
                        counts["shape.\(category).\(kind).\(key).\(value.valueType.rawValue)", default: 0] += 1
                    } else { counts["shape.\(category).\(kind).unknownKeyCount", default: 0] += 1 }
                }
            }
        }
        for item in root["rules"]?.array ?? [] {
            guard let text = item.text, let raw = text.split(separator: ",", maxSplits: 1).first else { counts["shape.rules.invalid", default: 0] += 1; continue }
            let kind = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            counts["shape.rules.\(ruleKinds.contains(kind) ? kind : "other")", default: 0] += 1
        }
        return counts.keys.sorted().map { "\($0)=\(counts[$0]!)" }.joined(separator: "\n")
    }
}
