import Foundation
import NetworkImport
import NetworkPolicy

/// Independent executable assertions; no XCTest discovery, Keychain, engine or network dependency.
@main
struct NetworkMigrationChecks {
    struct Failure: Error, CustomStringConvertible { let description: String }
    struct Assertions {
        var count = 0
        mutating func check(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
            guard try condition() else { throw Failure(description: message) }
            count += 1
        }
        mutating func rejects(_ message: String, _ operation: () throws -> Void) throws {
            do { try operation() } catch { count += 1; return }
            throw Failure(description: message)
        }
    }
    static func approvedReview() -> ClashMigrationReview {
        var review = ClashMigrationReview()
        review.acknowledgeDNSChange = true
        return review
    }
    static func build(_ preview: ClashMigrationPreview, _ review: ClashMigrationReview = approvedReview()) throws -> ClashMigrationPlan {
        try ClashMigrationParser.plan(preview: preview, review: review, profileName: "独立迁移检查", dnsResolvers: ["tls://1.1.1.1"])
    }
    static func main() throws {
        var checks = Assertions()
        try orderAndKinds(&checks)
        try nativeMihomoRules(&checks)
        try groupsAndReferences(&checks)
        try unresolvedReview(&checks)
        try safeInput(&checks)
        try secretsAndFreshness(&checks)
        print("PASS migration checks: \(checks.count) independent assertions; local fixtures only; no engines, network or Keychain")
    }

    static func orderAndKinds(_ checks: inout Assertions) throws {
        let preview = try ClashMigrationParser.preview(text: """
        rules:
          - DOMAIN,private.example.invalid,DIRECT
          - DOMAIN-SUFFIX,example.invalid,REJECT
          - IP-CIDR,10.0.0.0/8,DIRECT
          - IP-CIDR6,2001:db8::/32,REJECT,no-resolve
          - DST-PORT,443,DIRECT
          - NETWORK,TCP,DIRECT
          - NETWORK,UDP,REJECT
          - MATCH,DIRECT
          - DOMAIN,after-match.example.invalid,REJECT
        """)
        try checks.check(preview.rules.count == 9 && preview.rules.map(\.ordinal) == Array(1...9), "source order and all rows retained")
        try checks.check(preview.rules[0].match?.kind == .domain && preview.rules[1].match?.kind == .domainSuffix, "domain kinds preserved")
        try checks.check(preview.rules[2].match?.noResolve == false, "absent IP flag is explicitly false, not legacy nil")
        try checks.check(preview.rules[3].match?.noResolve == true, "explicit no-resolve remains true")
        try checks.check(preview.rules[4].match?.destinationPort == 443 && preview.rules[4].match?.kind == .all, "single destination port modeled")
        try checks.check(preview.rules[5].match?.transport == .tcp && preview.rules[6].match?.transport == .udp, "NETWORK protocol preserved")
        let plan = try build(preview)
        try checks.check(plan.profile.rules.count == 9 && plan.profile.rules.allSatisfy(\.enabled), "no fake disabled rules")
        try checks.check(plan.profile.rules.map(\.priority) == Array(1...9), "unique bounded source ordinal priorities")
        try checks.check(plan.profile.rules[7].match.kind == .all && plan.profile.rules[8].match.value == "after-match.example.invalid", "MATCH remains in place, later rows not reordered")
        try checks.check(plan.profile.rules[1].action == .block && plan.profile.rules[0].action == .direct, "DIRECT and REJECT actions preserved")
        let compiled = try ConfigurationCompiler.compile(profile: plan.profile, proxies: plan.nodes).mihomo
        try checks.check(compiled.contains("IP-CIDR,10.0.0.0/8,DIRECT\"") && !compiled.contains("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"), "new unflagged IPv4 compiles without no-resolve")
        try checks.check(compiled.contains("no-resolve"), "explicit IPv6 no-resolve compiles")
        try checks.check(compiled.range(of: "MATCH,DIRECT")!.lowerBound < compiled.range(of: "after-match.example.invalid")!.lowerBound, "compiled MATCH source position retained")
        let bad = try ClashMigrationParser.preview(text: """
        rules:
          - IP-CIDR,2001:db8::/32,DIRECT
          - IP-CIDR6,10.0.0.0/8,REJECT
          - DST-PORT,80-443,DIRECT
          - NETWORK,ICMP,DIRECT
          - DOMAIN,valid.example.invalid,DIRECT,no-resolve
          - IP-CIDR,10.0.0.0/8,DIRECT,unknown-option
          - MATCH,DIRECT
        """)
        try checks.check(bad.rules.prefix(6).allSatisfy { $0.issue == .invalidRule }, "wrong address family, ranges and unmodeled flags rejected")
        try checks.rejects("invalid rows must block the complete plan") { _ = try build(bad) }
        let duplicate = try ClashMigrationParser.preview(text: "rules: ['DOMAIN,dup.example.invalid,DIRECT', 'DOMAIN,dup.example.invalid,REJECT', 'MATCH,DIRECT']")
        try checks.check(duplicate.rules.count == 3, "duplicate source rows never silently dropped")
        try checks.check(ClashMigrationParser.ruleIssues(preview: duplicate, review: approvedReview())[duplicate.rules[1].id] == .duplicateActiveMatch, "validator duplicate conflict linked to original row")
        try checks.rejects("duplicate active matches block plan") { _ = try build(duplicate) }
    }

    static func groupsAndReferences(_ checks: inout Assertions) throws {
        let preview = try ClashMigrationParser.preview(text: """
        proxies:
          - {name: 'password=raw-private-name', type: socks5, server: node.example.invalid, port: 1080}
        proxy-groups:
          - {name: inner, type: select, proxies: ['password=raw-private-name', DIRECT]}
          - {name: outer, type: select, proxies: [inner, REJECT]}
        rules: ['DOMAIN,group.example.invalid,outer', 'MATCH,DIRECT']
        """)
        try checks.check(preview.nodes.count == 1 && preview.nodes[0].name != "password=raw-private-name", "secret-like node display name sanitized")
        try checks.check(preview.groups[0].members[0].target == .node(preview.nodes[0].id), "references use raw name before display sanitization")
        var review = approvedReview()
        try checks.check(ClashMigrationParser.ruleIssues(preview: preview, review: review)[preview.rules[0].id] == .groupSelectionRequired, "unknown select state never guesses first member")
        review.groupSelections[preview.groups[1].id] = preview.groups[1].members[0].id
        try checks.rejects("nested select needs its own explicit selection") { _ = try build(preview, review) }
        review.groupSelections[preview.groups[0].id] = preview.groups[0].members[0].id
        let plan = try build(preview, review)
        try checks.check(plan.profile.rules[0].proxyID == plan.nodes[0].id && plan.profile.rules[0].action == .proxy, "nested select resolves to fresh node UUID")
        try checks.check(plan.profile.rules[0].proxyID != preview.nodes[0].imported?.proxy.id, "final node identity not preview identity")
        let cycles = try ClashMigrationParser.preview(text: """
        proxy-groups:
          - {name: A, type: select, proxies: [B, DIRECT]}
          - {name: B, type: select, proxies: [A]}
        rules: ['DOMAIN,cycle.example.invalid,A', 'MATCH,DIRECT']
        """)
        try checks.check(cycles.groups.allSatisfy { $0.issue == .groupCycle }, "complete group graph rejects cycles, including unchosen branch")
        try checks.rejects("cycle rule blocks commit") { _ = try build(cycles) }
        let missing = try ClashMigrationParser.preview(text: "proxy-groups: [{name: A, type: select, proxies: [missing, DIRECT]}]\nrules: ['MATCH,A']")
        try checks.check(missing.groups[0].issue == .missingMember, "missing group member is not silently ignored")
        for kind in ["url-test", "fallback", "load-balance", "relay", "unknown-private-group-type"] {
            let dynamic = try ClashMigrationParser.preview(text: "proxy-groups: [{name: A, type: \(kind), proxies: [DIRECT]}]\nrules: ['MATCH,A']")
            try checks.check(dynamic.groups[0].issue == .unsupportedGroup, "dynamic group kind not faked as static")
            try checks.rejects("dynamic target blocks plan") { _ = try build(dynamic) }
            try checks.check(!dynamic.safeDiagnosticText.contains(kind), "unknown group type not copied into reports")
        }
        let selectable = try ClashMigrationParser.preview(text: """
        proxies: [{name: supported, type: socks5, server: supported.example.invalid, port: 1080}]
        proxy-groups:
          - {name: dynamic, type: fallback, proxies: [supported]}
          - {name: manual, type: select, proxies: [dynamic, supported, DIRECT]}
        rules: ['MATCH,manual']
        """)
        try checks.check(selectable.groups[0].issue == .unsupportedGroup && selectable.groups[1].issue == nil, "unsupported fallback branch does not hide supported sibling choices in a select group")
        var explicit = approvedReview()
        try checks.check(ClashMigrationParser.ruleIssues(preview: selectable, review: explicit)[selectable.rules[0].id] == .groupSelectionRequired, "select containing fallback still requires an explicit member choice")
        explicit.groupSelections[selectable.groups[1].id] = selectable.groups[1].members[0].id
        try checks.check(ClashMigrationParser.ruleIssues(preview: selectable, review: explicit)[selectable.rules[0].id] == .unsupportedGroup, "explicitly selecting fallback remains blocked, not statically flattened")
        try checks.rejects("selected fallback cannot yield a migration plan") { _ = try build(selectable, explicit) }
        explicit.groupSelections[selectable.groups[1].id] = selectable.groups[1].members[1].id
        let selectedPlan = try build(selectable, explicit)
        try checks.check(selectedPlan.profile.rules[0].proxyID == selectedPlan.nodes[0].id, "explicit supported sibling selection can create a valid fresh-node target")
        let duplicateNames = try ClashMigrationParser.preview(text: "proxies: [{name: same, type: socks5, server: one.example.invalid, port: 1080}, {name: same, type: socks5, server: two.example.invalid, port: 1080}]\nrules: ['MATCH,same']")
        try checks.check(duplicateNames.rules[0].issue == .ambiguousReference, "duplicate raw names never pick an arbitrary node")
        let strict = try ClashMigrationParser.preview(text: "proxies: [{name: true, type: socks5, server: one.example.invalid, port: 1080}]\nrules: [true, 1, null, 'MATCH,DIRECT']")
        try checks.check(strict.nodes[0].imported == nil && strict.rules.prefix(3).allSatisfy { $0.issue == .invalidRule }, "typed YAML scalars cannot masquerade as names or rule strings")
    }

    static func nativeMihomoRules(_ checks: inout Assertions) throws {
        let rules = [
            "DOMAIN-KEYWORD,example,REJECT",
            "AND,((DST-PORT,465/587/993/995),(NOT,((GEOSITE,cn)))),REJECT",
            "GEOSITE,geolocation-!cn,REJECT",
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "OR,((DOMAIN,local.test),(NETWORK,UDP)),DIRECT",
            "MATCH,DIRECT"
        ]
        let preview = try ClashMigrationParser.preview(text: "rules:\n" + rules.map { "  - '\($0)'" }.joined(separator: "\n"))
        try checks.check(preview.rules.allSatisfy { $0.issue == nil }, "advanced Clash rule rows are supported")
        let plan = try build(preview)
        let compiled = try ConfigurationCompiler.compile(profile: plan.profile, proxies: [])
        let expected = rules.map { $0.replacingOccurrences(of: "GEOIP,LAN", with: "GEOIP,lan")
                                     .replacingOccurrences(of: "GEOIP,CN", with: "GEOIP,cn") }
        let emitted = compiled.mihomo.components(separatedBy: "rules:\n").last ?? ""
        try checks.check(emitted.components(separatedBy: "\n").prefix(expected.count).map { $0 } == expected.map { "  - \"\($0)\"" },
                         "native targets, order, nested ranges and no-resolve round trip without flattening")
        try checks.check(compiled.mihomo.contains("geodata-mode: true"), "geographic rules opt in to the pinned databases")
        try checks.check(PolicyMatcher.evaluate(request: .init(domain: "test.example"), profile: plan.profile).requiresEngine,
                         "local simulation does not predict a later match after a native rule")
        let invalid = try ClashMigrationParser.preview(text: """
        rules:
          - 'AND,((GEOSITE,cn),(RULE-SET,external)),DIRECT'
          - 'NOT,((GEOSITE,cn),(DOMAIN,local.test)),DIRECT'
          - 'AND,((DST-PORT,0/65536),(GEOSITE,cn)),DIRECT'
          - 'AND,((DST-PORT,443),(GEOSITE,cn),DIRECT'
          - 'GEOSITE,cn,DIRECT,no-resolve'
        """)
        try checks.check(invalid.rules.allSatisfy { $0.issue == .invalidRule }, "malformed, out-of-range and provider operands cannot reach the compiler")
    }

    static func unresolvedReview(_ checks: inout Assertions) throws {
        let unsupported = ["RULE-SET,provider,DIRECT", "PROCESS-NAME,private-app,DIRECT", "SRC-IP-CIDR,10.0.0.0/8,DIRECT",
                           "IN-PORT,7890,DIRECT", "PROCESS-PATH,/private/app,DIRECT", "DOMAIN-REGEX,private,DIRECT"]
        let text = "rules:\n" + (unsupported + ["DOMAIN,kept.example.invalid,DIRECT"]).map { "  - '\($0)'" }.joined(separator: "\n")
        let preview = try ClashMigrationParser.preview(text: text)
        try checks.check(preview.rules.count == unsupported.count + 1 && preview.unsupportedRuleCount == unsupported.count, "unsupported process/provider/regex rows preserved")
        var review = approvedReview()
        review.acknowledgeDefaultBlock = true
        try checks.rejects("unresolved rules block migration") { _ = try build(preview, review) }
        review.excludedRuleIDs = Set(preview.rules.prefix(unsupported.count).map(\.id))
        try checks.rejects("exclusion alone is not routing-change consent") { _ = try build(preview, review) }
        review.acknowledgeRoutingChanges = true
        review.acknowledgeDefaultBlock = false
        try checks.rejects("no terminal requires reviewed default block") { _ = try build(preview, review) }
        review.acknowledgeDefaultBlock = true
        let plan = try build(preview, review)
        try checks.check(plan.profile.rules.count == 1 && plan.profile.rules[0].priority == 7 && plan.profile.defaultAction == .block, "explicit exclusion preserves ordinal gap and reviewed default block")
        review.excludedRuleIDs = Set(preview.rules.map(\.id))
        try checks.rejects("all rules excluded is not a migration") { _ = try build(preview, review) }
        let direct = try ClashMigrationParser.preview(text: "rules: ['MATCH,DIRECT']")
        try checks.rejects("DNS source semantics cannot be silently adopted") { _ = try build(direct, ClashMigrationReview()) }
        try checks.rejects("empty explicit DNS rejected") { _ = try ClashMigrationParser.plan(preview: direct, review: approvedReview(), profileName: "DNS", dnsResolvers: []) }
        for resolver in ["https://private-dns.example.invalid/dns-query", "tls://private-dns.example.invalid"] {
            do {
                _ = try ClashMigrationParser.plan(preview: direct, review: approvedReview(), profileName: "DNS", dnsResolvers: [resolver])
                throw Failure(description: "compiler-unsupported DNS must not create a plan")
            } catch let ClashMigrationError.blocked(issue) {
                try checks.check(issue == .dnsReviewRequired, "compiler DNS failures become fixed DNS-review diagnostics")
                try checks.check(!issue.message.contains("private-dns"), "DNS compiler error does not copy source resolver")
            }
        }
        for kind in ["http", "https"] {
            let unrestricted = try ClashMigrationParser.preview(text: "proxies: [{name: WebProxy, type: \(kind), server: proxy.example.invalid, port: 8080}]\nrules: ['MATCH,WebProxy']")
            try checks.check(ClashMigrationParser.ruleIssues(preview: unrestricted, review: approvedReview())[unrestricted.rules[0].id] == .policyConflict, "unrestricted HTTP routes are review conflicts, not silently TCP-narrowed")
            try checks.rejects("compiler-unsupported unrestricted HTTP target blocks migration") { _ = try build(unrestricted) }
            let tcp = try ClashMigrationParser.preview(text: "proxies: [{name: WebProxy, type: \(kind), server: proxy.example.invalid, port: 8080}]\nrules: ['NETWORK,TCP,WebProxy', 'MATCH,DIRECT']")
            try checks.check(try build(tcp).profile.rules[0].match.transport == .tcp, "explicit source TCP restriction remains representable")
        }
        let incomplete = try ClashMigrationParser.preview(text: "proxies: [{name: AuthProxy, type: socks5, server: proxy.example.invalid, port: 1080, username: user}]\nrules: ['MATCH,AuthProxy']")
        try checks.check(incomplete.nodes[0].imported == nil, "incomplete basic proxy credentials cannot survive migration as an editable draft")
        let providers = try ClashMigrationParser.preview(text: "proxy-providers: {remote: {url: 'https://private.invalid/secret', path: /private/path}}\nrule-providers: {private: {type: file, path: /private/rules}}\nrules: ['MATCH,remote']")
        try checks.check(providers.nodes.isEmpty && providers.rules[0].issue == .missingTarget && providers.ignoredSettingCount == 2, "providers are not fetched, expanded or read")
        try checks.check(!providers.safeDiagnosticText.contains("private") && !providers.safeDiagnosticText.contains("https"), "provider paths/URLs absent from diagnostics")
        let mapping = try ClashMigrationParser.preview(text: """
        proxies:
          - {name: missingCredential, type: trojan, server: bad.example.invalid, port: 443}
          - {name: valid, type: socks5, server: good.example.invalid, port: 1080}
        rules: ['DOMAIN,mapped.example.invalid,missingCredential', 'MATCH,DIRECT']
        """)
        var mappedReview = approvedReview()
        mappedReview.acknowledgeRejectedNodes = true
        try checks.check(ClashMigrationParser.ruleIssues(preview: mapping, review: mappedReview)[mapping.rules[0].id] == .unavailableNode, "missing credentials block referenced source node")
        mappedReview.nodeMappings[mapping.nodes[0].id] = mapping.nodes[1].id
        try checks.rejects("node replacement requires routing-change acknowledgement") { _ = try build(mapping, mappedReview) }
        mappedReview.acknowledgeRoutingChanges = true
        let mapped = try build(mapping, mappedReview)
        try checks.check(mapped.nodes.count == 1 && mapped.profile.rules[0].proxyID == mapped.nodes[0].id, "only explicit replacement resolves rejected source node")
    }

    static func safeInput(_ checks: inout Assertions) throws {
        for text in [
            "rules: &anchor ['MATCH,DIRECT']",
            "rules: ['MATCH,DIRECT']\ncopy: *anchor",
            "rules: !!seq ['MATCH,DIRECT']",
            "rules: ['MATCH,DIRECT']\nrules: ['MATCH,REJECT']",
            "rules: ['MATCH,DIRECT']\n---\nrules: []",
            "rules: []\na: {<<: {b: c}}"
        ] { try checks.rejects("unsafe aliases/tags/anchors/duplicates/multidoc/merge rejected") { _ = try ClashMigrationParser.preview(text: text) } }
        try checks.rejects("oversized entry bounded before parsing") { _ = try ClashMigrationParser.preview(text: String(repeating: "x", count: ClashMigrationParser.maximumBytes + 1)) }
        try checks.rejects("excessive nesting bounded before composition") { _ = try ClashMigrationParser.preview(text: "rules: []\na: " + String(repeating: "[", count: 40) + "x" + String(repeating: "]", count: 40)) }
        try checks.rejects("node count bounded") { _ = try ClashMigrationParser.preview(text: "rules: []\na: [" + Array(repeating: "x", count: 10_001).joined(separator: ",") + "]") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("MigrationInputChecks-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("selected.yaml")
        try Data("rules: ['MATCH,DIRECT']".utf8).write(to: file)
        try checks.check(try ClashMigrationParser.readSelectedFile(file) == "rules: ['MATCH,DIRECT']", "explicitly selected UTF-8 regular file readable")
        try Data(repeating: 65, count: ClashMigrationParser.maximumBytes + 1).write(to: file)
        try checks.rejects("oversized selected file bounded before whole-file load") { _ = try ClashMigrationParser.readSelectedFile(file) }
        let link = root.appendingPathComponent("link.yaml")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        try checks.rejects("selected file read does not follow substituted symlink") { _ = try ClashMigrationParser.readSelectedFile(link) }
        try checks.rejects("directories not accepted as files") { _ = try ClashMigrationParser.readSelectedFile(root) }
        try checks.rejects("remote URL never fetched") { _ = try ClashMigrationParser.readSelectedFile(URL(string: "https://example.invalid/config.yaml")!) }
        try Data([0xff, 0xfe, 0x00]).write(to: file)
        try checks.rejects("invalid UTF-8 never guessed") { _ = try ClashMigrationParser.readSelectedFile(file) }
    }

    static func secretsAndFreshness(_ checks: inout Assertions) throws {
        let password = "migration-private-auth"
        let obfs = "migration-private-obfs"
        let host = "private-node.example.invalid"
        let rawName = "privateMigrationNode"
        let preview = try ClashMigrationParser.preview(text: """
        proxies:
          - {name: \(rawName), type: hysteria2, server: \(host), port: 443, password: \(password), obfs: salamander, obfs-password: \(obfs)}
        dns: {nameserver: ['https://private-dns.invalid/query?secret=value']}
        tun: {enable: true}
        private-field-name: private-field-value
        rules: ['DOMAIN,private-route.example.invalid,\(rawName)', 'MATCH,DIRECT']
        """)
        let first = try build(preview)
        let second = try build(preview)
        try checks.check(first.nodes.count == 1 && first.secretValues().count == 2, "both credential roles retained independently")
        try checks.check(first.nodes[0].id != second.nodes[0].id && first.profile.id != second.profile.id, "each confirmed plan has fresh scene/node identities")
        try checks.check(first.nodes[0].secretReferences.isDisjoint(with: second.nodes[0].secretReferences), "each plan uses fresh refs for both roles")
        try checks.check(first.nodes[0].sourceID == nil && first.nodes[0].sourceIdentity == nil, "migration nodes cannot accidentally match later manual refresh")
        try checks.check(first.nodes[0].credentialReference.flatMap { first.secretValues()[$0] } == password && first.nodes[0].obfsPasswordReference.flatMap { first.secretValues()[$0] } == obfs, "role-to-secret association exact")
        let descriptions = [String(describing: preview), String(reflecting: preview), preview.redactedDescription,
                            String(describing: first), String(reflecting: first), first.redactedDescription,
                            String(reflecting: Mirror(reflecting: preview)), preview.safeDiagnosticText].joined(separator: "\n")
        for marker in [password, obfs, host, rawName, "private-route", "private-field-name", "private-field-value", "private-dns"] {
            try checks.check(!descriptions.contains(marker), "preview/plan mirrors and diagnostics redact private source data")
        }
        try checks.check(Array(Mirror(reflecting: preview).children).count == 1 && Array(Mirror(reflecting: first).children).count == 1, "secret-bearing containers have fixed redacted mirrors")
        let json = String(decoding: try JSONEncoder().encode(AppConfiguration(proxies: first.nodes, profiles: [first.profile])), as: UTF8.self)
        try checks.check(!json.contains(password) && !json.contains(obfs), "persistable plan stores references only")
        try checks.check(first.profile.dnsPolicies[0].publicResolvers == ["tls://1.1.1.1"] && preview.ignoredSettingCount == 3, "explicit reviewed DNS replaces no source settings")
    }
}
