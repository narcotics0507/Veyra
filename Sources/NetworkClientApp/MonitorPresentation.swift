import AppKit
import SwiftUI
import NetworkPolicy
import NetworkRuntime

struct MonitorApplication: Identifiable, Equatable {
    let id: String
    let name: String
    let bundlePath: String?

    @MainActor private static let cache: NSCache<NSString, CachedApplication> = {
        let cache = NSCache<NSString, CachedApplication>()
        cache.countLimit = 256
        return cache
    }()

    private final class CachedApplication: NSObject {
        let value: MonitorApplication
        init(_ value: MonitorApplication) { self.value = value }
    }

    @MainActor static func resolve(_ process: String) -> Self {
        guard !process.isEmpty, process != "—" else {
            return Self(id: "", name: "未知应用", bundlePath: nil)
        }
        let url = URL(fileURLWithPath: process)
        let components = process.hasPrefix("/") ? url.pathComponents : []
        let bundle = components.firstIndex(where: { $0.hasSuffix(".app") })
            .map { NSString.path(withComponents: Array(components[...$0])) }
        let id = bundle ?? process
        if let cached = cache.object(forKey: id as NSString) { return cached.value }

        let value: Self
        if let bundle {
            let directory = URL(fileURLWithPath: bundle, isDirectory: true)
            let metadata = Bundle(url: directory)
            let name = metadata?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
                ?? directory.deletingPathExtension().lastPathComponent
            value = Self(id: id, name: name, bundlePath: bundle)
        } else {
            value = Self(id: id, name: components.isEmpty ? process : url.lastPathComponent, bundlePath: nil)
        }
        cache.setObject(CachedApplication(value), forKey: id as NSString)
        return value
    }
}

struct ApplicationGlyph: View {
    let path: String?
    var size: CGFloat = 23

    @MainActor private static let icons: NSCache<NSString, NSImage> = {
        let cache = NSCache<NSString, NSImage>()
        cache.countLimit = 128
        return cache
    }()

    var body: some View {
        Group {
            if let path {
                Image(nsImage: Self.icon(path)).resizable().aspectRatio(contentMode: .fit)
            } else {
                Image(systemName: "app.dashed").font(.system(size: size * 0.64)).foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    private static func icon(_ path: String) -> NSImage {
        if let image = icons.object(forKey: path as NSString) { return image }
        let image = NSWorkspace.shared.icon(forFile: path)
        icons.setObject(image, forKey: path as NSString)
        return image
    }
}

struct MonitorRoute {
    let id: String
    let title: String
    let action: RouteAction?

    var kind: String {
        switch action {
        case .direct: "直连"
        case .proxy: "代理"
        case .block: "阻止"
        case nil: "未知出口"
        }
    }
}

struct MonitorPresentation {
    private let names: [String: String]

    @MainActor init(store: AppStore) {
        let proxies = store.appliedProxies + store.configuration.proxies
        var names: [String: String] = [:]
        for node in proxies where names["proxy-" + node.id.uuidString.lowercased()] == nil {
            names["proxy-" + node.id.uuidString.lowercased()] = node.name
            names["app-" + node.id.uuidString.lowercased()] = node.name
        }
        if let group = store.appliedProfile?.defaultProxyGroup {
            names["automatic-" + group.id.uuidString.lowercased()] = group.name
        }
        self.names = names
    }

    func route(_ chain: [String]) -> MonitorRoute {
        let id = chain.joined(separator: " → ")
        let lowered = chain.map { $0.lowercased() }
        if let node = lowered.first(where: { $0.hasPrefix("proxy-") || $0.hasPrefix("app-") }) {
            return .init(id: id, title: names[node] ?? "代理节点", action: .proxy)
        }
        if lowered.contains("direct") { return .init(id: id, title: "直连", action: .direct) }
        if lowered.contains(where: { ["reject", "reject-drop", "block"].contains($0) }) {
            return .init(id: id, title: "阻止", action: .block)
        }
        if let tag = lowered.first(where: { $0.hasPrefix("automatic-") }) {
            return .init(id: id, title: names[tag] ?? "自动选择", action: .proxy)
        }
        return .init(id: id, title: chain.first ?? "未知出口", action: nil)
    }

    static func rule(_ raw: String) -> String {
        let type = raw.split(separator: ":", maxSplits: 1).first?.lowercased() ?? ""
        return switch type {
        case "match": "默认规则"
        case "processpathregex", "process-path-regex", "processname", "processpath": "应用规则"
        case "domain", "domainsuffix", "domainwildcard", "domainkeyword", "domainregex": "域名规则"
        case "ipcidr", "ipcidr6", "geoip": "IP 规则"
        case "and", "or", "not": "组合规则"
        case "": "未报告"
        default: raw
        }
    }
}

struct MonitorFilterOption: Identifiable {
    let id: String
    let name: String
    var path: String? = nil
}

struct MonitorFilterButton: View {
    let title: String
    let icon: String
    let options: [MonitorFilterOption]
    @Binding var selection: String?
    @State private var expanded = false
    @State private var query = ""

    var body: some View {
        let selected = options.first { $0.id == selection }
        Button {
            query = ""
            expanded.toggle()
        } label: {
            HStack(spacing: 6) {
                if let selected, selected.path != nil {
                    ApplicationGlyph(path: selected.path, size: 17)
                } else {
                    Image(systemName: icon)
                }
                Text(selected?.name ?? (selection == nil ? title : "无当前匹配"))
                    .lineLimit(1).truncationMode(.tail)
                    .frame(width: selection == nil ? nil : 78, alignment: .leading)
                Image(systemName: "chevron.down").font(.system(size: 8, weight: .semibold))
            }
        }.buttonStyle(.bordered).controlSize(.small)
            .accessibilityLabel(title).accessibilityValue(selected?.name ?? "全部")
            .help(title)
            .popover(isPresented: $expanded, arrowEdge: .bottom) {
                VStack(alignment: .leading, spacing: 8) {
                    if options.count > 6 { SearchField(prompt: "搜索\(title)", text: $query) }
                    filterRow(nil, name: "全部\(title)", path: nil)
                    if !options.isEmpty { Divider() }
                    if matching.isEmpty && !query.isEmpty {
                        Text("没有匹配项").font(Veyra.caption).foregroundStyle(.secondary).padding(8)
                    } else if !matching.isEmpty {
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 2) {
                                ForEach(matching) { option in filterRow(option.id, name: option.name, path: option.path) }
                            }
                        }.frame(height: min(CGFloat(matching.count) * 29, 224))
                    }
                }.padding(10).frame(width: 248)
            }
    }

    private var matching: [MonitorFilterOption] {
        options.filter { query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) }
    }

    private func filterRow(_ id: String?, name: String, path: String?) -> some View {
        Button { selection = id; expanded = false } label: {
            HStack(spacing: 7) {
                if let path {
                    ApplicationGlyph(path: path, size: 16)
                } else {
                    Image(systemName: icon).foregroundStyle(.secondary).frame(width: 16)
                }
                Text(name).lineLimit(1)
                Spacer(minLength: 6)
                if selection == id { Image(systemName: "checkmark").foregroundStyle(Veyra.accent) }
            }
            .padding(.horizontal, 6).frame(height: 27)
            .background(selection == id ? Veyra.accent.opacity(0.10) : Color.clear, in: RoundedRectangle(cornerRadius: 5))
            .contentShape(Rectangle())
        }.buttonStyle(.plain).help(name)
    }
}
