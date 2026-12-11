import AppKit
import SwiftUI
import NetworkPolicy
import NetworkRuntime

// A native, semantic palette. Materials belong to navigation; working surfaces stay quiet.
enum Veyra {
    static let accent = Color(red: 0.20, green: 0.43, blue: 0.72)
    static let actionFill = Color(red: 0.08, green: 0.35, blue: 0.71)
    static func accentLabel(in scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0.55, green: 0.75, blue: 1) : accent
    }
    static let canvas = VeyraSurface(light: Color(white: 0.952), dark: Color(white: 0.105))
    static let statusSurface = VeyraSurface(
        light: Color(red: 0.905, green: 0.941, blue: 0.99),
        dark: Color(red: 0.13, green: 0.183, blue: 0.266)
    )
    static let surface = VeyraSurface(
        light: Color(red: 1, green: 1, blue: 1),
        dark: Color(white: 0.15)
    )
    static let insetSurface = VeyraSurface(light: Color(white: 0.955), dark: Color(white: 0.20))
    static let separator = VeyraSurface(
        light: Color.black.opacity(0.10),
        dark: Color.white.opacity(0.10)
    )
    static let pageGutter: CGFloat = 20
    static let sectionGap: CGFloat = 14
    static let panelPadding: CGFloat = 14
    static let radius: CGFloat = 14
    static let body = Font.system(size: 13)
    static let caption = Font.system(size: 11)
}

extension View {
    func veyraAction(_ role: VeyraCommandStyle.Role = .secondary) -> some View {
        buttonStyle(VeyraCommandStyle(role: role))
    }

    func veyraNavigationSurface(cornerRadius: CGFloat = 13) -> some View {
        modifier(VeyraNavigationSurface(cornerRadius: cornerRadius))
    }
}

struct VeyraCommandStyle: ButtonStyle {
    enum Role { case primary, secondary, icon }
    static let height: CGFloat = 32
    static let cornerRadius: CGFloat = 8
    let role: Role

    func makeBody(configuration: Configuration) -> some View {
        Surface(configuration: configuration, role: role)
    }

    private struct Surface: View {
        @Environment(\.isEnabled) private var isEnabled
        @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
        @Environment(\.colorScheme) private var scheme
        @State private var hovered = false
        let configuration: ButtonStyleConfiguration
        let role: Role

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: VeyraCommandStyle.cornerRadius, style: .continuous)
            let primary = role == .primary
            let foreground: Color = !isEnabled ? .secondary : (primary ? .white :
                (configuration.role == .destructive ? .red : .primary))
            configuration.label
                .font(.system(size: 13, weight: primary ? .semibold : .medium))
                .foregroundStyle(foreground)
                .lineLimit(1)
                .padding(.horizontal, role == .icon ? 0 : 12)
                .frame(minWidth: role == .icon ? VeyraCommandStyle.height : 64,
                       maxWidth: role == .icon ? VeyraCommandStyle.height : nil)
                .frame(height: VeyraCommandStyle.height)
                .background {
                    if primary && isEnabled {
                        shape.fill(Veyra.actionFill)
                    } else if reduceTransparency || !isEnabled {
                        shape.fill(Veyra.insetSurface)
                    } else {
                        shape.fill(.regularMaterial)
                    }
                }
                .overlay {
                    let feedback: Color = primary || scheme == .dark ? .white : .black
                    shape.fill(feedback.opacity(!isEnabled ? 0 : configuration.isPressed ? 0.14 : hovered ? 0.06 : 0))
                        .overlay(shape.strokeBorder(Veyra.separator, lineWidth: 0.75))
                        .allowsHitTesting(false)
                }
                .contentShape(shape)
                .onHover { hovered = $0 }
        }
    }
}

private struct VeyraNavigationSurface: ViewModifier {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    let cornerRadius: CGFloat

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        if reduceTransparency {
            content.background(Veyra.surface, in: shape).overlay(shape.strokeBorder(Veyra.separator, lineWidth: 0.5))
        } else if #available(macOS 26, *) {
            content.glassEffect(.regular, in: shape)
        } else {
            content.background(.regularMaterial, in: shape).overlay(shape.strokeBorder(Veyra.separator, lineWidth: 0.5))
        }
    }
}

// Resolve against SwiftUI's environment, not process-wide AppKit appearance. The same tokens
// serve production windows and offscreen previews, including an explicitly selected dark theme.
struct VeyraSurface: ShapeStyle {
    let light: Color
    let dark: Color
    func resolve(in environment: EnvironmentValues) -> Color {
        environment.colorScheme == .dark ? dark : light
    }
}

struct VeyraMark: View {
    var size: CGFloat = 32
    let proxyEnabled: Bool

    var body: some View {
        Group {
            if let icon = VeyraIcons.app(proxyEnabled: proxyEnabled) {
                Image(nsImage: icon).resizable().interpolation(.high).scaledToFit()
            } else {
                Image(systemName: "paperplane").resizable().scaledToFit().foregroundStyle(Veyra.accent)
            }
        }.frame(width: size, height: size).accessibilityLabel("Veyra")
    }
}

/// The label stays compact while the whole control responds to hover and press.
struct VeyraControlStyle: ButtonStyle {
    enum Appearance { case quiet, selected, navigationSelection }
    var appearance: Appearance = .quiet
    var height: CGFloat = VeyraCommandStyle.height
    var horizontalPadding: CGFloat = 9

    func makeBody(configuration: Configuration) -> some View {
        Surface(configuration: configuration, appearance: appearance, height: height, horizontalPadding: horizontalPadding)
    }

    private struct Surface: View {
        @Environment(\.isEnabled) private var isEnabled
        @State private var hovered = false
        let configuration: Configuration
        let appearance: Appearance
        let height: CGFloat
        let horizontalPadding: CGFloat

        private var fill: Color {
            if appearance == .navigationSelection {
                return Veyra.actionFill.opacity(configuration.isPressed ? 0.86 : 1)
            }
            if appearance == .selected {
                return Veyra.accent.opacity(configuration.isPressed ? 0.23 : (hovered && isEnabled ? 0.17 : 0.12))
            }
            if configuration.isPressed { return Color.primary.opacity(0.13) }
            if hovered && isEnabled { return Color.primary.opacity(0.08) }
            return .clear
        }

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: VeyraCommandStyle.cornerRadius, style: .continuous)
            configuration.label
                .padding(.horizontal, horizontalPadding)
                .frame(minHeight: height)
                .background(fill, in: shape)
                .opacity(isEnabled ? 1 : 0.48)
                .contentShape(Rectangle())
                .onHover { hovered = $0 }
        }
    }
}

extension MatchKind {
    var title: String {
        switch self {
        case .domain: "精确域名"
        case .domainSuffix: "域名及子域"
        case .domainWildcard: "域名通配符"
        case .application: "应用"
        case .ipCIDR: "IP 网段"
        case .all: "所有连接"
        case .mihomo: "Mihomo 条件"
        }
    }
    var icon: String {
        switch self {
        case .domain, .domainSuffix, .domainWildcard: "globe"
        case .application: "app.dashed"
        case .ipCIDR: "network"
        case .all: "arrow.triangle.branch"
        case .mihomo: "line.3.horizontal.decrease"
        }
    }
}
extension RouteAction {
    var title: String {
        switch self { case .direct: "直连"; case .proxy: "代理"; case .block: "阻止" }
    }
    var color: Color {
        switch self { case .direct: .secondary; case .proxy: Veyra.accent; case .block: .red }
    }
    var icon: String {
        switch self { case .direct: "arrow.up.right"; case .proxy: "arrow.triangle.branch"; case .block: "hand.raised" }
    }
}
extension DNSMode {
    var title: String {
        switch self { case .internalFirst: "优先用指定 DNS"; case .publicOnly: "使用公共 DNS"; case .internalOnly: "仅用指定 DNS" }
    }
    var detail: String {
        switch self {
        case .internalFirst: "先用指定的 DNS。服务器连不上时，才试备用 DNS。"
        case .publicOnly: "使用所选的公共 DNS 服务查询域名。"
        case .internalOnly: "域名仅交给你填写的 DNS 服务器查询。"
        }
    }
    var color: Color { self == .publicOnly ? .secondary : Veyra.accent }
}
extension NetworkContext {
    var title: String {
        switch self { case .office: "旧版办公条件"; case .external: "旧版外部条件"; case .unknown: "未指定" }
    }
    var icon: String { "square.stack.3d.up" }
}
extension NetworkInterfaceKind {
    var title: String {
        switch self { case .wifi: "Wi-Fi"; case .wired: "以太网"; case .cellular: "蜂窝网络"; case .other: "其他网络"; case .offline: "离线" }
    }
}
extension SwitchPhase {
    var title: String {
        switch self {
        case .idle: "等待"
        case .preparing: "准备"
        case .validating: "校验配置"
        case .applying: "应用配置"
        case .checking: "检查连接"
        case .committed: "已完成"
        case .rollingBack: "恢复之前的配置"
        case .failed: "未完成"
        }
    }
}

struct StatusPill: View {
    var text: String
    var color: Color = Veyra.accent
    var dot = false
    var body: some View {
        HStack(spacing: 5) {
            if dot { Circle().fill(color).frame(width: 5, height: 5) }
            Text(text).font(.system(size: 11, weight: .medium)).lineLimit(1)
        }.foregroundStyle(color)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: 5))
    }
}
struct ActionLabel: View {
    let action: RouteAction
    var body: some View {
        Label(action.title, systemImage: action.icon).font(Veyra.body).foregroundStyle(action.color)
    }
}
struct SectionHeading<Trailing: View>: View {
    let title: String
    let subtitle: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.system(size: 17, weight: .semibold))
                if !subtitle.isEmpty { Text(subtitle).font(Veyra.body).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 8)
            trailing
        }
    }
}
struct Panel<Content: View>: View {
    var padding: CGFloat = Veyra.panelPadding
    @ViewBuilder var content: Content
    var body: some View {
        content.padding(padding).frame(maxWidth: .infinity, alignment: .leading)
            .background(Veyra.surface, in: RoundedRectangle(cornerRadius: Veyra.radius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Veyra.radius, style: .continuous).strokeBorder(Veyra.separator, lineWidth: 0.5))
    }
}
struct EmptyState: View {
    let icon: String
    let title: String
    let detail: String
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: icon).font(.system(size: 22, weight: .regular)).foregroundStyle(.secondary)
                .frame(width: 36, height: 36)
            Text(title).font(.system(size: 13, weight: .semibold))
            Text(detail).font(Veyra.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).frame(maxWidth: 350)
        }.frame(maxWidth: .infinity).padding(Veyra.pageGutter)
    }
}
struct FieldCaption: View {
    let text: String
    var body: some View { Text(text).font(Veyra.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
}
struct InlineError: View {
    let message: String?
    var body: some View {
        if let message, !message.isEmpty {
            Label(message, systemImage: "exclamationmark.circle.fill")
                .font(Veyra.body).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                .padding(12).frame(maxWidth: .infinity, alignment: .leading)
                .background(.red.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
        }
    }
}
struct SearchField: View {
    let prompt: String
    @Binding var text: String
    @FocusState private var focused: Bool
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            TextField(prompt, text: $text).textFieldStyle(.plain).focused($focused)
            if !text.isEmpty {
                Button { text = "" } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary) }
                    .buttonStyle(.plain).accessibilityLabel("清除搜索")
            }
        }.font(Veyra.body).padding(.horizontal, 10).frame(minHeight: 30)
            .background(.thinMaterial, in: shape)
            .overlay(shape.strokeBorder(focused ? AnyShapeStyle(Veyra.accent) : AnyShapeStyle(Veyra.separator),
                                        lineWidth: focused ? 1 : 0.5))
    }
}
struct IconTile: View {
    let icon: String
    var color: Color = Veyra.accent
    var size: CGFloat = 40
    var body: some View {
        Image(systemName: icon).font(.system(size: size * 0.44, weight: .medium)).foregroundStyle(color)
            .frame(width: size, height: size).background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: size * 0.26))
    }
}
struct QuietRow: View {
    let title: String
    let value: String
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 20) {
            Text(title).foregroundStyle(.secondary)
            Spacer(minLength: 0)
            Text(value).multilineTextAlignment(.trailing).textSelection(.enabled)
        }.font(Veyra.body).padding(.vertical, 5)
    }
}
// Share the exact same content tree. Only the explicit offscreen development export skips
// NSScrollView, which ImageRenderer cannot render. Production always takes the native branch.
struct NativePageScroll<Content: View>: View {
    @Environment(\.nativeDesignPreview) private var nativeDesignPreview
    @ViewBuilder var content: Content
    var body: some View {
        if nativeDesignPreview { content }
        else { ScrollView { content } }
    }
}

struct PageScroll<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View { NativePageScroll { pageContent } }
    private var pageContent: some View {
        VStack(alignment: .leading, spacing: Veyra.sectionGap) { content }
            .frame(maxWidth: 1120, alignment: .leading)
            .padding(Veyra.pageGutter)
            .frame(maxWidth: .infinity, alignment: .topLeading)
    }
}

// Used in onboarding and import review. Defaults are visible, never implicit.
struct DefaultDNSPicker: View {
    @Binding var selection: String
    @Binding var custom: String
    var resolvers: [String] { selection == "custom" ? custom.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty } : [selection] }
    var body: some View {
        Picker("默认 DNS", selection: $selection) {
            Text("阿里 DNS").tag("tls://223.5.5.5")
            Text("Cloudflare").tag("tls://1.1.1.1")
            Text("手动填写").tag("custom")
        }
        if selection == "custom" {
            TextField("DNS 地址，每行一项", text: $custom, axis: .vertical).lineLimit(2...4)
        }
    }
}

let profileSymbols = ["square.stack.3d.up", "network", "globe", "house", "briefcase", "laptopcomputer", "gamecontroller", "leaf", "moon", "bolt", "star"]
func profileSymbol(_ profile: NetworkProfile) -> String { profile.icon ?? "square.stack.3d.up" }
func profileColor(_ profile: NetworkProfile) -> Color {
    switch profile.tint {
    case "orange": .orange
    case "pink": .pink
    case "gray": .secondary
    default: Veyra.accent
    }
}
