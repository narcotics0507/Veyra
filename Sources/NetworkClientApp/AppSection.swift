import Foundation

enum AppSection: String, CaseIterable, Identifiable {
    case overview, runtime, proxies, rules, dns, profiles, automation, diagnostics, traffic, activity, settings
    var id: String { rawValue }
    var title: String {
        switch self {
        case .overview, .runtime: "概览"
        case .proxies: "代理"
        case .rules: "规则"
        case .dns: "DNS"
        case .profiles: "场景"
        case .automation: "自动化"
        case .diagnostics: "连接"
        case .traffic: "流量"
        case .activity: "活动"
        case .settings: "设置"
        }
    }
    var icon: String {
        switch self {
        case .overview, .runtime: "square.grid.2x2"
        case .proxies: "network"
        case .rules: "line.3.horizontal.decrease"
        case .dns: "globe"
        case .profiles: "square.stack.3d.up"
        case .automation: "bolt"
        case .diagnostics: "arrow.left.arrow.right"
        case .traffic: "chart.xyaxis.line"
        case .activity: "clock.arrow.circlepath"
        case .settings: "gearshape"
        }
    }
    var subtitle: String {
        switch self {
        case .overview, .runtime: "当前连接与配置，一目了然。"
        case .proxies: "选择出口，管理你的节点与订阅。"
        case .rules: "按顺序匹配，为每个目标选择连接方式。"
        case .dns: "为不同域名指定解析上游与回退方式。"
        case .profiles: "为不同需要，保存各自的连接方式。"
        case .automation: "网络变化时，使用合适的配置。"
        case .diagnostics: "查看当前服务处理的真实连接。"
        case .traffic: "查看本次连接服务的流量。"
        case .activity: "按时间查看场景应用与连接检查。"
        case .settings: "让 Veyra 按你的习惯工作。"
        }
    }
}
