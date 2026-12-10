import SwiftUI
import NetworkRuntime

struct ActivityView: View {
    @EnvironmentObject private var store: AppStore

    private var visibleEvents: [SupportEvent] {
        Array(store.supportEvents.reversed().filter { $0.kind != .automationEvaluation }.prefix(40))
    }

    var body: some View {
        PageScroll {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("最近操作").font(.headline)
                    Text("代理、配置和场景切换").font(Veyra.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button { store.exportSupportLog() } label: {
                    Label("导出诊断", systemImage: "square.and.arrow.up")
                }.controlSize(.small)
            }
            Panel(padding: 0) {
                VStack(alignment: .leading, spacing: 0) {
                    if visibleEvents.isEmpty {
                        EmptyState(icon: "clock", title: "还没有操作", detail: "开启代理或修改运行中的配置后，可以在这里查看结果。")
                            .frame(maxWidth: .infinity).padding(24)
                    } else {
                        ForEach(visibleEvents) { event in
                            activityRow(event)
                            if event.id != visibleEvents.last?.id { Divider().padding(.leading, 48) }
                        }
                    }
                }
            }
            if !store.runtimeEvents.isEmpty || store.runtimeStatus != nil {
                DisclosureGroup("配置步骤与内核详情") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(store.runtimeEvents) { event in
                            LabeledContent(event.phase.title) {
                                Text(ActivityMessage.redacted(event.message)).frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                        if let status = store.runtimeStatus {
                            Divider()
                            ForEach(Array(([status.message] + status.recentEvents.suffix(12)).enumerated()), id: \.offset) { _, message in
                                Text(ActivityMessage.redacted(message))
                            }
                        }
                    }.font(Veyra.caption).textSelection(.enabled).padding(.top, 8)
                }.font(Veyra.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func activityRow(_ event: SupportEvent) -> some View {
        let appearance = activityAppearance(event)
        return HStack(alignment: .top, spacing: 10) {
            Image(systemName: appearance.icon).foregroundStyle(appearance.color)
                .frame(width: 26, height: 26)
                .background(appearance.color.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
            VStack(alignment: .leading, spacing: 3) {
                Text(appearance.title).fontWeight(.medium)
                if let detail = appearance.detail { Text(detail).font(Veyra.caption).foregroundStyle(.secondary) }
            }
            Spacer(minLength: 6)
            Text(event.at, format: .dateTime.hour().minute().second())
                .font(Veyra.caption.monospacedDigit()).foregroundStyle(.secondary)
        }.padding(.horizontal, 13).padding(.vertical, 9)
    }

    private func activityAppearance(_ event: SupportEvent) -> (title: String, icon: String, color: Color, detail: String?) {
        switch event.kind {
        case .proxyStarted: ("已开启系统代理", "power", .green, nil)
        case .proxyStopped: ("代理已关闭", "power", .secondary, nil)
        case .policyUpdated: ("配置已更新", "line.3.horizontal.decrease", Veyra.accent, nil)
        case .configurationFailed:
            ("配置未能应用", "exclamationmark.circle", .red, event.engineError?.localizedDescription)
        case .portConflict: ("检测到端口占用", "exclamationmark.triangle", .orange, nil)
        case .temporaryPort: ("使用空闲的临时端口", "arrow.triangle.swap", .orange, nil)
        case .portOwnerStopped: ("已结束端口占用进程", "stop.circle", Veyra.accent, nil)
        case .automationSwitch: ("自动化请求切换场景", "bolt", Veyra.accent, nil)
        case .wifiPermission:
            ("Wi-Fi 权限已更新", "wifi", Veyra.accent, event.permission == .allowed ? "可以按 Wi-Fi 名称识别场景。" : "请检查 macOS 定位服务设置。")
        case .automationEvaluation: ("已检查当前网络", "network", .secondary, nil)
        }
    }
}

/// Keep source addresses, credentials, IDs, and local paths out of technical details.
enum ActivityMessage {
    static func redacted(_ message: String) -> String {
        var result = String(message.prefix(4000))
        // No source URLs, credentials, UUIDs or local filesystem paths on the activity surface.
        let replacements: [(String, String)] = [
            (#"(?i)\b(?:https?|tls|socks5?|ss|vmess|vless|trojan)://[^\s<>\"']+"#, "[地址已隐藏]"),
            (#"(?i)\b(?:password|passwd|token|secret|authorization|username|uuid)\s*[:=]\s*[^\s,;]+"#, "[凭据已隐藏]"),
            (#"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"#, "[标识已隐藏]"),
            (#"/(?:Users|private|var|tmp|Volumes|Applications|Library|System|opt|usr|home)/[^\s\"'<>]*"#, "[本地路径已隐藏]")
        ]
        for (pattern, replacement) in replacements {
            result = result.replacingOccurrences(of: pattern, with: replacement, options: .regularExpression)
        }
        return result
    }
}
