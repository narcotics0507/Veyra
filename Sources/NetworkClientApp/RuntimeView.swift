import SwiftUI
import NetworkPolicy
import NetworkRuntime

// Embedded in Overview's disclosure, not another connection-status dashboard.
struct RuntimeView: View {
    @EnvironmentObject private var store: AppStore
    private var running: Bool { store.runtimeStatus?.state == .running }
    private var ports: EngineListenSettings { store.runtimeStatus?.listeners ?? store.configuration.preferences.listeners }
    var body: some View {
        VStack(alignment: .leading, spacing: Veyra.sectionGap) {
            Panel {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("本地服务").fontWeight(.medium)
                        StatusPill(text: serviceTitle, color: running ? Veyra.accent : .secondary)
                        Spacer()
                        Button("检查服务") { store.revalidateManagedRuntime() }.veyraAction()
                            .disabled(!running || store.runtimeOperation).controlSize(.small)
                    }
                    Divider()
                    QuietRow(title: "HTTP / SOCKS5", value: "127.0.0.1:\(ports.mixedPort)")
                    QuietRow(title: "DNS 入口", value: "127.0.0.1:\(ports.mihomoDNSPort)")
                    QuietRow(title: "DNS 上游服务", value: "127.0.0.1:\(ports.coreDNSPort)")
                    FieldCaption(text: running ? "这些地址仅供显式使用本地服务的应用连接。" : "以上是监听设置；成功启动前不能使用。")
                }
            }
            if let status = store.runtimeStatus {
                HStack {
                    Text("最近配置操作：\(store.runtimeEvents.last?.phase.title ?? "尚无事件")")
                    Spacer()
                    Button("查看活动") { store.section = .activity }.veyraAction()
                }.font(Veyra.caption).foregroundStyle(.secondary)
                DisclosureGroup("技术状态与服务消息") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(ActivityMessage.redacted(status.message)).textSelection(.enabled)
                        ForEach(status.versions.keys.sorted(), id: \.self) { name in
                            QuietRow(title: name, value: status.versions[name] ?? "未报告")
                        }
                        if let pid = status.mihomoPID { QuietRow(title: "Mihomo 进程", value: String(pid)) }
                        if let pid = status.coreDNSPID { QuietRow(title: "CoreDNS 进程", value: String(pid)) }
                        if !status.recentEvents.isEmpty {
                            Text("服务原始消息 · 未报告事件时间").font(Veyra.caption).foregroundStyle(.secondary)
                            ForEach(Array(status.recentEvents.suffix(8).enumerated()), id: \.offset) { _, event in
                                Text(ActivityMessage.redacted(event)).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                            }
                        }
                    }.font(Veyra.caption).foregroundStyle(.secondary).padding(.top, 8)
                }.font(Veyra.caption).foregroundStyle(.secondary)
            }
        }.font(Veyra.body).foregroundStyle(.primary)
    }
    private var serviceTitle: String {
        guard let state = store.runtimeStatus?.state else { return "未启动" }
        switch state {
        case .stopped: return "已停止"
        case .starting: return "启动中"
        case .running: return "运行中"
        case .stopping: return "停止中"
        case .failed: return "运行异常"
        case .unknown: return "状态未确认"
        }
    }
}
