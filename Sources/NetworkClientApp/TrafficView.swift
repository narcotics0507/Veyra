import Charts
import SwiftUI
import NetworkRuntime
import NetworkPolicy

struct TrafficView: View {
    @EnvironmentObject private var store: AppStore
    @State private var scope: TrafficScope = .application
    @State private var application: String?
    @State private var rule: String?
    @State private var route: String?

    private var history: TrafficHistory { store.trafficHistory }
    private var hasFilters: Bool { application != nil || rule != nil || route != nil }

    var body: some View {
        let presentation = MonitorPresentation(store: store)
        let all = history.connections
        let apps = Dictionary(grouping: all.map { MonitorApplication.resolve($0.process) }, by: \.id)
            .compactMap { $0.value.first }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        let routes = Dictionary(grouping: all.map { presentation.route($0.chain) }, by: \.id)
            .compactMap { $0.value.first }.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
        let rules = Set(all.map { MonitorPresentation.rule($0.rule) }).sorted()
        let connections = all.filter {
            (application == nil || MonitorApplication.resolve($0.process).id == application) &&
            (rule == nil || MonitorPresentation.rule($0.rule) == rule) &&
            (route == nil || presentation.route($0.chain).id == route)
        }
        let groups = groups(for: connections, using: presentation)
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("会话流量").font(.headline)
                Spacer()
                TrafficSampleStatus()
            }
            HStack(spacing: 10) {
                TrafficRateChart(title: "上传", icon: "arrow.up", color: Veyra.accent,
                                 samples: history.samples, rate: \.uploadRate,
                                 total: history.latest?.uploadTotal, freshness: history.freshness)
                TrafficRateChart(title: "下载", icon: "arrow.down", color: .teal,
                                 samples: history.samples, rate: \.downloadRate,
                                 total: history.latest?.downloadTotal, freshness: history.freshness)
            }
            HStack(spacing: 8) {
                Picker("查看方式", selection: $scope) {
                    ForEach(TrafficScope.allCases) { Text($0.title).tag($0) }
                }.labelsHidden().pickerStyle(.segmented).frame(width: 160)
                Spacer(minLength: 6)
                MonitorFilterButton(title: "应用", icon: "square.grid.2x2",
                    options: apps.map { .init(id: $0.id, name: $0.name, path: $0.bundlePath) }, selection: $application)
                MonitorFilterButton(title: "规则", icon: "line.3.horizontal.decrease",
                    options: rules.map { .init(id: $0, name: $0) }, selection: $rule)
                MonitorFilterButton(title: "出口", icon: "arrow.triangle.branch",
                    options: routes.map { .init(id: $0.id, name: $0.title) }, selection: $route)
                if hasFilters {
                    Button { application = nil; rule = nil; route = nil } label: {
                        Image(systemName: "xmark.circle")
                    }.buttonStyle(.borderless).help("清除筛选").accessibilityLabel("清除筛选")
                }
            }.controlSize(.small)
            let largest = groups.first?.total ?? 0
            Panel(padding: 0) {
                VStack(spacing: 0) {
                    HStack {
                        Text(scope.title).frame(maxWidth: .infinity, alignment: .leading)
                        Text("连接").frame(width: 46, alignment: .trailing)
                        Text("上传").frame(width: 78, alignment: .trailing)
                        Text("下载").frame(width: 78, alignment: .trailing)
                    }.font(Veyra.caption.weight(.medium)).foregroundStyle(.secondary)
                        .padding(.horizontal, 14).padding(.vertical, 9)
                    Divider()
                    if groups.isEmpty {
                        EmptyState(icon: "waveform.path", title: hasFilters ? "没有符合筛选的连接" : "暂无流量",
                                   detail: hasFilters ? "更换筛选条件即可查看其他连接。" : "等待 Veyra 收到连接。")
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        NativePageScroll {
                            LazyVStack(spacing: 0) {
                                ForEach(groups) { group in
                                    HStack(spacing: 8) {
                                        if scope == .application {
                                            ApplicationGlyph(path: group.appPath)
                                        } else if let action = group.action {
                                            Image(systemName: action.icon).foregroundStyle(action == .direct ? Color.green : action.color)
                                                .frame(width: 23)
                                        } else {
                                            Image(systemName: scope == .rule ? "line.3.horizontal.decrease" : "arrow.triangle.branch")
                                                .foregroundStyle(.secondary).frame(width: 23)
                                        }
                                        VStack(alignment: .leading, spacing: 5) {
                                            Text(group.name).fontWeight(.medium).lineLimit(1)
                                            if largest > 0 {
                                                GeometryReader { geometry in
                                                    Capsule().fill(Veyra.accent.opacity(0.35))
                                                        .frame(width: geometry.size.width * CGFloat(Double(group.total) / Double(largest)))
                                                }.frame(height: 3).accessibilityHidden(true)
                                            }
                                        }.frame(maxWidth: .infinity, alignment: .leading).help(group.name)
                                        Text(group.count.formatted()).monospacedDigit().frame(width: 46, alignment: .trailing)
                                        Text(AppStore.byteText(group.upload)).monospacedDigit().frame(width: 78, alignment: .trailing)
                                        Text(AppStore.byteText(group.download)).monospacedDigit().frame(width: 78, alignment: .trailing)
                                    }.padding(.horizontal, 14).padding(.vertical, 8)
                                    Divider().padding(.leading, 45)
                                }
                            }
                        }
                    }
                }
            }
            HStack {
                Text(history.connectionSummary(displayedCount: connections.count, filtered: hasFilters))
                Spacer()
                Text("当前连接累计 · \(store.trafficScopeDescription)")
            }.font(Veyra.caption).foregroundStyle(.secondary)
        }.font(Veyra.body).padding(Veyra.pageGutter)
    }

    private func groups(for connections: [RuntimeConnection], using presentation: MonitorPresentation) -> [TrafficGroup] {
        let grouped = Dictionary(grouping: connections) { row in
            switch scope {
            case .application: MonitorApplication.resolve(row.process).id
            case .rule: MonitorPresentation.rule(row.rule)
            case .route: presentation.route(row.chain).id
            }
        }
        return grouped.compactMap { key, rows in
            guard let row = rows.first else { return nil }
            let app = MonitorApplication.resolve(row.process)
            let route = presentation.route(row.chain)
            let name: String
            switch scope {
            case .application: name = app.name
            case .rule: name = key
            case .route: name = route.title
            }
            return TrafficGroup(id: key, name: name, count: rows.count,
                                upload: rows.reduce(0) { TrafficGroup.add($0, $1.upload) },
                                download: rows.reduce(0) { TrafficGroup.add($0, $1.download) },
                                appPath: scope == .application ? app.bundlePath : nil, action: scope == .route ? route.action : nil)
        }.sorted { $0.total == $1.total ? $0.name < $1.name : $0.total > $1.total }
    }
}

private enum TrafficScope: String, CaseIterable, Identifiable {
    case application, rule, route
    var id: String { rawValue }
    var title: String {
        switch self { case .application: "应用"; case .rule: "规则"; case .route: "出口" }
    }
}

private struct TrafficGroup: Identifiable {
    let id: String
    let name: String
    let count: Int
    let upload: UInt64
    let download: UInt64
    let appPath: String?
    let action: RouteAction?
    var total: UInt64 { Self.add(upload, download) }

    static func add(_ left: UInt64, _ right: UInt64) -> UInt64 {
        let result = left.addingReportingOverflow(right)
        return result.overflow ? .max : result.partialValue
    }
}

/// Shared by monitoring pages so a retained sample is never mistaken for live data.
struct TrafficSampleStatus: View {
    @EnvironmentObject private var store: AppStore
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            HStack(spacing: 5) {
                Text(status(at: context.date))
                if let sample = store.trafficHistory.latest {
                    Text(sample.sampledAt, format: .dateTime.hour().minute().second()).monospacedDigit()
                }
            }.font(Veyra.caption).foregroundStyle(.secondary)
        }
    }
    private func status(at now: Date) -> String {
        if !store.configuration.preferences.connectionMonitoringEnabled { return "采样已关闭" }
        if !store.hasActiveRuntime { return store.usesSystemTraffic ? "系统管理未连接" : "本地服务未运行" }
        guard let sample = store.trafficHistory.latest else { return "尚无有效采样" }
        if store.trafficHistory.freshness == .unknown { return "更新未确认 · 上次采样" }
        if now.timeIntervalSince(sample.sampledAt) > 5 { return "采样已过期 · 上次采样" }
        return "最近采样"
    }
}

private struct TrafficRateChart: View {
    let title: String
    let icon: String
    let color: Color
    let samples: [TrafficHistory.Sample]
    let rate: KeyPath<TrafficHistory.Sample, Double?>
    let total: UInt64?
    let freshness: TrafficHistory.Freshness

    private struct Point: Identifiable {
        var id: Date { date }
        let date: Date
        let value: Double
        let segment: Int
    }
    private var points: [Point] {
        var segment = 0
        return samples.compactMap { sample in
            guard let value = sample[keyPath: rate] else { segment += 1; return nil }
            return Point(date: sample.sampledAt, value: value, segment: segment)
        }
    }
    var body: some View {
        Panel {
            VStack(alignment: .leading, spacing: 9) {
                HStack {
                    Label(title, systemImage: icon).foregroundStyle(.secondary)
                    Spacer()
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        Text(currentRate(at: context.date)).monospacedDigit().font(.system(size: 19, weight: .semibold))
                    }
                }
                if points.count >= 2 {
                    Chart(points) { point in
                        AreaMark(x: .value("采样时间", point.date), y: .value("字节每秒", point.value), series: .value("连续采样段", point.segment))
                            .foregroundStyle(color.opacity(0.12))
                        LineMark(x: .value("采样时间", point.date), y: .value("字节每秒", point.value), series: .value("连续采样段", point.segment))
                            .foregroundStyle(color).lineStyle(StrokeStyle(lineWidth: 1.5))
                    }
                    .chartXAxis(.hidden)
                    .chartYAxis {
                        AxisMarks(position: .trailing, values: .automatic(desiredCount: 2)) { value in
                            AxisGridLine()
                            AxisValueLabel { if let number = value.as(Double.self) { Text(AppStore.rateText(number)) } }
                        }
                    }
                    .chartYScale(domain: .automatic(includesZero: true))
                    .accessibilityLabel("\(title)速率，最近 \(points.count) 个有效采样")
                    .frame(height: 78)
                } else {
                    VStack(spacing: 5) {
                        Image(systemName: "waveform.path").foregroundStyle(.tertiary)
                        Text("等待两次有效速率采样").font(Veyra.caption).foregroundStyle(.secondary)
                    }.frame(maxWidth: .infinity).frame(height: 78)
                }
                HStack {
                    Text("本次服务累计")
                    Spacer()
                    Text(total.map(AppStore.byteText) ?? "—").monospacedDigit()
                }.font(Veyra.caption).foregroundStyle(.secondary)
            }
        }
    }
    private func currentRate(at now: Date) -> String {
        guard freshness == .current, let sample = samples.last,
              now.timeIntervalSince(sample.sampledAt) <= 5,
              let value = sample[keyPath: rate] else { return "—" }
        return AppStore.rateText(value)
    }
}
