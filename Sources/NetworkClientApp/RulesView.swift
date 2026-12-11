import SwiftUI
import NetworkPolicy

enum RuleTarget: String, CaseIterable, Identifiable {
    case application, domain, ip, other
    var id: Self { self }

    init(_ kind: MatchKind) {
        switch kind {
        case .application: self = .application
        case .domain, .domainSuffix, .domainWildcard: self = .domain
        case .ipCIDR: self = .ip
        case .all, .mihomo: self = .other
        }
    }

    var title: String {
        switch self { case .application: "应用"; case .domain: "域名"; case .ip: "IP 地址"; case .other: "高级" }
    }
    var icon: String {
        switch self { case .application: "app"; case .domain: "globe"; case .ip: "number"; case .other: "slider.horizontal.3" }
    }
    var kind: MatchKind {
        switch self { case .application: .application; case .domain: .domainSuffix; case .ip: .ipCIDR; case .other: .all }
    }
    var addTitle: String {
        switch self { case .application: "添加应用规则"; case .domain: "添加域名规则"; case .ip: "添加 IP 规则"; case .other: "添加高级规则" }
    }
    var emptyDetail: String {
        switch self {
        case .application: "选择微信、浏览器或其他应用，指定它的连接方式。"
        case .domain: "填写网站域名或通配符，例如 *.example.com。"
        case .ip: "填写单个 IP 地址，或用 192.168.0.0、192.168.0.* 等写法添加网段。"
        case .other: "在这里设置地理规则、端口、协议、组合条件和兜底。"
        }
    }
}

struct RuleTargetTabs: View {
    @Binding var selection: RuleTarget?
    var counts: [RuleTarget: Int] = [:]
    var body: some View {
        Picker("规则分类", selection: $selection) {
            ForEach(RuleTarget.allCases) { target in
                let label = counts[target].map { "\(target.title) \($0)" } ?? target.title
                Text(label).tag(Optional(target))
            }
        }.pickerStyle(.segmented).labelsHidden()
    }
}

struct RulesView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var mode: DisplayMode = .order
    @State private var target: RuleTarget? = .application
    @State private var search = ""
    @State private var deleting: RoutingRule?
    @State private var draggedRule: RuleDragSource?
    @State private var dropPosition: RuleDropPosition?
    @State private var dragLocation: CGPoint?
    @State private var rowFrames: [UUID: CGRect] = [:]
    @State private var dragAreas: [UUID: CGRect] = [:]
    @State private var viewport: CGSize = .zero
    @State private var lastDrop: ContinuousClock.Instant?
    @State private var undoOrder: RuleMoveUndo?
    nonisolated private static let listSpace = "veyra-rule-order"
    private enum DisplayMode { case order, category }
    private struct Row: Identifiable {
        let rule: RoutingRule
        let position: Int
        let order: Int?
        let shadowed: Bool
        var id: UUID { rule.id }
    }
    private var visibleRules: [Row] {
        var order = 0
        var pastFallback = false
        return store.sortedRules.enumerated().compactMap { position, rule in
            let participates = rule.enabled && !needsApp(rule)
            if participates { order += 1 }
            let shadowed = participates && pastFallback
            if participates && rule.match.isUnconditional { pastFallback = true }
            guard mode == .order || RuleTarget(rule.match.kind) == target else { return nil }
            guard !hasFilters || rule.name.localizedCaseInsensitiveContains(query) ||
                    rule.match.value.localizedCaseInsensitiveContains(query) else { return nil }
            return Row(rule: rule, position: position, order: participates ? order : nil, shadowed: shadowed)
        }
    }

    var body: some View {
        let rows = visibleRules
        VStack(alignment: .leading, spacing: 14) {
            header
            if let state = store.applicationTrafficState.text {
                Text(state).font(Veyra.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            Panel(padding: 0) {
                VStack(alignment: .leading, spacing: 0) {
                    controls
                    Divider()
                    rulesList(rows)
                    Divider()
                    footer(count: rows.count)
                }
            }
        }.font(Veyra.body).padding(Veyra.pageGutter)
            .onChange(of: canReorder) { _, _ in clearDrag() }
            .onChange(of: store.profile?.id) { _, _ in clearDrag(); undoOrder = nil }
            .confirmationDialog("删除规则？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
                Button("删除规则", role: .destructive) { if let rule = deleting { _ = store.deleteRule(rule.id) }; deleting = nil }
            } message: { Text(deleting?.name ?? "") }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Menu {
                ForEach(store.configuration.profiles) { profile in
                    Button { store.selectProfile(profile.id) } label: {
                        if store.profile?.id == profile.id { Label(profile.name, systemImage: "checkmark") }
                        else { Text(profile.name) }
                    }
                }
                Divider()
                Button("管理场景…") { store.section = .profiles }
            } label: {
                Label(store.editingProfileName, systemImage: "square.stack.3d.up")
                    .font(.title3.weight(.semibold)).lineLimit(1)
            }.menuStyle(.borderlessButton).disabled(store.isReadOnly || store.connectionActionBusy)
                .help("切换编辑的场景").accessibilityLabel("规则场景，\(store.editingProfileName)")
            Spacer(minLength: 8)
            Button { store.showClashMigration = true } label: { Label("导入…", systemImage: "square.and.arrow.down") }
                .veyraAction().help("导入 Clash 规则").accessibilityLabel("导入 Clash 规则")
                .disabled(store.isReadOnly || store.connectionActionBusy || store.importBusy)
            Button { addRule() } label: { Label(mode == .category ? (target?.addTitle ?? "添加规则") : "添加规则", systemImage: "plus") }
                .veyraAction(.primary).disabled(editingDisabled)
        }.controlSize(.regular).padding(.horizontal, 2)
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 8) {
                Picker("规则视图", selection: $mode) {
                    Text("匹配顺序").tag(DisplayMode.order)
                    Text("按分类").tag(DisplayMode.category)
                }.pickerStyle(.segmented).labelsHidden().fixedSize(horizontal: true, vertical: false)
                Spacer(minLength: 5)
                SearchField(prompt: "搜索规则", text: $search).frame(maxWidth: 188)
            }
            if mode == .category {
                RuleTargetTabs(selection: $target, counts: Dictionary(grouping: store.sortedRules) { RuleTarget($0.match.kind) }
                    .mapValues(\.count))
            }
            Text(orderHint).font(Veyra.caption).foregroundStyle(.secondary)
        }.padding(.horizontal, 14).padding(.vertical, 12)
    }

    private var orderHint: String {
        if mode == .order && hasFilters { return "清除搜索后可拖拽排序。" }
        if mode == .order { return "从上到下匹配，首条命中生效。拖动规则即可调序。" }
        if target == .other { return "高级规则包含地理、端口、协议、组合条件和兜底。" }
        return "序号是这条规则在场景中的匹配顺序。"
    }

    private func footer(count: Int) -> some View {
        HStack(spacing: 6) {
            Text("\(count) 条规则").foregroundStyle(.secondary)
            if canUndoOrder {
                Button { undoLastMove() } label: { Label("撤销排序", systemImage: "arrow.uturn.backward") }
                    .veyraAction().disabled(editingDisabled)
            }
            Spacer()
            if store.managesSystemProxy {
                Button { store.section = .proxies } label: {
                    Label("默认出口 \(store.defaultProxyName)", systemImage: "arrow.up.right").lineLimit(1)
                }.buttonStyle(.plain).foregroundStyle(.secondary).help("前往代理页")
            } else if let profile = store.profile {
                ActionLabel(action: profile.defaultAction)
            }
        }.font(Veyra.caption).padding(.horizontal, 14).padding(.vertical, 9)
    }
    private var editingDisabled: Bool { store.isReadOnly || store.runtimeOperation || store.bulkCommitInFlight || store.profile == nil }
    private var query: String { search.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var hasFilters: Bool { !query.isEmpty }
    private var canReorder: Bool { mode == .order && !hasFilters && !editingDisabled }
    private var canUndoOrder: Bool {
        guard let undoOrder else { return false }
        return undoOrder.profileID == store.profile?.id && undoOrder.savedOrder == store.sortedRules.map(\.id)
    }
    private func clearDrag() { draggedRule = nil; dropPosition = nil; dragLocation = nil }
    private func addRule() { store.newRule(kind: mode == .category ? (target?.kind ?? .domainSuffix) : .domainSuffix) }
    private func needsApp(_ rule: RoutingRule) -> Bool { rule.match.kind == .application && rule.match.applicationBundlePath == nil }
    private func rulesList(_ rows: [Row]) -> some View {
        let filter = mode == .category ? target : nil
        let lastPosition = store.sortedRules.count - 1
        return Group {
            if rows.isEmpty {
                VStack(spacing: 10) {
                    EmptyState(icon: filter?.icon ?? "list.number",
                               title: hasFilters ? "没有匹配的规则" : "还没有\(filter?.title ?? "")规则",
                               detail: hasFilters ? "换一个关键词试试。" : (filter?.emptyDetail ?? "普通连接会使用默认出口。"))
                    Button(hasFilters ? "清除搜索" : (filter?.addTitle ?? "添加规则")) {
                        if hasFilters { search = "" }
                        else { addRule() }
                    }.veyraAction(.primary).disabled(!hasFilters && editingDisabled)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { scroll in
                    NativePageScroll {
                        LazyVStack(spacing: 0) {
                            ForEach(rowsDuringDrag(rows)) { row in
                                dropRow(row, lastPosition: lastPosition).id(row.id)
                                Divider().padding(.leading, 58)
                            }
                        }
                        .animation(reduceMotion ? nil : .easeOut(duration: 0.13), value: dropPosition)
                    }
                    .coordinateSpace(name: Self.listSpace)
                    .onGeometryChange(for: CGSize.self, of: { $0.size }) { viewport = $0 }
                    .simultaneousGesture(DragGesture(minimumDistance: 4, coordinateSpace: .named(Self.listSpace))
                        .onChanged { updateDrag(from: $0.startLocation, to: $0.location) }
                        .onEnded { finishDrag(at: $0.location) })
                    .overlay(alignment: .topLeading) { dragPreview }
                    .task(id: scrollDirection) { await scrollDuringDrag(rows, using: scroll) }
                }
            }
        }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: rows.isEmpty ? .center : .topLeading)
    }

    private func ruleRow(_ row: Row, lastPosition: Int) -> some View {
        let rule = row.rule
        let active = rule.enabled && !needsApp(rule)
        return HStack(spacing: 10) {
            Button {
                guard draggedRule == nil, lastDrop.map({ $0.duration(to: .now) > .milliseconds(180) }) ?? true else { return }
                store.ruleToEdit = rule
            } label: {
                HStack(spacing: 9) {
                    if canReorder {
                        Image(systemName: "line.3.horizontal").font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary).frame(width: 25).accessibilityHidden(true)
                    }
                    Text(row.order.map(String.init) ?? "—")
                        .font(Veyra.caption.monospacedDigit()).foregroundStyle(.secondary)
                        .frame(width: 23, alignment: .trailing)
                        .accessibilityLabel(row.order.map { "匹配顺序第 \($0) 条" } ?? "未参与匹配")
                    ruleGlyph(rule)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(rule.name).fontWeight(.medium).lineLimit(1)
                        Text(ruleSubtitle(rule)).font(Veyra.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        if row.shadowed {
                            Text("前面的兜底规则会先匹配").font(Veyra.caption).foregroundStyle(.orange)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }.padding(.vertical, 9).contentShape(Rectangle()).opacity(active ? 1 : 0.65)
            }.buttonStyle(.plain).disabled(editingDisabled)
                .accessibilityHint(canReorder ? "点按编辑，拖动调整顺序" : "编辑规则")
                .onGeometryChange(for: CGRect.self, of: { $0.frame(in: .named(Self.listSpace)) }) { frame in
                    if canReorder { dragAreas[row.id] = frame }
                }
            VStack(alignment: .trailing, spacing: 3) {
                RuleActionBadge(action: rule.action, enabled: active)
                if rule.action == .proxy {
                    Text(store.proxyName(rule.proxyID)).font(Veyra.caption).foregroundStyle(.secondary)
                        .lineLimit(1).frame(maxWidth: 86, alignment: .trailing)
                }
            }.help(rule.action == .proxy ? store.proxyName(rule.proxyID) : rule.action.title)
            Toggle("启用 \(rule.name)", isOn: Binding(get: { rule.enabled }, set: { value in
                var draft = rule
                draft.enabled = value
                _ = store.saveRule(draft)
            })).toggleStyle(.switch).controlSize(.mini).labelsHidden().disabled(editingDisabled || needsApp(rule))
            Menu {
                Button("编辑规则…") { store.ruleToEdit = rule }
                Button("上移一位") { store.moveRule(rule.id, direction: -1) }.disabled(row.position == 0)
                Button("下移一位") { store.moveRule(rule.id, direction: 1) }.disabled(row.position == lastPosition)
                Divider()
                Button("删除规则…", role: .destructive) { deleting = rule }
            } label: { Image(systemName: "ellipsis").frame(width: 22, height: 20) }
                .menuStyle(.button).menuIndicator(.hidden).veyraAction(.icon).fixedSize().disabled(editingDisabled)
                .accessibilityLabel("规则操作")
        }.padding(.horizontal, 14).contentShape(Rectangle())
    }

    @ViewBuilder private func ruleGlyph(_ rule: RoutingRule) -> some View {
        if rule.match.kind == .application {
            ApplicationGlyph(path: rule.match.applicationBundlePath)
        } else {
            Image(systemName: rule.match.kind.icon).foregroundStyle(.secondary).frame(width: 23)
        }
    }

    @ViewBuilder private func dropRow(_ row: Row, lastPosition: Int) -> some View {
        let view = ruleRow(row, lastPosition: lastPosition)
        if canReorder {
            view
                .opacity(draggedRule?.id == row.id ? 0.35 : 1)
                .background(Veyra.accent.opacity(draggedRule?.id == row.id ? 0.10 : 0))
                .onGeometryChange(for: CGRect.self, of: { $0.frame(in: .named(Self.listSpace)) }) { frame in
                    rowFrames[row.id] = frame
                }
                .overlay(alignment: dropPosition?.after == true ? .bottom : .top) {
                    if dropPosition?.anchor == row.id {
                        HStack(spacing: 0) {
                            Circle().fill(Veyra.accent).frame(width: 7, height: 7)
                            Capsule().fill(Veyra.accent).frame(height: 2)
                        }.padding(.horizontal, 14)
                            .allowsHitTesting(false).accessibilityHidden(true)
                    }
                }
                .onDisappear {
                    rowFrames.removeValue(forKey: row.id)
                    dragAreas.removeValue(forKey: row.id)
                }
        } else { view }
    }

    private func rowsDuringDrag(_ rows: [Row]) -> [Row] {
        guard let source = draggedRule, let destination = dropPosition,
              let origin = rows.firstIndex(where: { $0.id == source.id }) else { return rows }
        var preview = rows
        let moved = preview.remove(at: origin)
        guard let anchor = preview.firstIndex(where: { $0.id == destination.anchor }) else { return rows }
        preview.insert(moved, at: anchor + (destination.after ? 1 : 0))
        return preview
    }

    private func updateDrag(from start: CGPoint, to point: CGPoint) {
        guard canReorder, let profileID = store.profile?.id else { return }
        if draggedRule == nil {
            guard let area = dragAreas.first(where: { $0.value.contains(start) }),
                  let rule = store.sortedRules.first(where: { $0.id == area.key }) else { return }
            draggedRule = RuleDragSource(rule: rule, profileID: profileID)
        }
        dragLocation = point
        dropPosition = position(at: point)
    }

    private func finishDrag(at point: CGPoint) {
        defer { clearDrag() }
        guard canReorder, let source = draggedRule else { return }
        lastDrop = .now
        let original = store.sortedRules.map(\.id)
        guard let destination = position(at: point), let index = original.firstIndex(of: source.id), original.count > 1 else { return }
        let wasLast = index == original.count - 1
        let restoreAnchor = original[wasLast ? index - 1 : index + 1]
        guard store.moveRule(source.id, relativeTo: destination.anchor, after: destination.after, in: source.profileID) else { return }
        let saved = store.sortedRules.map(\.id)
        if saved != original {
            undoOrder = RuleMoveUndo(source: source.id, profileID: source.profileID,
                                     position: .init(anchor: restoreAnchor, after: wasLast), savedOrder: saved)
        }
    }

    private func undoLastMove() {
        guard let undoOrder, canUndoOrder else { return }
        if store.moveRule(undoOrder.source, relativeTo: undoOrder.position.anchor,
                          after: undoOrder.position.after, in: undoOrder.profileID) {
            self.undoOrder = nil
        }
    }

    @ViewBuilder private var dragPreview: some View {
        if let source = draggedRule, let point = dragLocation,
           CGRect(origin: .zero, size: viewport).contains(point) {
            let width = min(270, viewport.width - 24)
            let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
            HStack(spacing: 9) {
                ruleGlyph(source.rule)
                Text(source.rule.name).fontWeight(.semibold).lineLimit(1)
                Spacer(minLength: 0)
                RuleActionBadge(action: source.rule.action, enabled: source.rule.enabled)
            }.padding(.horizontal, 11).frame(width: width, height: 37)
                .background(.regularMaterial, in: shape)
                .overlay(shape.strokeBorder(Veyra.separator, lineWidth: 1))
                .shadow(color: .black.opacity(0.16), radius: 9, y: 4)
                .offset(x: min(point.x + 14, viewport.width - width - 6),
                        y: min(point.y + 10, viewport.height - 40))
                .allowsHitTesting(false).accessibilityHidden(true)
        }
    }

    private func position(at point: CGPoint) -> RuleDropPosition? {
        guard CGRect(origin: .zero, size: viewport).contains(point) else { return nil }
        let visible = visibleFrames
        guard let anchor = visible.first(where: { $0.value.maxY > point.y }) ?? visible.last else { return nil }
        if anchor.key == draggedRule?.id { return dropPosition }
        return RuleDropPosition(anchor: anchor.key, after: point.y >= anchor.value.midY)
    }

    private var visibleFrames: [(key: UUID, value: CGRect)] {
        rowFrames.filter { $0.value.maxY > 0 && $0.value.minY < viewport.height }
            .sorted { $0.value.minY < $1.value.minY }
    }

    private var scrollDirection: Int {
        guard let dragLocation, CGRect(origin: .zero, size: viewport).contains(dragLocation) else { return 0 }
        if dragLocation.y < 44 { return -1 }
        if dragLocation.y > viewport.height - 44 { return 1 }
        return 0
    }

    private func scrollDuringDrag(_ rows: [Row], using scroll: ScrollViewProxy) async {
        let direction = scrollDirection
        guard direction != 0 else { return }
        while !Task.isCancelled && scrollDirection == direction {
            let visible = visibleFrames
            let arranged = rowsDuringDrag(rows)
            guard let edge = (direction < 0 ? visible.first : visible.last),
                  let index = arranged.firstIndex(where: { $0.id == edge.key }), arranged.indices.contains(index + direction) else { return }
            scroll.scrollTo(arranged[index + direction].id, anchor: direction < 0 ? .top : .bottom)
            do { try await Task.sleep(for: .milliseconds(100)) }
            catch { return }
            if let dragLocation { dropPosition = position(at: dragLocation) }
        }
    }

    private func ruleSubtitle(_ rule: RoutingRule) -> String {
        if needsApp(rule) { return "请重新选择应用" }
        if rule.match.kind == .application { return rule.captureAllAppTraffic == true ? "应用全流量" : "应用" }
        if rule.match.isUnconditional { return "兜底 · 匹配其余连接" }
        if rule.match.kind == .all {
            let port = rule.match.destinationPort.map { "端口 \($0)" }
            let transport = rule.match.transport == .any ? nil : rule.match.transport.rawValue.uppercased()
            return [port, transport].compactMap { $0 }.joined(separator: " · ")
        }
        return rule.match.value
    }
}

private struct RuleDragSource {
    let rule: RoutingRule
    let profileID: UUID
    var id: UUID { rule.id }
}

private struct RuleDropPosition: Equatable {
    let anchor: UUID
    let after: Bool
}

private struct RuleMoveUndo {
    let source: UUID
    let profileID: UUID
    let position: RuleDropPosition
    let savedOrder: [UUID]
}

struct SceneWorkspace<Content: View>: View {
    @EnvironmentObject private var store: AppStore
    @ViewBuilder var content: Content
    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Text("场景").font(Veyra.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Spacer()
                    Button { store.section = .profiles } label: { Image(systemName: "slider.horizontal.3") }
                        .veyraAction(.icon)
                        .help("管理场景").accessibilityLabel("管理场景")
                }.padding(.horizontal, 6)
                NativePageScroll {
                    VStack(spacing: 4) {
                        ForEach(store.configuration.profiles) { profile in
                            let selected = store.profile?.id == profile.id
                            let running = store.hasActiveRuntime && store.appliedProfile?.id == profile.id
                            Button { store.selectProfile(profile.id) } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    Label(profile.name, systemImage: profileSymbol(profile)).lineLimit(1)
                                    if running {
                                        Text("运行中").font(Veyra.caption).foregroundStyle(selected ? Veyra.accent : .secondary)
                                            .padding(.leading, 22)
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 7).padding(.horizontal, 6)
                                .background(selected ? Veyra.accent.opacity(0.12) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                                .contentShape(Rectangle())
                            }.buttonStyle(.plain).disabled(store.isReadOnly || store.connectionActionBusy)
                                .accessibilityAddTraits(selected ? .isSelected : []).help(profile.name)
                        }
                    }
                }
            }.padding(8).frame(width: 134).frame(maxHeight: .infinity, alignment: .topLeading)
                .background(.regularMaterial)
            Divider()
            content.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .background(Veyra.surface, in: RoundedRectangle(cornerRadius: Veyra.radius))
        .clipShape(RoundedRectangle(cornerRadius: Veyra.radius))
        .overlay(RoundedRectangle(cornerRadius: Veyra.radius).strokeBorder(Veyra.separator, lineWidth: 0.5))
    }
}

struct RuleActionBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let action: RouteAction
    var enabled = true

    var body: some View {
        Label(action.title, systemImage: action.icon)
            .font(Veyra.caption.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 7).padding(.vertical, 3)
            .background(color.opacity(0.13), in: RoundedRectangle(cornerRadius: 5))
            .fixedSize()
    }

    private var color: Color {
        guard enabled else { return .secondary }
        switch action {
        case .direct: return .secondary
        case .proxy: return Veyra.accentLabel(in: colorScheme)
        case .block: return colorScheme == .dark ? Color(red: 1.0, green: 0.60, blue: 0.56) : Color(red: 0.69, green: 0.15, blue: 0.14)
        }
    }
}

enum DNSPreset: String, CaseIterable, Identifiable {
    case ali = "阿里 DNS", cloudflare = "Cloudflare", google = "Google DNS"

    var id: Self { self }
    var addresses: [String] {
        switch self {
        case .ali: ["tls://223.5.5.5", "tls://223.6.6.6"]
        case .cloudflare: ["tls://1.1.1.1", "tls://1.0.0.1"]
        case .google: ["tls://8.8.8.8", "tls://8.8.4.4"]
        }
    }

    static func provider(for resolvers: [String]) -> Self? {
        guard !resolvers.isEmpty else { return nil }
        return allCases.first { Set(resolvers).isSubset(of: Set($0.addresses)) }
    }
}

struct DNSPoliciesView: View {
    @EnvironmentObject private var store: AppStore
    @State private var deleting: DNSPolicy?
    private var editable: Bool { !store.isReadOnly && !store.connectionActionBusy && store.profile != nil }
    private var policies: [DNSPolicy] { store.profile?.dnsPolicies ?? [] }
    private var defaultPolicy: DNSPolicy? { policies.first { $0.domains.contains(".") } }
    private var exceptions: [DNSPolicy] { policies.filter { $0.id != defaultPolicy?.id } }

    var body: some View {
        SceneWorkspace {
            PageScroll {
                Text(store.editingProfileName).font(.headline)
                    .frame(maxWidth: .infinity, alignment: .leading)
                SectionHeading(title: "默认 DNS", subtitle: "Veyra 用它查找网站地址。普通使用选一个常用服务即可。") {
                    Menu("选择常用 DNS") {
                        ForEach(DNSPreset.allCases) { preset in
                            Button(preset.rawValue) { usePreset(preset) }
                        }
                        Divider()
                        Button("手动填写 DNS…") { editDefault() }
                    }.menuStyle(.button).veyraAction().disabled(!editable)
                }
                if let defaultPolicy { policyRow(defaultPolicy, isDefault: true) }
                else { Panel { Label("这个场景尚未设置默认 DNS", systemImage: "globe").foregroundStyle(.secondary) } }
                SectionHeading(title: "指定网站的 DNS", subtitle: "例如，公司内部网站可以使用公司提供的 DNS。") {
                    Button { addPolicy() } label: { Label("添加域名", systemImage: "plus") }.veyraAction(.primary).disabled(!editable)
                }.padding(.top, 5)
                Panel(padding: 0) {
                    VStack(spacing: 0) {
                        if exceptions.isEmpty {
                            Text("未设置单独的域名。所有域名使用默认 DNS。")
                                .font(Veyra.caption).foregroundStyle(.secondary).padding(15)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        ForEach(exceptions) { policy in
                            policyRow(policy, isDefault: false)
                            if policy.id != exceptions.last?.id { Divider().padding(.leading, 41) }
                        }
                    }
                }
            }
        }.padding(Veyra.pageGutter)
        .confirmationDialog("删除这项 DNS 设置？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), titleVisibility: .visible) {
            Button("删除 DNS 设置", role: .destructive) { if let id = deleting?.id { _ = store.deleteDNS(id) }; deleting = nil }
        } message: { Text("如果有分流规则使用它，请先修改相应的规则。") }
    }

    private func editDefault() {
        store.dnsToEdit = defaultPolicy ?? DNSPolicy(name: "默认 DNS", domains: ["."], mode: .publicOnly, publicResolvers: [])
    }

    private func addPolicy() {
        store.dnsToEdit = DNSPolicy(name: "", domains: [], mode: .internalOnly, internalResolvers: [], publicResolvers: [])
    }

    private func usePreset(_ preset: DNSPreset) {
        var policy = defaultPolicy ?? DNSPolicy(name: preset.rawValue, domains: ["."])
        policy.name = preset.rawValue
        policy.mode = .publicOnly
        policy.internalResolvers = []
        policy.publicResolvers = preset.addresses
        if !store.saveDNS(policy) { store.errorMessage = store.saveError }
    }

    @ViewBuilder private func policyRow(_ policy: DNSPolicy, isDefault: Bool) -> some View {
        if isDefault { Panel(padding: 14) { policyContent(policy, isDefault: true) } }
        else { policyContent(policy, isDefault: false).padding(14) }
    }

    private func policyContent(_ policy: DNSPolicy, isDefault: Bool) -> some View {
        let primary = policy.mode == .publicOnly ? policy.publicResolvers : policy.internalResolvers
        let provider = DNSPreset.provider(for: primary)
        let allEncrypted = !primary.isEmpty && primary.allSatisfy { $0.hasPrefix("tls://") || $0.hasPrefix("https://") }
        let serverSummary = provider?.rawValue ?? "\(primary.count) 台服务器"
        let mode = provider == nil ? policy.mode.title : "加密查询"
        let summary = isDefault
            ? "\(primary.count) 台服务器 · \(allEncrypted ? "加密查询" : mode)"
            : "\(serverSummary) · \(allEncrypted ? "加密查询" : mode)"
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: isDefault ? "globe" : "building.2")
                    .foregroundStyle(.secondary).frame(width: 18)
                VStack(alignment: .leading, spacing: 4) {
                    Text(isDefault ? (provider?.rawValue ?? "自定义 DNS") : policy.domains.joined(separator: "、"))
                        .fontWeight(.medium).lineLimit(2)
                    Text(summary).font(Veyra.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("编辑") { store.dnsToEdit = policy }.veyraAction().disabled(!editable)
                Menu { Button("删除这项设置…", role: .destructive) { deleting = policy } } label: {
                    Image(systemName: "ellipsis").frame(width: 22).accessibilityLabel("DNS 设置操作")
                }.menuStyle(.button).menuIndicator(.hidden).veyraAction(.icon).fixedSize().disabled(!editable)
            }.controlSize(.small)
            DisclosureGroup("服务器详情") {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(Array(primary.enumerated()), id: \.offset) { _, address in
                        Text(address).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                    }
                    if policy.mode == .internalFirst {
                        Text("备用 DNS：\(policy.publicResolvers.joined(separator: "、"))").textSelection(.enabled)
                    }
                    Text("缓存时间：\(policy.minimumTTL)–\(policy.maximumTTL) 秒")
                }.padding(.top, 5)
            }.font(Veyra.caption).foregroundStyle(.secondary).padding(.leading, 28)
        }
    }
}
