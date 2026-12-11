import AppKit
import SwiftUI
import UniformTypeIdentifiers
import NetworkImport
import NetworkPolicy

/// All source material is sheet-local, non-Codable state and is discarded on cancel/back.
struct ClashMigrationView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var input = ""
    @State private var preview: ClashMigrationPreview?
    @State private var baseline: AppConfiguration?
    @State private var review = ClashMigrationReview()
    @State private var profileName = "Clash 导入"
    @State private var dns = DNSPreset.ali.rawValue
    @State private var customDNS = ""
    @State private var error: String?
    @State private var busy = false
    @State private var confirmCancel = false
    @State private var copied = false
    @State private var ruleFilter = RuleFilter.pending
    @State private var skipConfirmation = Set<UUID>()

    private enum RuleFilter: String, CaseIterable {
        case pending = "待处理", all = "全部规则", skipped = "已跳过"
    }

    private var dirty: Bool { preview != nil || !input.isEmpty }
    private var resolvers: [String] {
        dns == "custom" ? customDNS.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } : (DNSPreset(rawValue: dns)?.addresses ?? [])
    }
    private func canCommit(issues: [UUID: ClashMigrationIssue]) -> Bool {
        guard let preview, baseline != nil, !busy, !store.bulkCommitInFlight, !store.isReadOnly,
              !profileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !resolvers.isEmpty,
              !preview.rules.allSatisfy({ review.excludedRuleIDs.contains($0.id) }),
              issues.isEmpty,
              preview.rejectedNodeCount == 0 || review.acknowledgeRejectedNodes,
              (review.excludedRuleIDs.isEmpty && review.nodeMappings.isEmpty) || review.acknowledgeRoutingChanges else { return false }
        return !ClashMigrationParser.needsDefaultBlockAcknowledgement(preview: preview, review: review) || review.acknowledgeDefaultBlock
    }

    var body: some View {
        let issues = preview.map { ClashMigrationParser.ruleIssues(preview: $0, review: review) } ?? [:]
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                IconTile(icon: "arrow.triangle.branch", size: 42)
                VStack(alignment: .leading, spacing: 5) {
                    Text(preview == nil ? "导入 Clash 规则" : "确认要导入的规则")
                        .font(.system(size: 20, weight: .semibold))
                    Text("从 Clash 或 Mihomo 配置导入规则和节点，保存到新场景。")
                        .font(Veyra.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }.padding(22)
            Divider()
            if let preview { reviewForm(preview, issues: issues).disabled(busy) } else { inputForm.disabled(busy) }
            if let error {
                ScrollView { InlineError(message: error).padding(.horizontal, 22).padding(.vertical, 10) }.frame(maxHeight: 82)
            }
            Divider()
            HStack {
                if preview != nil {
                    Menu("更换配置") {
                        Button("选择其他文件…") { chooseFile() }
                        Button("返回粘贴配置") { reset() }
                    }.menuStyle(.button).veyraAction().fixedSize().disabled(busy)
                }
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Button("取消") { dirty ? (confirmCancel = true) : cancel() }
                    .keyboardShortcut(.cancelAction).veyraAction().disabled(busy)
                Button(preview == nil ? "预览规则" : "导入到新场景") {
                    preview == nil ? parse(input) : commit(issues: issues)
                }.veyraAction(.primary).keyboardShortcut(.defaultAction)
                    .disabled(preview == nil ? input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.isReadOnly : !canCommit(issues: issues))
            }.padding(18).background(.regularMaterial)
        }
        .font(Veyra.body).frame(width: 760, height: 780).background(Veyra.canvas)
        .interactiveDismissDisabled(dirty || busy)
        .confirmationDialog("丢弃本次迁移草稿？", isPresented: $confirmCancel, titleVisibility: .visible) {
            Button("丢弃草稿", role: .destructive) { cancel() }
            Button("继续检查", role: .cancel) {}
        } message: { Text("尚未保存任何源配置。取消不会修改工作区或运行中的连接。") }
        .confirmationDialog("跳过无法导入的规则？", isPresented: Binding(
            get: { !skipConfirmation.isEmpty }, set: { if !$0 { skipConfirmation = [] } }
        )) {
            Button("跳过 \(skipConfirmation.count) 条") {
                review.excludedRuleIDs.formUnion(skipConfirmation)
                if review.nodeMappings.isEmpty { review.acknowledgeRoutingChanges = true }
                skipConfirmation = []
            }
            Button("取消", role: .cancel) { skipConfirmation = [] }
        } message: {
            Text("跳过的规则不进入新场景。你可在「已跳过」中恢复单条规则。")
        }
        .onDisappear { input = ""; preview = nil; baseline = nil }
    }

    private var inputForm: some View {
        Form {
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("选择 Clash 配置文件").fontWeight(.semibold)
                        Text("也可以在下方粘贴 YAML 配置内容。")
                            .font(Veyra.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("选择文件…") { chooseFile() }.veyraAction()
                }
                TextEditor(text: $input).font(.system(size: 12, design: .monospaced))
                    .frame(minHeight: 230).scrollContentBackground(.hidden).autocorrectionDisabled()
            }
            Section("导入内容") {
                Text("可导入网站、IP 网段等规则和可用节点。预览时可以为代理组选择节点，查看需要处理或跳过的规则。")
                Text("新场景使用你在预览中选择的 DNS。现有场景会保留。")
            }.foregroundStyle(.secondary)
        }.formStyle(.grouped)
    }

    private func reviewForm(_ preview: ClashMigrationPreview, issues: [UUID: ClashMigrationIssue]) -> some View {
        let skippable = issues.filter { $0.value != .groupSelectionRequired && $0.value != .unavailableNode }
        let shownRules = preview.rules.filter {
            switch ruleFilter {
            case .all: true
            case .pending: issues[$0.id] != nil
            case .skipped: review.excludedRuleIDs.contains($0.id)
            }
        }
        let groups = referencedGroups(preview)
        return ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 20) {
                    countLabel("可导入规则", preview.rules.count - review.excludedRuleIDs.count - issues.count)
                    countLabel("需要处理", issues.count)
                    countLabel("已跳过", review.excludedRuleIDs.count)
                    Spacer(minLength: 10)
                    Text("\(preview.nodes.count - preview.rejectedNodeCount) 个可用节点")
                        .font(Veyra.caption).foregroundStyle(.secondary)
                }
                Panel(padding: 14) {
                    VStack(alignment: .leading, spacing: 12) {
                        LabeledContent("新场景名称") { TextField("新名称", text: $profileName).textFieldStyle(.roundedBorder).frame(width: 310) }
                        Picker("新场景的默认 DNS", selection: $dns) {
                            ForEach(DNSPreset.allCases) { Text($0.rawValue).tag($0.rawValue) }
                            Text("手动填写").tag("custom")
                        }
                        if dns == "custom" { TextField("DNS 服务器地址，每行一个", text: $customDNS, axis: .vertical).textFieldStyle(.roundedBorder) }
                        FieldCaption(text: "导入后，Veyra 用上面选的服务查找网站地址。")
                    }
                }
                if !groups.isEmpty {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("为代理组选择节点").fontWeight(.semibold)
                        Text("选一次，该组下的规则会一起更新。")
                            .font(Veyra.caption).foregroundStyle(.secondary)
                        ForEach(groups) { group in groupRow(group) }
                    }
                }
                if preview.rejectedNodeCount > 0 {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("不能迁移的节点 · \(preview.rejectedNodeCount)").fontWeight(.semibold)
                        ForEach(preview.nodes.filter { $0.imported == nil }) { node in
                            Picker(node.name, selection: Binding<UUID?>(get: { review.nodeMappings[node.id] }, set: { review.nodeMappings[node.id] = $0; review.acknowledgeRoutingChanges = false })) {
                                Text("选择替代节点…").tag(Optional<UUID>.none)
                                ForEach(preview.nodes.filter { $0.imported != nil }) { available in Text(available.name).tag(Optional(available.id)) }
                            }
                        }
                        Toggle("仅导入可用节点", isOn: $review.acknowledgeRejectedNodes).font(Veyra.caption)
                    }
                }
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Picker("预览规则", selection: $ruleFilter) {
                            ForEach(RuleFilter.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }.labelsHidden().pickerStyle(.segmented).frame(maxWidth: 290)
                        Spacer()
                        if !skippable.isEmpty {
                            Button("跳过无法导入的 \(skippable.count) 条…") { skipConfirmation = Set(skippable.keys) }.veyraAction()
                        }
                    }
                    if shownRules.isEmpty {
                        Text(preview.rules.isEmpty ? ClashMigrationIssue.noRules.message :
                                (ruleFilter == .skipped ? "没有跳过的规则。" : "没有需要处理的规则。"))
                            .font(Veyra.caption).foregroundStyle(.secondary)
                    } else {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(shownRules) { row in
                                ruleRow(row, issue: issues[row.id])
                                Divider()
                            }
                        }
                    }
                }
                if !review.excludedRuleIDs.isEmpty || !review.nodeMappings.isEmpty {
                    Toggle("按以上跳过及替换结果导入", isOn: $review.acknowledgeRoutingChanges)
                        .font(Veyra.caption)
                }
                if ClashMigrationParser.needsDefaultBlockAcknowledgement(preview: preview, review: review) {
                    Toggle("其他未匹配的连接默认阻止", isOn: $review.acknowledgeDefaultBlock)
                        .font(Veyra.caption)
                }
                DisclosureGroup("导入详情") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("\(preview.ignoredSettingCount) 类 Clash 设置仅供参考。新场景按文件中的规则顺序匹配。")
                        Button(copied ? "已复制" : "复制脱敏诊断") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(preview.safeDiagnosticText + "\nreview.excluded=\(review.excludedRuleIDs.count)\nreview.blocked=\(issues.count)", forType: .string)
                            copied = true
                        }.veyraAction()
                    }.font(Veyra.caption).foregroundStyle(.secondary)
                }
            }.padding(22)
        }
    }

    private func groupRow(_ group: ClashMigrationGroup) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            if let issue = group.issue {
                Text(group.name).fontWeight(.medium)
                Text(issue.message).font(Veyra.caption).foregroundStyle(.orange)
            } else {
                Picker(group.name, selection: Binding<UUID?>(get: { review.groupSelections[group.id] }, set: { review.groupSelections[group.id] = $0 })) {
                    Text("选择节点或连接方式…").tag(Optional<UUID>.none)
                    ForEach(group.members) { member in
                        Text(member.name).tag(Optional(member.id))
                    }
                }
            }
        }.padding(10).background(Veyra.surface, in: RoundedRectangle(cornerRadius: 8))
    }

    private func ruleRow(_ row: ClashMigrationRule, issue: ClashMigrationIssue?) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text("\(row.ordinal)").monospacedDigit().foregroundStyle(.secondary).frame(width: 30, alignment: .trailing)
            VStack(alignment: .leading, spacing: 4) {
                Text(ruleTitle(row)).fontWeight(.medium).lineLimit(2)
                if let issue { Text(shortIssue(issue, target: row.targetName)).font(Veyra.caption).foregroundStyle(.orange) }
            }
            Spacer(minLength: 8)
            Toggle("跳过", isOn: Binding(get: { review.excludedRuleIDs.contains(row.id) }, set: { excluded in
                if excluded { review.excludedRuleIDs.insert(row.id) } else { review.excludedRuleIDs.remove(row.id) }
                review.acknowledgeRoutingChanges = false
            })).toggleStyle(.checkbox).font(Veyra.caption)
        }.padding(.vertical, 9)
    }

    private func ruleTitle(_ row: ClashMigrationRule) -> String {
        guard let match = row.match else { return "\(row.kind) → \(row.targetName)" }
        var value = match.kind == .all ? "其他连接" : match.value
        if let port = match.destinationPort { value = "端口 \(port)" }
        if match.transport != .any { value = match.transport.rawValue.uppercased() }
        let target = row.target == .direct ? "直连" : (row.target == .reject ? "阻止" : row.targetName)
        return "\(value) → \(target)"
    }

    private func shortIssue(_ issue: ClashMigrationIssue, target: String) -> String {
        switch issue {
        case .groupSelectionRequired: "请为对应代理组选择节点。"
        case .unsupportedGroup: "「\(target)」使用此处无法转换的自动分配方式。"
        case .unsupportedRule: "Veyra 暂不支持导入此类规则。"
        case .duplicateActiveMatch: "与上一条相同条件的规则冲突。"
        case .missingTarget: "找不到这条规则使用的节点或代理组。"
        case .unavailableNode: "请选择替代节点，或跳过该规则。"
        default: issue.message
        }
    }

    private func referencedGroups(_ preview: ClashMigrationPreview) -> [ClashMigrationGroup] {
        let byID = Dictionary(uniqueKeysWithValues: preview.groups.map { ($0.id, $0) })
        var seen = Set<UUID>()
        var stack = preview.rules.filter { $0.issue == nil && !review.excludedRuleIDs.contains($0.id) }.map(\.target)
        while let target = stack.popLast() {
            guard case let .group(id) = target, seen.insert(id).inserted,
                  let group = byID[id],
                  let member = group.members.first(where: { $0.id == review.groupSelections[id] }) else { continue }
            stack.append(member.target)
        }
        return preview.groups.filter { seen.contains($0.id) }
    }

    private func countLabel(_ title: String, _ value: Int) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("\(value)").font(.system(size: 23, weight: .semibold)).monospacedDigit()
            Text(title).font(Veyra.caption).foregroundStyle(.secondary)
        }
    }

    private func parse(_ text: String) {
        error = nil
        do {
            let parsed = try ClashMigrationParser.preview(text: text)
            baseline = store.configuration; preview = parsed; review = .init(); input = ""; copied = false; ruleFilter = .pending
        } catch let failure as ClashMigrationError { error = failure.localizedDescription }
        catch let failure as NodeImportError { error = failure.localizedDescription }
        catch { self.error = ClashMigrationError.invalidDocument.localizedDescription }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false; panel.canChooseDirectories = false
        panel.allowedContentTypes = [.yaml, .plainText]
        panel.message = "请选择 Clash 或 Mihomo 的 YAML 配置文件。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { parse(try ClashMigrationParser.readSelectedFile(url)) }
        catch let failure as ClashMigrationError { error = failure.localizedDescription }
        catch { self.error = ClashMigrationError.invalidFile.localizedDescription }
    }

    private func commit(issues: [UUID: ClashMigrationIssue]) {
        guard canCommit(issues: issues), let preview, let baseline else { return }
        busy = true; error = nil
        var reviewed = review
        reviewed.acknowledgeDNSChange = true
        Task {
            let saved = await store.commitClashMigration(preview, review: reviewed, profileName: profileName,
                                                         dnsResolvers: resolvers, expectedBaseline: baseline)
            busy = false
            if saved { reset(); dismiss() } else { error = store.saveError ?? ClashMigrationIssue.policyConflict.message }
        }
    }

    private func reset() { input = ""; preview = nil; baseline = nil; review = .init(); error = nil; copied = false }
    private func cancel() { guard !busy else { return }; reset(); store.showClashMigration = false; dismiss() }
}
