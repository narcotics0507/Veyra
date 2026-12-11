import SwiftUI
import AppKit
import NetworkPolicy
import NetworkImport

// One presentation owns input, fetching, and review. Credentials never enter the review tree.
struct SingleImportFlowSheet: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var input = "paste"
    @State private var pastedText = ""
    @State private var subscriptionName = ""
    @State private var subscriptionURL = ""
    @State private var allowRedirects = false
    @State private var confirmRedirects = false
    @State private var subscriptionFormat: SubscriptionFormat = .mihomo
    @State private var diagnosticCopied = false
    @State private var profileName = "默认场景"
    @State private var dns = "tls://223.5.5.5"
    @State private var customDNS = ""
    @State private var error: String?
    @State private var confirmCancel = false
    @FocusState private var focusedInput: InputField?
    private enum InputField { case address, name, paste, profile }
    init(initialInput: String = "paste") { _input = State(initialValue: initialInput) }
    private var reviewing: Bool { store.pendingNodeImport != nil }
    private var fetchedSubscription: Bool { reviewing && store.pendingSubscriptionURL != nil }
    private var dirty: Bool {
        reviewing || !pastedText.isEmpty || !subscriptionURL.isEmpty || !subscriptionName.isEmpty || allowRedirects || subscriptionFormat != .mihomo || store.importBusy
    }
    private var subscriptionUnavailable: Bool { store.isSampleWorkspace || store.isReadOnly }
    private var subscriptionInputError: SubscriptionInputError? {
        do { _ = try SubscriptionInput.validate(name: subscriptionName, url: subscriptionURL); return nil }
        catch let error as SubscriptionInputError { return error }
        catch { return .invalidURL }
    }
    private var addressError: String? {
        guard !subscriptionURL.isEmpty, let message = subscriptionInputError, [.invalidURL, .requiresHTTPS].contains(message) else { return nil }
        return message.localizedDescription
    }
    private var nameError: String? {
        guard let message = subscriptionInputError, [.urlInName, .invalidName].contains(message) else { return nil }
        return message.localizedDescription
    }
    private var canProceed: Bool {
        guard !store.importBusy, !store.isReadOnly else { return false }
        if reviewing {
            guard store.pendingNodeImport?.canImport == true else { return false }
            if store.needsSetup {
                return !profileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && (dns != "custom" || !customDNS.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            return true
        }
        if input == "subscription" { return !subscriptionUnavailable && subscriptionInputError == nil }
        return input == "paste" && !pastedText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
    private var headerTitle: String {
        reviewing ? (fetchedSubscription ? "检查订阅节点" : "检查导入内容") : "添加节点或订阅"
    }
    private var headerDetail: String {
        if reviewing { return fetchedSubscription ? "已获取订阅，尚未导入；不会替换规则或系统设置。" : "已检查内容，尚未导入；不会替换规则或系统设置。" }
        return "导入节点链接、配置文件或订阅。"
    }
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                IconTile(icon: reviewing ? "checklist" : "square.and.arrow.down", size: 28)
                VStack(alignment: .leading, spacing: 4) {
                    Text(headerTitle).font(.system(size: 17, weight: .semibold))
                    Text(headerDetail).font(Veyra.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }.padding(.horizontal, 16).padding(.vertical, 12)
            Divider()
            if let preview = store.pendingNodeImport {
                review(preview).disabled(store.importBusy || store.isReadOnly)
            } else {
                inputForm.disabled(store.importBusy || store.isReadOnly)
            }
            if store.importBusy {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(reviewing ? "正在保存节点…" : "正在安全获取订阅…").font(Veyra.caption).foregroundStyle(.secondary)
                    Spacer()
                }.padding(.horizontal, 16).padding(.bottom, 10)
            }
            if let message = error ?? store.importError ?? store.saveError {
                ScrollView { InlineError(message: message).padding(.horizontal, 16).padding(.vertical, 8) }.frame(maxHeight: 84)
            }
            Divider()
            HStack(spacing: 8) {
                if reviewing {
                    Button("返回输入") { store.resetNodeImportPreview(); error = nil; focusInput() }.veyraAction()
                        .disabled(store.importBusy)
                }
                Spacer(minLength: 0)
                Button("取消") { if dirty { confirmCancel = true } else { cancel() } }
                    .keyboardShortcut(.cancelAction).veyraAction().disabled(reviewing && store.importBusy)
                Button(reviewing ? (store.needsSetup ? "创建配置并导入" : "导入节点") : (input == "subscription" ? "获取并检查" : "检查节点")) { proceed() }
                    .veyraAction(.primary).keyboardShortcut(.defaultAction).disabled(!canProceed)
            }.padding(.horizontal, 16).padding(.vertical, 10)
        }.font(Veyra.body).frame(width: 560, height: reviewing ? 570 : input == "subscription" ? 440 : input == "file" ? 420 : 520).background(Veyra.canvas)
            .interactiveDismissDisabled(dirty)
            .onAppear {
                if store.showSubscriptionImport { input = "subscription" }
                focusInput()
            }
            .onChange(of: store.pendingNodeImport?.id) { _, value in
                // The store retains its private pending URL until import/back/cancel. Do not
                // retain a second token-bearing copy in the input view during review.
                if value != nil { pastedText = ""; subscriptionURL = ""; subscriptionName = "" }
                diagnosticCopied = false
            }
            .onChange(of: input) { _, _ in clearInputError(); focusInput() }
            .onChange(of: pastedText) { _, _ in clearInputError() }
            .onChange(of: subscriptionURL) { _, _ in clearInputError() }
            .onChange(of: subscriptionName) { _, _ in clearInputError() }
            .onChange(of: subscriptionFormat) { _, _ in clearInputError() }
            .onDisappear { pastedText = ""; subscriptionURL = ""; subscriptionName = "" }
            .confirmationDialog("取消本次导入？", isPresented: $confirmCancel, titleVisibility: .visible) {
                Button("取消导入", role: .destructive) { cancel() }
                Button("继续检查", role: .cancel) {}
            } message: { Text("尚未导入的节点和临时输入将被丢弃。") }
            .confirmationDialog("允许跨来源重定向？", isPresented: $confirmRedirects, titleVisibility: .visible) {
                Button("允许") { allowRedirects = true }
                Button("不允许", role: .cancel) {}
            } message: { Text("订阅请求可能被转发到其他来源。仅在信任提供方时允许；HTTPS 验证不会降低。") }
    }
    // Native controls in an explicit full-width stack. A macOS Form infers a label/value
    // column even through nested VStacks, which compresses long opaque subscription URLs.
    private var inputForm: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Picker("导入方式", selection: $input) {
                    Text("粘贴").tag("paste"); Text("文件").tag("file"); Text("订阅").tag("subscription")
                }.pickerStyle(.segmented).labelsHidden().accessibilityLabel("导入方式")
                if store.isReadOnly {
                    FieldCaption(text: "恢复模式不能修改工作区。")
                }
                switch input {
                case "subscription": subscriptionFields
                case "file": fileFields
                default: pasteFields
                }
            }.padding(16)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    private var fileFields: some View {
        GroupBox {
            VStack(spacing: 12) {
                Image(systemName: "doc.badge.plus").font(.system(size: 28, weight: .light)).foregroundStyle(.secondary)
                Text("打开节点配置文件").fontWeight(.semibold)
                Text("支持 Clash YAML、节点链接与 Base64 列表；只读取节点。")
                    .font(Veyra.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                Button("选择文件…") { error = nil; store.previewNodeFile() }.veyraAction()
            }.padding(.vertical, 28).frame(maxWidth: .infinity)
        }
    }
    private var pasteFields: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Text("节点链接或配置内容").fontWeight(.medium)
                TextEditor(text: $pastedText).font(.system(size: 12, design: .monospaced)).frame(minHeight: 200)
                    .scrollContentBackground(.hidden).autocorrectionDisabled().focused($focusedInput, equals: .paste)
                    .accessibilityLabel("节点链接或配置内容")
                    .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Veyra.separator, lineWidth: 0.5))
                FieldCaption(text: "支持 SOCKS5、HTTP、HTTPS、SS、VMess、VLESS、Trojan、Hysteria2 和 AnyTLS；原文仅在本次导入中暂存。")
            }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
    @ViewBuilder private var subscriptionFields: some View {
        if subscriptionUnavailable {
            FieldCaption(text: "示例或恢复模式不获取远程订阅，请先返回可编辑的真实工作区。")
        }
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("HTTPS 订阅地址（必填）").fontWeight(.medium)
                    TextField("", text: $subscriptionURL, prompt: Text("在此粘贴以 https:// 开头的完整链接"))
                        .labelsHidden().autocorrectionDisabled().textFieldStyle(.roundedBorder)
                        .frame(maxWidth: .infinity).focused($focusedInput, equals: .address)
                        .accessibilityLabel("HTTPS 订阅地址，必填")
                    EditorFieldMessage(message: addressError)
                    FieldCaption(text: "地址保存在本机，请勿在截图中露出令牌。")
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("订阅名称（可选）").fontWeight(.medium)
                    TextField("", text: $subscriptionName, prompt: Text("例如：个人订阅；留空使用主机名"))
                        .labelsHidden().textFieldStyle(.roundedBorder).autocorrectionDisabled()
                        .frame(maxWidth: .infinity).focused($focusedInput, equals: .name)
                        .accessibilityLabel("订阅名称，可选，不要填写链接")
                    EditorFieldMessage(message: nameError)
                    if SubscriptionInput.looksLikeURL(subscriptionName) {
                        Button("移到订阅地址栏") {
                            guard subscriptionURL.isEmpty else { return }
                            subscriptionURL = subscriptionName; subscriptionName = ""; focusedInput = .address
                        }.veyraAction().disabled(!subscriptionURL.isEmpty)
                        if !subscriptionURL.isEmpty { FieldCaption(text: "地址栏已有内容，请手动确认；不会覆盖或自动发送。") }
                    }
                }
                LabeledContent("响应格式") {
                    Picker("响应格式", selection: $subscriptionFormat) {
                        Text("兼容 Mihomo（推荐）").tag(SubscriptionFormat.mihomo)
                        Text("自动 / 原始格式").tag(SubscriptionFormat.automatic)
                    }.labelsHidden().frame(maxWidth: 250)
                }
            }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
        }.disabled(subscriptionUnavailable)
        DisclosureGroup("请求选项") {
            VStack(alignment: .leading, spacing: 6) {
                Toggle("允许跨来源重定向", isOn: Binding(get: { allowRedirects }, set: {
                    if $0 { confirmRedirects = true } else { allowRedirects = false }
                }))
                FieldCaption(text: "不使用第三方转换服务，不降低 HTTPS 安全要求。")
            }.padding(.top, 6)
        }.disabled(subscriptionUnavailable)
    }
    private func review(_ preview: NodeImportPreview) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Text(preview.canImport ? "\(preview.nodes.count) 个可导入节点" : "没有可导入节点").fontWeight(.semibold)
                    Spacer(minLength: 0)
                    Text(formatTitle(preview.format)).font(Veyra.caption).foregroundStyle(.secondary)
                }
                HStack(spacing: 14) {
                    reviewCount("候选", preview.candidateCount)
                    reviewCount("可导入", preview.nodes.count)
                    reviewCount("拒绝", preview.rejectedCount)
                    reviewCount("重复", preview.duplicateCount)
                }.padding(.vertical, 2)
                if !preview.canImport {
                    Text(reviewStatus(preview)).font(Veyra.caption).foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if store.needsSetup && preview.canImport {
                    GroupBox("新工作区") {
                        VStack(alignment: .leading, spacing: 10) {
                            LabeledContent("配置名称") {
                                TextField("", text: $profileName, prompt: Text("名称")).labelsHidden().textFieldStyle(.roundedBorder)
                                    .focused($focusedInput, equals: .profile).accessibilityLabel("新配置名称")
                            }
                            DefaultDNSPicker(selection: $dns, custom: $customDNS)
                            FieldCaption(text: "首个节点将设为默认代理，导入后可更改。")
                        }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                if !preview.nodes.isEmpty { nodeRows(preview) }
                if !preview.issues.isEmpty { issueRows(preview) }
                if !preview.diagnosticDetails.isEmpty { diagnosticDetails(preview) }
                Button(diagnosticCopied ? "已复制脱敏诊断" : "复制脱敏诊断") {
                    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "开发版"
                    NSPasteboard.general.clearContents()
                    // Do not build this from labels, issue messages, hosts, or raw input.
                    NSPasteboard.general.setString("Veyra \(version)\n" + preview.safeDiagnosticText, forType: .string)
                    diagnosticCopied = true
                }.veyraAction()
                FieldCaption(text: "诊断仅含数量、已知字段和类型，不含地址、节点名或凭据。")
            }.padding(16)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    private func reviewCount(_ title: String, _ count: Int) -> some View {
        HStack(spacing: 4) {
            Text(title).foregroundStyle(.secondary)
            Text(String(count)).monospacedDigit().fontWeight(.medium)
        }.font(Veyra.caption)
    }
    private func nodeRows(_ preview: NodeImportPreview) -> some View {
        VStack(spacing: 0) {
            ForEach(preview.nodes) { node in
                HStack(spacing: 8) {
                    Image(systemName: "network").foregroundStyle(.secondary).frame(width: 20)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(node.proxy.name).fontWeight(.medium).lineLimit(1)
                        Text("\(node.proxy.host):\(String(node.proxy.port))").font(Veyra.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    Text(node.proxy.kind.rawValue.uppercased()).font(Veyra.caption).foregroundStyle(.secondary)
                }.padding(.horizontal, 10).padding(.vertical, 8)
                if node.id != preview.nodes.last?.id { Divider().padding(.leading, 38) }
            }
        }.background(Veyra.surface, in: RoundedRectangle(cornerRadius: Veyra.radius))
            .overlay(RoundedRectangle(cornerRadius: Veyra.radius).strokeBorder(Veyra.separator, lineWidth: 0.5))
    }
    private func issueRows(_ preview: NodeImportPreview) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("需要留意").fontWeight(.medium)
            ForEach(preview.issues) { issue in
                HStack(alignment: .top, spacing: 7) {
                    Image(systemName: issue.severity == .rejected ? "xmark.circle" : "info.circle")
                        .foregroundStyle(issue.severity == .rejected ? Color.red : Color.secondary)
                    // Importer messages are static; arbitrary input names do not belong in
                    // rejected-item diagnostics or the copyable safe diagnostic output.
                    Text(issue.message).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }.font(Veyra.caption)
            }
        }
    }
    private func diagnosticDetails(_ preview: NodeImportPreview) -> some View {
        DisclosureGroup("字段检查详情") {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Array(preview.diagnosticDetails.enumerated()), id: \.offset) { _, detail in
                    Text(detail.stage == .yamlNode ? "节点字段" : "链接参数").fontWeight(.medium)
                    ForEach(Array(detail.knownFields.enumerated()), id: \.offset) { _, field in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Text(field.knownField.rawValue).lineLimit(1).truncationMode(.middle)
                            Spacer(minLength: 0)
                            Text("\(diagnosticCategory(field.category)) · \(field.valueType.rawValue) × \(field.count)").foregroundStyle(.secondary)
                        }
                    }
                    if detail.unknownKeyCount > 0 { Text("未知字段：\(detail.unknownKeyCount) 项（不显示名称或值）").foregroundStyle(.secondary) }
                }
            }.font(Veyra.caption).padding(.top, 6)
        }
    }
    private func diagnosticCategory(_ category: NodeDiagnosticCategory) -> String {
        switch category {
        case .observed: "已检查"
        case .defaultNormalized: "默认值已规范化"
        case .displayMetadataIgnored: "显示元数据已忽略"
        case .unsupportedActive: "不支持的有效选项"
        case .typeInvalid: "类型无效"
        }
    }
    private func reviewStatus(_ preview: NodeImportPreview) -> String {
        switch preview.diagnosticKind {
        case .nodes: "所有候选均被拒绝或重复；尚未保存节点或订阅。"
        case .emptyResponse: "订阅响应为空，尚未导入。"
        case .emptyList: "proxies 列表为空，尚未导入。"
        case .htmlResponse: "响应是网页、登录或验证页面，不是节点订阅。"
        case .providerOnly: "配置仅包含提供商引用，不会展开或获取提供商。"
        case .unsupportedJSON: "不支持此 JSON 结构，请提供 Mihomo proxies 或节点链接。"
        case .unknown: "未识别节点列表，请检查内容或响应格式。"
        }
    }
    private func proceed() {
        guard !store.importBusy, !store.isReadOnly else { return }
        error = nil
        if reviewing {
            guard store.pendingNodeImport?.canImport == true else { return }
            if store.needsSetup && profileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { focusedInput = .profile; return }
            let resolvers = dns == "custom" ? customDNS.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty } : [dns]
            if store.needsSetup && resolvers.isEmpty { error = "请至少填写一个默认 DNS 上游。"; return }
            Task {
                guard await store.confirmNodeImport(profileName: profileName, dnsResolvers: resolvers) else { error = store.saveError ?? store.importError; return }
                pastedText = ""; subscriptionURL = ""; subscriptionName = ""; dismiss()
            }
        } else if input == "subscription" {
            guard !subscriptionUnavailable else { return }
            let draft: ValidatedSubscriptionInput
            do { draft = try SubscriptionInput.validate(name: subscriptionName, url: subscriptionURL) }
            catch let inputError as SubscriptionInputError {
                focusedInput = inputError == .urlInName || inputError == .invalidName ? .name : .address
                return
            }
            catch { self.error = "订阅输入无效，尚未发送请求。"; return }
            let redirects = allowRedirects
            let format = subscriptionFormat
            Task { _ = await store.fetchSubscription(name: draft.displayName, url: draft.urlValue().absoluteString, allowRedirects: redirects, format: format) }
        } else if input == "paste" {
            guard !pastedText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { focusedInput = .paste; return }
            store.previewNodeText(pastedText)
        }
    }
    private func focusInput() {
        guard !reviewing else { return }
        focusedInput = input == "subscription" ? .address : (input == "paste" ? .paste : nil)
    }
    private func clearInputError() { if !reviewing { error = nil; store.importError = nil; store.saveError = nil } }
    private func cancel() { pastedText = ""; subscriptionURL = ""; subscriptionName = ""; store.cancelNodeImport(); dismiss() }
    private func formatTitle(_ format: NodeImportFormat) -> String {
        switch format { case .clashYAML: "Clash 节点"; case .links: "节点链接"; case .base64Links: "编码节点列表"; case .unknown: "未识别为节点列表" }
    }
}
