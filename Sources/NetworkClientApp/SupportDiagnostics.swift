import AppKit
import Foundation
import NetworkPolicy
import NetworkRuntime
import UniformTypeIdentifiers

struct SupportEvent: Encodable, Identifiable {
    enum Kind: String, Encodable {
        case wifiPermission, automationEvaluation, automationSwitch
        case proxyStarted, proxyStopped, policyUpdated, configurationFailed
        case portConflict, temporaryPort, portOwnerStopped
    }

    let id = UUID()
    let at: Date
    let kind: Kind
    let engineError: EngineRuntimeError?
    let permission: WiFiNamePermission?
    let automation: AutomationSelectionState?

    private enum CodingKeys: String, CodingKey { case at, kind, engineError, permission, automation }
}

private struct SupportReport: Encodable {
    let schemaVersion = 1
    let exportedAt = Date()
    let veyraVersion: String
    let macOSVersion: String
    let systemProxyEnabled: Bool
    let runtimeState: EngineRuntimeState?
    let verificationState: String
    let wifiPermission: WiFiNamePermission
    let wifiNameAvailable: Bool
    let automationEnabled: Bool
    let localPorts: [Int]
    let proxyProtocols: [String: Int]
    let sceneCount: Int
    let ruleCount: Int
    let automationCount: Int
    let lastSwitchPhases: [String]
    let events: [SupportEvent]
}

extension AppStore {
    func recordSupportEvent(_ kind: SupportEvent.Kind, engineError: EngineRuntimeError? = nil,
                            permission: WiFiNamePermission? = nil, automation: AutomationSelectionState? = nil) {
        supportEvents.append(SupportEvent(at: Date(), kind: kind, engineError: engineError,
                                          permission: permission, automation: automation))
        if supportEvents.count > 120 { supportEvents.removeFirst(supportEvents.count - 120) }
    }

    func supportLogData() throws -> Data {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        let safeVersion = version.range(of: #"^[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$"#, options: .regularExpression) == nil
            ? "unknown" : version
        let report = SupportReport(
            veyraVersion: safeVersion, macOSVersion: "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
            systemProxyEnabled: systemProxyEnabled, runtimeState: runtimeStatus?.state,
            verificationState: networkAccess.phase.rawValue, wifiPermission: wifiObservation.permission,
            wifiNameAvailable: wifiObservation.name != nil, automationEnabled: configuration.preferences.automationEnabled,
            localPorts: activeLocalListeners.allPorts.sorted(),
            proxyProtocols: Dictionary(grouping: configuration.proxies, by: { $0.kind.rawValue }).mapValues(\.count),
            sceneCount: configuration.profiles.count, ruleCount: configuration.profiles.reduce(0) { $0 + $1.rules.count },
            automationCount: configuration.automations.count,
            lastSwitchPhases: runtimeEvents.suffix(40).map { $0.phase.rawValue }, events: supportEvents
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(report)
    }

    func exportSupportLog() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Veyra-diagnostics.txt"
        panel.allowedContentTypes = [.plainText]
        panel.message = "导出的诊断日志可附在 GitHub Issue 中。日志不含凭据、Wi-Fi 名称、域名或连接地址。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try supportLogData().write(to: url, options: .atomic)
            notice = "已导出诊断日志"
        } catch {
            errorMessage = "无法写入诊断日志，请选择可写入的位置重试。"
        }
    }
}
