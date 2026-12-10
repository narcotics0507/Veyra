import Foundation
import NetworkPolicy
import NetworkRuntime

/// Internet evidence is deliberately separate from the engine's local readiness state.
enum NetworkAccessPhase: String {
    case inactive, preparing, localReady, verifyingProxy, verifyingRoute, retrying, verifiedLocal, failed
    case systemSetupRequired, preparingSystem, systemReadyUnverified, verifyingSystem, verifiedSystem
    case protectedDisconnected, unlockingNetwork
}

struct NetworkAccessPresentation: Equatable {
    var phase: NetworkAccessPhase = .inactive
    var profileID: UUID?
    var proxyID: UUID?
    var verifiedAt: Date?
    var message: String?
    var systemAccess = false

    var title: String {
        switch phase {
        case .inactive: "未连接"
        case .preparing: "正在准备本地入口"
        case .localReady: "本地入口已就绪"
        case .verifyingProxy: "正在验证所选代理"
        case .verifyingRoute: "正在验证本地代理链路"
        case .retrying: "正在重试代理链路检查"
        case .verifiedLocal: "代理链路已验证"
        case .failed: systemAccess ? "系统接入状态未确认" : "代理链路尚未验证"
        case .systemSetupRequired: "系统接入需要设置"
        case .preparingSystem: "正在准备系统隧道"
        case .systemReadyUnverified: "系统隧道已应用 · 尚未验证"
        case .verifyingSystem: "正在验证普通网络请求"
        case .verifiedSystem: "系统接入已验证"
        case .protectedDisconnected: "已断开管理 · 保护未解除"
        case .unlockingNetwork: "正在解除网络保护"
        }
    }

    var detail: String {
        if let message, !message.isEmpty { return message }
        switch phase {
        case .inactive: return "点击连接后才会启动本地服务和发送验证请求；不会更改系统代理。"
        case .preparing: return "正在应用当前场景；本地内核就绪不代表互联网可用。"
        case .localReady: return "本地代理和 DNS 已就绪，尚未验证互联网链路；未接管浏览器。"
        case .verifyingProxy: return "通过实际应用的默认代理请求 Google 连通性检查。"
        case .verifyingRoute: return "通过本应用的本地代理入口检查 HTTPS 响应；不会修改系统设置。"
        case .retrying: return "代理仍在运行，Veyra 会重新检查当前场景的连通性。"
        case .verifiedLocal: return "所选代理与本地入口均已通过验证。浏览器需自行使用本地代理；系统网络未被接管。"
        case .failed: return "未取得完整的互联网连通性证据；请检查节点后重新连接。"
        case .systemSetupRequired: return "需要用户明确安装配套系统服务并完成管理员授权。未建立系统接入，也不会回退到本地代理并宣称成功。"
        case .preparingSystem: return "正在验证系统服务身份并申请本应用的管理租约；不会使用旧本地代理路径冒充系统隧道。"
        case .systemReadyUnverified: return "系统服务已返回本代次隧道与保护回执，普通网络请求尚未通过验证。"
        case .verifyingSystem: return "先验证实际应用的默认代理（默认直连场景不测试代理），再验证不使用显式代理的普通请求，并核对受控隧道与保护回执。"
        case .verifiedSystem: return "当前代次的默认出口、普通请求、受控隧道和网络保护回执均已核对；直连场景不宣称代理已验证。此状态不代表所有网络环境或应用均已完成兼容性验收。"
        case .protectedDisconnected: return "本应用不再持有管理连接，但不会自动解除网络保护。需要恢复直连时，请明确选择解除保护并完成管理员授权。"
        case .unlockingNetwork: return "正在等待管理员授权后的系统服务回执；未确认完成前不会显示保护已解除。"
        }
    }

    var isVerifying: Bool { phase == .verifyingProxy || phase == .verifyingRoute || phase == .verifyingSystem }
}

struct NetworkVerificationSnapshot: Equatable {
    let token: UUID
    let configurationRevision: UInt64
    let credentialRevision: UInt64
    let appliedRevision: UUID
    let runtimeGeneration: UUID?
    let profile: NetworkProfile
    let proxies: [ProxyEndpoint]
    let listeners: EngineListenSettings
}

struct NetworkSelectionRollbackRequest {
    let previousSelection: NetworkProfile
    let expectedCandidate: AppConfiguration
    let expectedSelectionRevision: UInt64
}

/// Normalized route inputs: names, icons, tints, source labels and unrelated nodes are absent.
struct NetworkConnectionSignature: Equatable {
    var profile: NetworkProfile
    var proxies: [ProxyEndpoint]
    var listeners: EngineListenSettings
    var systemAccess: SystemAccessSettings
}

struct NetworkDefaultSelectionSignature: Equatable {
    let profileID: UUID
    let action: RouteAction
    let proxyID: UUID?
    let tcpOnly: Bool
    let groupID: UUID?
}

struct NetworkAppliedSnapshot {
    let engine: EngineSnapshot
    let profile: NetworkProfile
    let proxies: [ProxyEndpoint]
    let listeners: EngineListenSettings
    let credentials: MemoryCredentialVault?
    let credentialRevision: UInt64
}

struct NetworkSystemAppliedSnapshot: Sendable {
    let runtime: SystemCaptureSnapshot
    let profile: NetworkProfile
    let proxies: [ProxyEndpoint]
    let credentials: MemoryCredentialVault?
    let credentialRevision: UInt64
    let settings: SystemAccessSettings
}

/// Verification tests can supply controlled responses and advance the retry wait.
struct NetworkVerificationServices {
    var testProxy: @MainActor (NetworkVerificationSnapshot, ProxyEndpoint, URL) async throws -> Int
    var verifyRoute: @MainActor (Int, URL) async throws -> ProxyRouteVerification
    var waitBeforeRetry: @MainActor (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
}
