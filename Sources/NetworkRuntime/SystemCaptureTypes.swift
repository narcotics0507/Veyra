import Foundation
import NetworkPolicy
import NetworkSystemAccess

/// This state is never synthesized from ManagedEngineDriver's local engine health.
public enum SystemCapturePhase: String, Equatable, Sendable {
    case setupRequired, idle, acquiringLease, applyingPolicy, readyUnverified, verifying
    case verified, protectedDisconnected, unlocking, failed
}

public struct SystemCaptureStatus: Equatable, Sendable {
    public var phase: SystemCapturePhase
    public var serviceInstanceID: UUID?
    public var leaseID: UUID?
    public var generationID: UUID?
    public var profileID: UUID?
    public var protectionArmed: Bool
    public var dataPlaneAvailable: Bool
    public var verifiedAt: Date?
    public var admissionRefusal: SystemAccessError?

    public init(phase: SystemCapturePhase = .setupRequired, serviceInstanceID: UUID? = nil,
                leaseID: UUID? = nil, generationID: UUID? = nil, profileID: UUID? = nil,
                protectionArmed: Bool = false, dataPlaneAvailable: Bool = false, verifiedAt: Date? = nil,
                admissionRefusal: SystemAccessError? = nil) {
        self.admissionRefusal = admissionRefusal
        self.phase = phase; self.serviceInstanceID = serviceInstanceID; self.leaseID = leaseID
        self.generationID = generationID; self.profileID = profileID; self.protectionArmed = protectionArmed
        self.dataPlaneAvailable = dataPlaneAvailable; self.verifiedAt = verifiedAt
    }

    public var admissionMessage: String? {
        switch admissionRefusal {
        case .proxyListenerUnavailable: "本地代理或 DNS 端口尚未释放。请完全退出 ClashParty 或其他占用端口的程序，稍等后重试。"
        case .physicalPFActiveStates: "当前 PF 中已有活跃连接。再次点击连接可明确授权重新建立这些连接一次。"
        case .physicalPFForeignPolicy: "检测到其他软件的 PF 规则，尚不能安全叠加全局网络锁；未覆盖现有防火墙。"
        case .physicalPFUnsafeSkip: "物理网卡当前绕过 PF 过滤；无法保证网络锁有效，未接管。"
        case .physicalPFUnexpectedOwnership: "检测到未完成或不属于当前运行的系统状态；请先恢复后再连接。"
        case .physicalPFUnverified: "系统网络兼容性尚未确认；未启动隧道或修改现有规则。"
        case .physicalTrialNotGranted: "恢复监护未确认本次受限试运行；未启动系统接管。"
        default: nil
        }
    }

    public var hasLease: Bool { leaseID != nil }
    public var hasActiveCapture: Bool { hasLease && dataPlaneAvailable && phase != .protectedDisconnected }
}

public enum SystemCaptureError: String, Error, LocalizedError, Sendable {
    case setupRequired, serverRejected, unsupportedService, leaseLost, invalidReceipt, busy
    case verificationFailed, cleanupUnconfirmed, administratorAuthorizationRequired

    public var errorDescription: String? {
        switch self {
        case .setupRequired: "系统接入尚未安装或完成管理员设置。"
        case .serverRejected: "系统服务身份验证失败，未发送配置或凭据。"
        case .unsupportedService: "系统服务尚不支持此接入操作；不会回退为本地代理并宣称成功。"
        case .leaseLost: "系统接入管理租约已失效；网络保护状态需重新确认。"
        case .invalidReceipt: "未取得匹配当前代次的系统隧道与保护回执。"
        case .busy: "正在执行其他系统接入操作。"
        case .verificationFailed: "系统服务已应用，但普通网络请求尚未验证；不会显示系统已连接。"
        case .cleanupUnconfirmed: "系统接入断开状态未确认；网络保护不会被自动解除。"
        case .administratorAuthorizationRequired: "解除网络保护需要用户明确操作并通过管理员授权。"
        }
    }
}

/// A production implementation must authenticate the kernel root peer AND its pinned code hash
/// before it transmits a request. The injectable interface is also used by private memory fixtures.
public protocol SystemCaptureConnection: Sendable {
    func exchange(_ request: SystemAccessRequest) async throws -> SystemAccessResponse
    func close() async
}

public struct SystemCaptureSnapshot: Equatable, Sendable {
    public let serviceInstanceID: UUID
    public let leaseID: UUID
    public let generationID: UUID
    public let profileID: UUID

    public init(serviceInstanceID: UUID, leaseID: UUID, generationID: UUID, profileID: UUID) {
        self.serviceInstanceID = serviceInstanceID; self.leaseID = leaseID
        self.generationID = generationID; self.profileID = profileID
    }
}

/// Evidence from an ordinary OS-routed request with every explicit/user proxy source disabled.
/// It proves Internet response only; a root-owned TUN/protection receipt is independently required.
public struct SystemOrdinaryTrafficVerification: Equatable, Sendable {
    public let latencyMilliseconds: Int
    public let verifiedAt: Date
    public init(latencyMilliseconds: Int, verifiedAt: Date) {
        self.latencyMilliseconds = latencyMilliseconds; self.verifiedAt = verifiedAt
    }
}
