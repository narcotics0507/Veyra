import AppKit
import Foundation

enum ReleaseUpdateState {
    case idle, checking, current
    case available(ReleaseUpdater.Candidate)
    case installing(String)
    case failed(String, candidate: ReleaseUpdater.Candidate?)

    var candidate: ReleaseUpdater.Candidate? {
        switch self {
        case .available(let candidate), .failed(_, .some(let candidate)): candidate
        default: nil
        }
    }

    var busy: Bool {
        switch self { case .checking, .installing: true; default: false }
    }

    var status: String? {
        switch self {
        case .idle: nil
        case .checking: "正在检查更新…"
        case .current: "已是最新版本。"
        case .available(let candidate): "可以更新至 \(candidate.manifest.version)。"
        case .installing(let status), .failed(let status, _): status
        }
    }
}

extension AppStore {
    func checkForReleaseUpdate(using updater: ReleaseUpdater, inBackground: Bool = false) async {
        guard !isSampleWorkspace, !releaseUpdate.busy else { return }
        let previousCandidate = releaseUpdate.candidate
        releaseUpdate = .checking
        do {
            if let candidate = try await updater.check() {
                releaseUpdate = .available(candidate)
            } else {
                releaseUpdate = .current
            }
        } catch {
            if inBackground {
                releaseUpdate = .failed("暂时无法检查更新，可稍后重试。", candidate: previousCandidate)
            } else {
                releaseUpdate = .failed((error as? ReleaseUpdater.UpdateError)?.localizedDescription
                                        ?? "暂时无法检查更新，请检查网络后重试。", candidate: previousCandidate)
            }
        }
    }

    func installAvailableUpdate() async {
        guard let updater = ReleaseUpdater.configured, let candidate = releaseUpdate.candidate,
              !isSampleWorkspace, !isReadOnly, !connectionActionBusy else { return }
        let version = candidate.manifest.version
        let confirmation = NSAlert()
        confirmation.messageText = "退出 Veyra 并更新至 \(version)？"
        confirmation.informativeText = systemProxyEnabled
            ? "下载完成后会关闭 Veyra 的系统代理，退出并安装。安装完成后会重新打开 Veyra。"
            : "下载完成后 Veyra 会退出，安装完成后会重新打开。"
        confirmation.addButton(withTitle: "退出并更新")
        confirmation.addButton(withTitle: "稍后").keyEquivalent = "\u{1b}"
        guard confirmation.runModal() == .alertFirstButtonReturn else { return }
        releaseUpdate = .installing("正在下载 Veyra \(version)…")
        var handedOff = false
        do {
            let package = try await updater.download(candidate)
            defer { if !handedOff { try? FileManager.default.removeItem(at: package.deletingLastPathComponent()) } }
            guard !connectionActionBusy, !hasSystemCaptureSession, !systemProtectionNeedsUnlock else {
                releaseUpdate = .failed("请在当前连接操作完成后重试。", candidate: candidate)
                return
            }
            if systemProxyEnabled || hasManagedSession || hasPendingConnectionCleanup {
                releaseUpdate = .installing("正在停止 Veyra 连接以完成更新…")
                stopManagedRuntime()
                await runtimeTask?.value
                guard !systemProxyEnabled, !hasPendingConnectionCleanup, runtimeStatus == nil || runtimeStatus?.state == .stopped else {
                    releaseUpdate = .failed("当前连接尚未停止，请关闭连接后重试。", candidate: candidate)
                    return
                }
                managedDriver = nil
                managedCoordinator = nil
            }
            releaseUpdate = .installing("正在退出，随后由 macOS 安装更新…")
            try ReleaseUpdater.installAfterExit(package, version: version, waitingFor: ProcessInfo.processInfo.processIdentifier)
            handedOff = true
            shutdownInProgress = true
            NSApplication.shared.terminate(nil)
        } catch {
            releaseUpdate = .failed((error as? ReleaseUpdater.UpdateError)?.localizedDescription
                                    ?? "更新未完成，请检查网络后重试。", candidate: candidate)
        }
    }
}
