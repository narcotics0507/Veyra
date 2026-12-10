import Darwin
import Foundation
import NetworkPolicy
import Security

@MainActor
final class ApplicationTrafficBridge {
    enum State: Equatable {
        case idle, waiting, active, unavailable(String)

        var text: String? {
            switch self {
            case .idle: nil
            case .waiting: "应用全流量正在启动。首次使用请在系统设置中允许 ProxyBridge 的网络扩展。"
            case .active: "应用全流量已启动"
            case .unavailable(let message): message
            }
        }
    }

    private static var embeddedURL: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/ProxyBridge.app", isDirectory: true)
    }
    private static let standaloneURL = URL(fileURLWithPath: "/Applications/ProxyBridge.app", isDirectory: true)
    private var process: Process?
    private var ownership: FileHandle?
    private var output: FileHandle?
    private var directory: URL?
    private var operation: UUID?
    private var buffer = ""

    static func rules(in profile: NetworkProfile) -> [RoutingRule] {
        profile.rules.filter { $0.enabled && $0.captureAllAppTraffic == true }
            .enumerated().sorted {
                $0.element.priority == $1.element.priority ? $0.offset < $1.offset
                    : $0.element.priority < $1.element.priority
            }.map(\.element)
    }

    static func configuration(for rules: [RoutingRule], ports: [UUID: Int]) throws -> Data {
        var configs: [[String: Any]] = [], definitions: [[String: Any]] = []
        var loaded = Set<UUID>()
        for rule in rules {
            guard let proxy = rule.proxyID, let port = ports[proxy], let path = rule.match.applicationBundlePath,
                  !rule.match.value.isEmpty,
                  !path.contains(where: { ";,*?".contains($0) }) else {
                throw WorkspaceOperationError("无法为「\(rule.name)」生成应用全流量规则。")
            }
            let id = proxy.uuidString.lowercased()
            if loaded.insert(proxy).inserted {
                configs.append(["id": id, "name": "Veyra", "host": "127.0.0.1", "port": port,
                                "type": "socks5", "sendDomain": true])
            }
            definitions.append(["localId": rule.id.uuidString, "name": rule.name, "enabled": true,
                                "processNames": "\(rule.match.value);\(path)/Contents/*",
                                "targetHosts": "*", "targetPorts": "*", "protocol": "BOTH", "action": id,
                                "includeLocalhost": false])
        }
        return try JSONSerialization.data(withJSONObject: ["name": "Veyra", "proxyConfigs": configs,
                                                            "proxyRules": definitions, "dnsEnabled": false])
    }

    func start(profile: NetworkProfile, listeners: EngineListenSettings, onState: @escaping @MainActor (State) -> Void) throws {
        guard process == nil else { throw WorkspaceOperationError("ProxyBridge 正在处理上一次连接。") }
        let rules = Self.rules(in: profile)
        guard !rules.isEmpty else { onState(.idle); return }
        let executable = try Self.verifiedExecutable()
        let data = try Self.configuration(for: rules, ports: listeners.applicationPorts ?? [:])
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("VeyraBridge-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let path = directory.appendingPathComponent("profile.pbprofile")
        let input = Pipe(), log = Pipe()
        let process = Process()
        let operation = UUID()
        var launched = false
        defer { if !launched { try? FileManager.default.removeItem(at: directory) } }
        guard FileManager.default.createFile(atPath: path.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw WorkspaceOperationError("无法保存本地应用代理配置。")
        }
        // The watcher closes the official CLI normally on app exit or crash.
        // Arguments arrive separately, without interpolation into shell code.
        let supervisor = """
        exec 3<&0
        "$1" --cli --profile - --verbose 1 < "$2" &
        bridge=$!
        ( IFS= read -r unused; kill -TERM "$bridge" 2>/dev/null ) <&3 &
        watcher=$!
        wait "$bridge"
        result=$?
        kill "$watcher" 2>/dev/null
        wait "$watcher" 2>/dev/null
        exit "$result"
        """
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", supervisor, "veyra-proxybridge", executable.path, path.path]
        process.standardInput = input
        process.standardOutput = log
        process.standardError = log
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETFD, FD_CLOEXEC)
        _ = fcntl(log.fileHandleForReading.fileDescriptor, F_SETFD, FD_CLOEXEC)
        log.fileHandleForReading.readabilityHandler = { [weak self] reader in
            let data = reader.availableData
            if data.isEmpty { reader.readabilityHandler = nil; return }
            Task { @MainActor in
                guard let self, self.operation == operation else { return }
                self.buffer += String(decoding: data, as: UTF8.self)
                if self.buffer.contains("\(rules.count) rules applied"),
                   self.buffer.contains("Redirecting traffic.") {
                    onState(.active)
                    try? FileManager.default.removeItem(at: path)
                }
                self.buffer = String(self.buffer.suffix(4096))
            }
        }
        process.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                guard let self, self.operation == operation else { return }
                self.clear()
                onState(.unavailable("应用全流量组件已退出，请检查系统设置中的 ProxyBridge 网络扩展后重试。"))
            }
        }
        try process.run()
        self.process = process
        self.operation = operation
        self.directory = directory
        ownership = input.fileHandleForWriting
        output = log.fileHandleForReading
        launched = true
        onState(.waiting)
    }

    func stop() async {
        guard let process else { return }
        operation = nil
        try? ownership?.close()
        // The vendor CLI bounds its extension shutdown after receiving SIGTERM.
        await Task.detached { process.waitUntilExit() }.value
        clear()
    }

    private func clear() {
        try? ownership?.close()
        output?.readabilityHandler = nil
        if let directory { try? FileManager.default.removeItem(at: directory) }
        process = nil
        ownership = nil
        output = nil
        directory = nil
        operation = nil
        buffer = ""
    }

    static func verifiedExecutable() throws -> URL {
        let applicationURL = FileManager.default.fileExists(atPath: embeddedURL.path) ? embeddedURL : standaloneURL
        var code: SecStaticCode?, requirement: SecRequirement?
        let rule = #"identifier "com.interceptsuite.ProxyBridge" and anchor apple generic and certificate leaf[subject.OU] = "L4HJT32Z59""#
        guard SecStaticCodeCreateWithPath(applicationURL as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess else {
            throw WorkspaceOperationError("应用全流量组件校验未通过，请重新安装完整的 Veyra。普通系统代理仍可使用。")
        }
        return applicationURL.appendingPathComponent("Contents/MacOS/ProxyBridge")
    }
}
