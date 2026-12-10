import Darwin
import Foundation
import NetworkPolicy

/// Only an explicitly marked, separately identified debug bundle can open this workspace.
/// Normal builds never fall back from a failed QA check to the user's configuration or Keychain.
@MainActor
enum IsolatedQAWorkspace {
    static func makeStoreIfRequested() -> AppStore? {
        guard Bundle.main.object(forInfoDictionaryKey: "VeyraIsolatedQA") as? Bool == true else { return nil }
        #if DEBUG
        guard Bundle.main.bundleIdentifier?.hasPrefix("org.networkclient.qa.") == true else { failClosed() }
        let root = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("Workspace", isDirectory: true)
        guard let physical = realpath(root.path, nil) else { failClosed() }
        let physicalPath = String(cString: physical)
        free(physical)
        guard physicalPath == root.path else { failClosed() }
        let descriptor = Darwin.open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { failClosed() }
        defer { Darwin.close(descriptor) }
        var metadata = stat()
        guard fstat(descriptor, &metadata) == 0, (metadata.st_mode & S_IFMT) == S_IFDIR,
              metadata.st_uid == getuid(), (metadata.st_mode & 0o777) == 0o700 else { failClosed() }
        var configuration = AppConfiguration()
        configuration.preferences.showMenuBar = false
        configuration.preferences.listeners = freshListeners()
        let configurationURL = root.appendingPathComponent("configuration.json")
        // Restarting this test bundle may retain its own anonymous fixtures, never a real vault.
        let initial = FileManager.default.fileExists(atPath: configurationURL.path) ? nil : configuration
        return AppStore(demoMode: false,
                        configurationURL: configurationURL,
                        initialConfiguration: initial,
                        credentials: MemoryCredentialVault())
        #else
        failClosed()
        #endif
    }

    private static func freshListeners() -> EngineListenSettings {
        var descriptors: [Int32] = []
        defer { for descriptor in descriptors { Darwin.close(descriptor) } }
        var ports: [Int] = []
        for _ in 0..<4 {
            let descriptor = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard descriptor >= 0 else { failClosed() }
            descriptors.append(descriptor)
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard result == 0 else { failClosed() }
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let inspected = withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
            }
            let port = Int(UInt16(bigEndian: address.sin_port))
            guard inspected == 0, port >= 1024, !ports.contains(port) else { failClosed() }
            ports.append(port)
        }
        return EngineListenSettings(mixedPort: ports[0], mihomoDNSPort: ports[1], coreDNSPort: ports[2], controllerPort: ports[3])
    }

    private static func failClosed() -> Never {
        FileHandle.standardError.write(Data("FAIL isolated QA workspace unavailable; no user configuration was opened.\n".utf8))
        exit(2)
    }
}
