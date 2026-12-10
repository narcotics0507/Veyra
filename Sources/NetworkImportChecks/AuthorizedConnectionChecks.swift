import Darwin
import Foundation
import NetworkImport
import NetworkPolicy
import NetworkRuntime
import NetworkStorage

/// Opt-in only. The caller supplies all three paths; no discovery, Keychain access, or saves.
/// Only the production driver owns processes. A failed stop never authorizes deleting its files.
enum AuthorizedConnectionChecks {
    private enum Failure: Error, LocalizedError, Sendable {
        case arguments, input, configuration, selection, subscription, matching
        case application, ports, compilation, root, startup, health, selectedNode, localProxyEntry
        case cleanup, cancelled

        // Closed messages only: never attach an underlying error, path, reference, or node field.
        var errorDescription: String? {
            switch self {
            case .arguments:
                "AUTHORIZED connection stage=arguments refused; supply exactly the three authorized path arguments."
            case .input:
                "AUTHORIZED connection stage=input refused; require an owned, single-link regular UTF-8 file with mode 0600, at most 16 KiB, and a valid HTTPS subscription address."
            case .configuration:
                "AUTHORIZED connection stage=configuration failed; selected configuration metadata could not be loaded safely."
            case .selection:
                "AUTHORIZED connection stage=selection refused; require the exact selected profile with a proxy default and one explicitly referenced default node; DIRECT is never changed to proxy."
            case .subscription:
                "AUTHORIZED connection stage=subscription failed; private response and underlying error were suppressed."
            case .matching:
                "AUTHORIZED connection stage=matching refused; every active endpoint requires one unambiguous subscription match with identical connection options and complete credentials."
            case .application:
                "AUTHORIZED connection stage=application refused; require the explicitly selected bundle's regular, bundled engine executables."
            case .ports:
                "AUTHORIZED connection stage=ports failed; exclusive loopback ports could not be reserved and released; no existing process was changed."
            case .compilation:
                "AUTHORIZED connection stage=compilation refused; original profile, references, options, rules, or DNS could not be compiled safely; diagnostics were suppressed."
            case .root:
                "AUTHORIZED connection stage=root failed; a new canonical private runtime directory could not be established."
            case .startup:
                "AUTHORIZED connection stage=startup failed; private engine diagnostics were suppressed."
            case .health:
                "AUTHORIZED connection stage=health failed; private engine diagnostics were suppressed."
            case .selectedNode:
                "AUTHORIZED connection stage=selectedNode failed; subscription-version node verification was not completed."
            case .localProxyEntry:
                "AUTHORIZED connection stage=localProxyEntry failed; HTTP 204 through the local mixed proxy was not verified."
            case .cleanup:
                "AUTHORIZED connection stage=cleanup unconfirmed; remaining private runtime files were not recursively removed and no cleanup success is claimed."
            case .cancelled:
                "AUTHORIZED connection stage=cancelled; owned-runtime cleanup was joined before returning."
            }
        }
    }

    private struct Arguments {
        let subscriptionFile: String
        let configurationFile: String
        let application: String
    }

    private struct PreparedCheck: Sendable {
        let profile: NetworkProfile
        let selectedID: UUID
        let proxies: [ProxyEndpoint]
        let credentials: MemoryCredentials
        let listeners: EngineListenSettings
        let compiled: CompiledConfiguration
        let locations: EngineLocations
    }

    /// Deliberately keyed by fresh reference and role, never a fallback password or a vault adapter.
    private actor MemoryCredentials: EngineCredentialProvider {
        private var values: [String: String]
        init(values: [String: String]) { self.values = values }
        func password(for reference: String) async throws -> String? { values[reference] }
        func clear() { values.removeAll(keepingCapacity: false) }
    }

    static func safeFailureDiagnostic(_ error: any Error) -> String {
        (error as? Failure)?.errorDescription ?? "AUTHORIZED connection failed; private diagnostics suppressed."
    }

    static func runIfRequested() async throws -> Bool {
        let args = Array(CommandLine.arguments.dropFirst())
        let flags: Set<String> = ["--authorized-connect-file", "--authorized-configuration-file", "--authorized-app"]
        guard args.contains(where: { flags.contains($0) }) else { return false }
        guard args.count == 6 else { throw Failure.arguments }
        var paths: [String: String] = [:]
        for index in stride(from: 0, to: args.count, by: 2) {
            let flag = args[index], path = args[index + 1]
            guard flags.contains(flag), paths[flag] == nil, safeAbsolutePath(path) else { throw Failure.arguments }
            paths[flag] = path
        }
        guard paths.count == flags.count,
              let subscriptionFile = paths["--authorized-connect-file"],
              let configurationFile = paths["--authorized-configuration-file"],
              let application = paths["--authorized-app"] else { throw Failure.arguments }

        let prepared = try await prepare(Arguments(subscriptionFile: subscriptionFile,
                                                   configurationFile: configurationFile,
                                                   application: application))
        let root: OwnedRoot
        do {
            try Task.checkCancellation()
            root = try OwnedRoot.create()
        } catch {
            await prepared.credentials.clear()
            throw Task.isCancelled ? Failure.cancelled : Failure.root
        }
        defer { root.closeDescriptors() }
        let driver = ManagedEngineDriver(locations: prepared.locations, runtimeRoot: root.url,
                                         credentialProvider: prepared.credentials, listeners: prepared.listeners)
        var stage = Failure.startup
        var failure: Failure?
        do {
            try Task.checkCancellation()
            // Recheck after releasing reservation sockets. The host also performs its own preflight.
            stage = .ports
            try EngineProbe.preflight(listeners: prepared.listeners)
            stage = .startup
            try await driver.apply(profile: prepared.profile, proxies: prepared.proxies, configuration: prepared.compiled)
            stage = .health
            try await driver.healthCheck()
            let status = await driver.status()
            guard status.state == .running, status.profileID == prepared.profile.id,
                  status.generationID != nil, status.listeners == prepared.listeners else { throw Failure.health }
            try Task.checkCancellation()

            // The only external control target is explicit and fixed. This controller probe tests
            // the selected node independently, not a claim about which exit an original rule uses.
            let target = URL(string: "https://www.google.com/generate_204")!
            stage = .selectedNode
            _ = try await driver.testProxy(id: prepared.selectedID, url: target)
            try Task.checkCancellation()
            stage = .localProxyEntry
            _ = try await ProxyRouteVerifier.verify(port: prepared.listeners.mixedPort, url: target)
            try Task.checkCancellation()
            stage = .health
            try await driver.healthCheck()
        } catch {
            failure = Task.isCancelled ? .cancelled : stage
        }

        // Unstructured detached cleanup does not inherit cancellation. Always await its complete
        // stop/status/files transition, on success, failure, and cancellation alike.
        let cleaned = await stopAndClean(driver: driver, root: root, credentials: prepared.credentials)
        guard cleaned else { throw Failure.cleanup }
        if Task.isCancelled { throw Failure.cancelled }
        if let failure { throw failure }

        print("订阅版本的当前所选节点；未读取或验证本地覆盖密码。")
        print("selectedNode=verified")
        print("localProxyEntry=HTTP204")
        print("systemNetworkChanged=false")
        print("节点独立探测与本地代理入口路由分别验证；原规则和 DNS 保持不变，包括有意的 DIRECT 路由；不表示所有策略都使用所选出口，也不表示已接管系统或浏览器流量。")
        return true
    }

    private static func prepare(_ arguments: Arguments) async throws -> PreparedCheck {
        var stage = Failure.input
        do {
            try Task.checkCancellation()
            let address = try readSubscriptionAddress(arguments.subscriptionFile)
            let input = try SubscriptionInput.validate(name: "Authorized connection", url: address)

            stage = .configuration
            // load() is metadata-only, bounded and no-follow; never use ConfigurationRepository
            // or any credential-store API here. Migration, if required, remains in memory.
            guard let configuration = try ConfigurationStore(url: URL(fileURLWithPath: arguments.configurationFile)).load() else {
                throw Failure.configuration
            }
            stage = .selection
            guard let profileID = configuration.selectedProfileID else { throw Failure.selection }
            let profiles = configuration.profiles.filter { $0.id == profileID }
            guard profiles.count == 1 else { throw Failure.selection }
            let profile = profiles[0]
            guard profile.id == configuration.selectedProfileID, profile.defaultAction == .proxy,
                  let selectedID = profile.defaultProxyID,
                  configuration.proxies.filter({ $0.id == selectedID }).count == 1 else { throw Failure.selection }
            var activeIDs = Set(profile.rules.filter { $0.enabled && $0.action == .proxy }.compactMap(\.proxyID))
            activeIDs.insert(selectedID)
            guard activeIDs.isSubset(of: Set(configuration.proxies.map(\.id))) else { throw Failure.selection }
            try Task.checkCancellation()

            stage = .subscription
            let fetched = try await SubscriptionFetcher.fetch(url: input.urlValue(), format: .mihomo)
            let preview = try NodeImporter.preview(text: fetched.body)
            try Task.checkCancellation()
            stage = .matching
            // Import preview de-duplicates identities before returning nodes. Refuse duplicates
            // altogether rather than choosing the first of potentially different fresh passwords.
            guard preview.canImport, preview.duplicateCount == 0 else { throw Failure.matching }
            var reservedReferences = Set(configuration.proxies.flatMap(\.secretReferences))
                .union(configuration.subscriptions.compactMap(\.urlReference))
            var secrets: [String: String] = [:]
            var proxies = configuration.proxies
            var preservedAnonymous = 0
            for index in proxies.indices where activeIDs.contains(proxies[index].id) {
                try Task.checkCancellation()
                let current = proxies[index]
                // Independent anonymous rule exits need no vault data. Keep them exactly as the
                // user's policy declares; the selected default must still match the subscription.
                if current.id != selectedID, [.socks5, .http, .https].contains(current.kind),
                   current.username.isEmpty, current.secretReferences.isEmpty {
                    preservedAnonymous += 1
                    continue
                }
                let matches = preview.nodes.filter { node in
                    if let identity = current.sourceIdentity { return node.identityKey == identity }
                    return node.proxy.kind == current.kind && node.proxy.host == current.host &&
                        node.proxy.port == current.port && node.proxy.name == current.name
                }
                guard matches.count == 1 else {
                    let anonymous = [.socks5, .http, .https].contains(current.kind) && current.username.isEmpty && current.secretReferences.isEmpty
                    print("AUTHORIZED matching: candidates=\(matches.count) selected=\(current.id == selectedID) protocol=\(current.kind.rawValue) anonymous=\(anonymous) identityPresent=\(current.sourceIdentity != nil)")
                    throw Failure.matching
                }
                let imported = matches[0]
                // Identity alone is insufficient: local edits must not cause testing a different
                // host, authentication username, or ANY option (including TLS/obfs/IP-family).
                guard imported.proxy.kind == current.kind, imported.proxy.host == current.host,
                      imported.proxy.port == current.port, imported.proxy.name == current.name,
                      imported.proxy.username == current.username,
                      imported.proxy.options == current.options else {
                    print("AUTHORIZED matching: selected=\(current.id == selectedID) kindEqual=\(imported.proxy.kind == current.kind) hostEqual=\(imported.proxy.host == current.host) portEqual=\(imported.proxy.port == current.port) nameEqual=\(imported.proxy.name == current.name) usernameEqual=\(imported.proxy.username == current.username) optionsEqual=\(imported.proxy.options == current.options)")
                    throw Failure.matching
                }
                proxies[index].credentialReference = try freshReference(for: imported.credentialValue(),
                                                                         reserved: &reservedReferences, secrets: &secrets)
                proxies[index].obfsPasswordReference = try freshReference(for: imported.obfsCredentialValue(),
                                                                           reserved: &reservedReferences, secrets: &secrets)
                let updated = proxies[index]
                if [.socks5, .http, .https].contains(updated.kind) {
                    guard updated.username.isEmpty == (updated.credentialReference == nil) else { throw Failure.matching }
                } else {
                    guard updated.credentialReference != nil else { throw Failure.matching }
                }
                guard (updated.options?.hysteria2Obfs == nil) == (updated.obfsPasswordReference == nil) else {
                    throw Failure.matching
                }
            }
            print("AUTHORIZED retainedAnonymousRuleExits=\(preservedAnonymous); original rule targets unchanged")
            let active = proxies.filter { activeIDs.contains($0.id) }
            guard active.count == activeIDs.count,
                  Set(active.flatMap(\.secretReferences)) == Set(secrets.keys) else { throw Failure.matching }

            stage = .application
            let locations = try bundledLocations(arguments.application)
            stage = .ports
            let listeners = try reserveListeners()
            stage = .compilation
            guard !PolicyValidator.validate(profile: profile, proxies: proxies).contains(where: { $0.severity == .error }) else {
                throw Failure.compilation
            }
            // Keep the actual profile, all inventory IDs, rule order/actions and DNS untouched.
            // Warnings/previews/compiler errors may contain private fields and are never printed.
            let compiled = try ConfigurationCompiler.compile(profile: profile, proxies: proxies, listeners: listeners)
            try Task.checkCancellation()
            return PreparedCheck(profile: profile, selectedID: selectedID, proxies: proxies,
                                 credentials: MemoryCredentials(values: secrets), listeners: listeners,
                                 compiled: compiled, locations: locations)
        } catch {
            throw Task.isCancelled ? Failure.cancelled : stage
        }
    }

    private static func freshReference(for secret: String?, reserved: inout Set<String>, secrets: inout [String: String]) throws -> String? {
        guard let secret else { return nil }
        guard !secret.isEmpty, secret.utf8.count <= 4_096 else { throw Failure.matching }
        let reference = "authorized-volatile-" + UUID().uuidString.lowercased()
        guard reserved.insert(reference).inserted else { throw Failure.matching }
        secrets[reference] = secret
        return reference
    }

    private static func readSubscriptionAddress(_ path: String) throws -> String {
        let maximum = 16_384
        let descriptor = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { throw Failure.input }
        defer { Darwin.close(descriptor) }
        func info() throws -> stat {
            var value = stat()
            guard fstat(descriptor, &value) == 0, value.st_mode & S_IFMT == S_IFREG,
                  value.st_uid == getuid(), value.st_nlink == 1,
                  value.st_mode & 0o7777 == 0o600,
                  value.st_size > 0, value.st_size <= maximum else { throw Failure.input }
            return value
        }
        let before = try info()
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while true {
            let count = buffer.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress, $0.count) }
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw Failure.input }
            if count == 0 { break }
            guard data.count <= maximum - count else { throw Failure.input }
            data.append(contentsOf: buffer.prefix(count))
        }
        let after = try info()
        guard before.st_size == after.st_size, data.count == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
              before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec,
              let result = String(data: data, encoding: .utf8) else { throw Failure.input }
        return result
    }

    private static func bundledLocations(_ path: String) throws -> EngineLocations {
        let application = URL(fileURLWithPath: path, isDirectory: true)
        let helpers = application.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let directory = try openDirectory(helpers.path)
        defer { Darwin.close(directory) }
        for name in ["NetworkEngineHost", "mihomo", "coredns"] {
            let descriptor = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard descriptor >= 0 else { throw Failure.application }
            defer { Darwin.close(descriptor) }
            var info = stat()
            guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_nlink == 1, info.st_uid == getuid() || info.st_uid == 0,
                  info.st_mode & 0o111 != 0, info.st_mode & 0o022 == 0 else { throw Failure.application }
        }
        // No discover(), installation, downloads, source/build fallback, or extra processes.
        // The production host enforces its pinned Mihomo/CoreDNS versions before activation.
        return EngineLocations(hostURL: helpers.appendingPathComponent("NetworkEngineHost"),
                               mihomoURL: helpers.appendingPathComponent("mihomo"),
                               coreDNSURL: helpers.appendingPathComponent("coredns"))
    }

    private static func reserveListeners() throws -> EngineListenSettings {
        var descriptors: [Int32] = []
        defer { descriptors.forEach { _ = Darwin.close($0) } }
        var ports: [Int] = []
        for _ in 0..<4 {
            try Task.checkCancellation()
            let tcp = socket(AF_INET, SOCK_STREAM, 0)
            guard tcp >= 0 else { throw Failure.ports }
            descriptors.append(tcp)
            guard fcntl(tcp, F_SETFD, FD_CLOEXEC) == 0 else { throw Failure.ports }
            var address = loopbackAddress(port: 0)
            guard bindLoopback(tcp, address: &address) == 0 else { throw Failure.ports }
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let result = withUnsafeMutablePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(tcp, $0, &length) }
            }
            let port = Int(UInt16(bigEndian: address.sin_port))
            guard result == 0, length == MemoryLayout<sockaddr_in>.size,
                  (1024...65535).contains(port), !ports.contains(port), Darwin.listen(tcp, 1) == 0 else { throw Failure.ports }
            // Hold every TCP reservation until all four ports have been chosen. Check UDP too,
            // with no reuse options; any collision fails rather than touching another listener.
            let udp = socket(AF_INET, SOCK_DGRAM, 0)
            guard udp >= 0 else { throw Failure.ports }
            descriptors.append(udp)
            guard fcntl(udp, F_SETFD, FD_CLOEXEC) == 0 else { throw Failure.ports }
            var udpAddress = loopbackAddress(port: port)
            guard bindLoopback(udp, address: &udpAddress) == 0 else { throw Failure.ports }
            ports.append(port)
        }
        var closed = true
        while let descriptor = descriptors.popLast() {
            if Darwin.close(descriptor) != 0 { closed = false }
        }
        guard closed else { throw Failure.ports }
        let listeners = EngineListenSettings(mixedPort: ports[0], mihomoDNSPort: ports[1],
                                             coreDNSPort: ports[2], controllerPort: ports[3])
        try listeners.validate()
        return listeners
    }

    private static func loopbackAddress(port: Int) -> sockaddr_in {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        return address
    }

    private static func bindLoopback(_ descriptor: Int32, address: inout sockaddr_in) -> Int32 {
        withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }

    private static func stopAndClean(driver: ManagedEngineDriver, root: OwnedRoot, credentials: MemoryCredentials) async -> Bool {
        await Task.detached {
            var confirmed = false
            do {
                try await driver.stop()
                // stop() must first receive the host's successful stopped acknowledgement.
                // A host loss, cleanup refusal or unknown state cannot authorize root removal.
                let status = await driver.status()
                guard status.state == .stopped, status.profileID == nil, status.generationID == nil,
                      status.mihomoPID == nil, status.coreDNSPID == nil else { throw Failure.cleanup }
                try root.removeIfEmpty()
                confirmed = true
            } catch {
                // Retain any remaining private generation without inspecting its secret files.
            }
            await credentials.clear()
            return confirmed
        }.value
    }

    private static func safeAbsolutePath(_ path: String) -> Bool {
        path.hasPrefix("/") && !path.utf8.contains(0) &&
            !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
    }

    /// Traverse directories without following even ancestor symlinks. No directory is chmod'd.
    private static func openDirectory(_ path: String) throws -> Int32 {
        guard safeAbsolutePath(path) else { throw Failure.root }
        var current = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard current >= 0 else { throw Failure.root }
        do {
            for component in path.split(separator: "/") {
                let next = openat(current, String(component), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard next >= 0 else { throw Failure.root }
                Darwin.close(current)
                current = next
            }
            return current
        } catch {
            Darwin.close(current)
            throw Failure.root
        }
    }

    private struct OwnedRoot: Sendable {
        let url: URL
        private let parent: Int32
        private let descriptor: Int32
        private let name: String
        private let device: dev_t
        private let inode: ino_t

        static func create() throws -> OwnedRoot {
            // POSIX realpath, not URL.standardizedFileURL/resolvingSymlinksInPath: preserve the
            // canonical /private/var spelling required by the production no-follow path walker.
            let temporary = try canonicalPath(FileManager.default.temporaryDirectory.path)
            let parent = try openDirectory(temporary)
            var keepParent = false
            defer { if !keepParent { Darwin.close(parent) } }
            let name = "authorized-connection-" + UUID().uuidString.lowercased()
            guard mkdirat(parent, name, mode_t(0o700)) == 0 else { throw Failure.root }
            var keepDirectory = false
            defer { if !keepDirectory { _ = unlinkat(parent, name, AT_REMOVEDIR) } }
            let descriptor = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard descriptor >= 0 else { throw Failure.root }
            var keepDescriptor = false
            defer { if !keepDescriptor { Darwin.close(descriptor) } }
            guard fchmod(descriptor, mode_t(0o700)) == 0 else { throw Failure.root }
            var info = stat()
            guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
                  info.st_uid == getuid(), info.st_mode & 0o7777 == 0o700 else { throw Failure.root }
            let path = (temporary == "/" ? "" : temporary) + "/" + name
            guard try canonicalPath(path) == path else { throw Failure.root }
            let result = OwnedRoot(url: URL(fileURLWithPath: path, isDirectory: true), parent: parent,
                                   descriptor: descriptor, name: name, device: info.st_dev, inode: info.st_ino)
            keepParent = true; keepDirectory = true; keepDescriptor = true
            return result
        }

        func closeDescriptors() {
            Darwin.close(descriptor)
            Darwin.close(parent)
        }

        func removeIfEmpty() throws {
            var pinned = stat(), entry = stat()
            guard fstat(descriptor, &pinned) == 0,
                  fstatat(parent, name, &entry, AT_SYMLINK_NOFOLLOW) == 0,
                  pinned.st_dev == device, pinned.st_ino == inode,
                  entry.st_dev == device, entry.st_ino == inode,
                  entry.st_mode & S_IFMT == S_IFDIR, entry.st_uid == getuid(),
                  entry.st_mode & 0o7777 == 0o700 else { throw Failure.cleanup }
            let duplicate = dup(descriptor)
            guard duplicate >= 0 else { throw Failure.cleanup }
            guard let stream = fdopendir(duplicate) else {
                Darwin.close(duplicate)
                throw Failure.cleanup
            }
            defer { closedir(stream) }
            // At most '.', '..', then EOF or one unexpected entry. Never open/read runtime
            // YAML, FIFOs, links, logs, or other residual entries; any remainder refuses removal.
            while true {
                errno = 0
                guard let item = readdir(stream) else {
                    guard errno == 0 else { throw Failure.cleanup }
                    break
                }
                let entryName = withUnsafePointer(to: &item.pointee.d_name) { pointer in
                    pointer.withMemoryRebound(to: CChar.self, capacity: Int(NAME_MAX) + 1) { String(cString: $0) }
                }
                guard entryName == "." || entryName == ".." else { throw Failure.cleanup }
            }
            // Never removeItem(recursive): rmdir independently refuses a late/nonempty entry.
            // Only a confirmed stopped driver AND already absent generations reach this point.
            guard unlinkat(parent, name, AT_REMOVEDIR) == 0 else { throw Failure.cleanup }
        }

        private static func canonicalPath(_ path: String) throws -> String {
            guard let resolved = realpath(path, nil) else { throw Failure.root }
            defer { free(resolved) }
            return String(cString: resolved)
        }
    }
}
