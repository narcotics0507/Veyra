import Darwin
import Foundation
import NetworkPolicy
import NetworkRuntime

/// An explicit, local-only native application-quit fixture. Success is emitted only after
/// AppDelegate has awaited the real stop acknowledgement; EOF cleanup alone cannot pass.
@MainActor
enum NativeQuitChecks {
    private static var strongStore: AppStore?
    private static var prepared: PreparedCheck?

    static func prepare() async throws -> AppStore {
        guard strongStore == nil, prepared == nil else { throw Failure("fixture already prepared") }
        let project = try canonical(URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent())
        let build = try canonical(project.appendingPathComponent(".build", isDirectory: true))
        guard build.path == project.path + "/.build" else { throw Failure("development build root escapes the project") }
        let locations = try EngineLocations.discover(developmentBuildRoot: build)
        let buildFD = try openOwnedDirectory(build, privateOnly: false)
        defer { Darwin.close(buildFD) }
        let name = "NativeQuitChecks-" + UUID().uuidString
        guard mkdirat(buildFD, name, mode_t(0o700)) == 0 else { throw Failure("create private quit fixture root") }
        let root = build.appendingPathComponent(name, isDirectory: true)
        let identity = try directoryIdentity(root)
        let runtime = root.appendingPathComponent("Runtime", isDirectory: true)
        var driver: ManagedEngineDriver?
        do {
            let selection = try reserveListeners()
            let listeners = selection.0
            var reservations = selection.1
            defer { reservations.forEach { Darwin.close($0) } }
            var preferences = ProductPreferences()
            preferences.listeners = listeners
            preferences.connectionMonitoringEnabled = false
            preferences.automationEnabled = false
            preferences.showMenuBar = false
            // No upstream DNS, proxy, subscription, or rule is present. CoreDNS serves only
            // the generation-local TXT nonce and terminal REFUSED for other names.
            let profile = NetworkProfile(name: "Native quit local-only fixture", defaultAction: .direct)
            let configuration = AppConfiguration(profiles: [profile], selectedProfileID: profile.id, preferences: preferences)
            let store = AppStore(demoMode: false, configurationURL: root.appendingPathComponent("configuration.json"), initialConfiguration: configuration, credentials: MemoryCredentialVault())
            let managed = ManagedEngineDriver(locations: locations, runtimeRoot: runtime,
                                              credentialProvider: AppKeychainCredentials(vault: store.credentialVault), listeners: listeners)
            let coordinator = SwitchCoordinator(driver: managed, operationTimeout: .seconds(12))
            driver = managed
            strongStore = store
            store.managedDriver = managed
            store.managedCoordinator = coordinator
            store.enginesAvailable = true
            // Reservation descriptors never cross an engine launch. The runtime then performs
            // its own fail-closed preflight; a port race cannot authorize touching another PID.
            reservations.forEach { Darwin.close($0) }
            reservations.removeAll() // Never close an FD again after an engine could reuse it.
            let switched = await coordinator.switchProfile(to: profile, proxies: [], authorization: .manual)
            guard switched.success else { throw Failure("manual local runtime startup did not commit") }
            let status = await managed.status()
            guard status.state == .running, status.profileID == profile.id,
                  let generation = status.generationID, let mihomo = status.mihomoPID,
                  let coreDNS = status.coreDNSPID, mihomo != coreDNS else {
                throw Failure("running owned engine PIDs were not reported")
            }
            let generationRoot = runtime.appendingPathComponent(generation.uuidString.lowercased(), isDirectory: true)
            let mihomoIdentity = try processIdentity(mihomo, executable: locations.mihomoURL,
                                                    arguments: ["-d", generationRoot.path, "-f", generationRoot.appendingPathComponent("mihomo.yaml").path])
            let coreIdentity = try processIdentity(coreDNS, executable: locations.coreDNSURL,
                                                  arguments: ["-conf", generationRoot.appendingPathComponent("Corefile").path])
            guard mihomoIdentity.parent == coreIdentity.parent, mihomoIdentity.parent > 1 else {
                throw Failure("engine parents do not identify the same owned host")
            }
            let hostIdentity = try processIdentity(mihomoIdentity.parent, executable: locations.hostURL,
                                                  arguments: ["--runtime-root", runtime.path, "--mihomo", locations.mihomoURL.path, "--coredns", locations.coreDNSURL.path])
            guard hostIdentity.parent == getpid() else { throw Failure("engine host is not this application's child") }
            let marker = generation.uuidString.lowercased()
            let canaryName = "ready-" + marker + ".networkclient.invalid."
            let canaryValue = "networkclient-" + marker
            let direct = try await EngineProbe.queryTXT(name: canaryName, port: listeners.coreDNSPort)
            let forwarded = try await EngineProbe.queryTXT(name: canaryName, port: listeners.mihomoDNSPort)
            guard direct == canaryValue, forwarded == canaryValue else { throw Failure("local generation nonce was not confirmed") }
            try verifyLocalFiles(generationRoot)
            guard !FileManager.default.fileExists(atPath: store.configurationStore.url.path),
                  store.configuration.proxies.isEmpty, store.configuration.subscriptions.isEmpty,
                  store.configuration.profiles[0].dnsPolicies.isEmpty,
                  !store.servicesStarted, store.runtimeTask == nil, store.runtimeMonitor == nil else {
                throw Failure("quit fixture unexpectedly started background services or persisted configuration")
            }
            store.runtimeEvents = switched.events
            store.runtimeStatus = status
            store.appliedProfile = profile
            store.appliedProxies = []
            store.appliedListeners = listeners
            store.networkAccess = NetworkAccessPresentation(phase: .localReady, profileID: profile.id,
                                                             message: "本地直连退出验证夹具；没有代理或外部验证请求。")
            prepared = PreparedCheck(build: build, root: root, rootIdentity: identity, runtime: runtime,
                                     generation: generation, processes: [mihomoIdentity, coreIdentity, hostIdentity])
            FileHandle.standardError.write(Data("PREPARED native quit runtime: local nonce verified; owned host=\(hostIdentity.pid) mihomo=\(mihomoIdentity.pid) coredns=\(coreIdentity.pid) root=\(root.path)\n".utf8))
            return store
        } catch {
            // Only the actual driver's own Process objects may be stopped. Never discover or
            // signal processes by name, and never remove files if stop is unconfirmed.
            if let driver {
                do { try await driver.stop() }
                catch { throw Failure("prepare failed and owned runtime cleanup was not confirmed") }
                guard await driver.status().state == .stopped else { throw Failure("prepare cleanup is not stopped") }
            }
            try removeEmptyRoot(build: build, root: root, expected: identity, runtime: runtime)
            strongStore = nil
            throw error
        }
    }

    static func verify(_ store: AppStore) throws {
        guard let record = prepared, strongStore === store else { throw Failure("no matching prepared quit fixture") }
        guard let status = store.runtimeStatus, status.state == .stopped,
              status.mihomoPID == nil, status.coreDNSPID == nil,
              status.profileID == nil, status.generationID == nil else {
            throw Failure("native quit did not publish confirmed stopped status")
        }
        guard status.recentEvents.contains("Engines stopped; private generations removed.") else {
            throw Failure("explicit host stop acknowledgement missing; EOF is not a passing quit")
        }
        guard store.appliedProfile == nil, store.appliedProxies.isEmpty, store.appliedListeners == nil,
              !store.runtimeOperation else { throw Failure("application retained an applied runtime snapshot") }
        guard store.networkAccess.phase == .inactive, store.networkAccess.verifiedAt == nil,
              store.networkVerificationTask == nil, store.networkVerificationTasks.isEmpty,
              !store.hasPendingConnectionCleanup else { throw Failure("native quit retained connection evidence or pending verification cleanup") }
        // stop acknowledgement confirms engine exit. Allow the now-closed private host stdin
        // a short bounded interval to finish its own exit, without sending it any signal.
        let deadline = ContinuousClock.now + .seconds(2)
        while record.processes.contains(where: { processExists($0.pid) }), ContinuousClock.now < deadline {
            usleep(10_000)
        }
        for identity in record.processes {
            guard !processExists(identity.pid) else { throw Failure("a verified-owned engine or host PID still exists") }
        }
        let runtimeFD = try openOwnedDirectory(record.runtime, privateOnly: true)
        Darwin.close(runtimeFD)
        guard try FileManager.default.contentsOfDirectory(atPath: record.runtime.path).isEmpty else {
            throw Failure("sensitive generation files remain after native quit cleanup")
        }
        guard !FileManager.default.fileExists(atPath: store.configurationStore.url.path) else {
            throw Failure("native quit fixture unexpectedly wrote configuration")
        }
        try removeEmptyRoot(build: record.build, root: record.root, expected: record.rootIdentity, runtime: record.runtime)
        prepared = nil
        strongStore = nil
        print("PASS native quit: explicit stop acknowledged, owned engine PIDs exited, sensitive generations removed")
    }

    private struct Failure: LocalizedError {
        let label: String
        init(_ label: String) { self.label = label }
        var errorDescription: String? { "Native quit check failed: " + label }
    }

    private struct DirectoryIdentity: Equatable {
        let device: dev_t
        let inode: ino_t
    }

    private struct ProcessIdentity {
        let pid: Int32
        let parent: Int32
        let seconds: Int64
        let microseconds: Int64
    }

    private struct PreparedCheck {
        let build: URL
        let root: URL
        let rootIdentity: DirectoryIdentity
        let runtime: URL
        let generation: UUID
        let processes: [ProcessIdentity]
    }

    private static func canonical(_ url: URL) throws -> URL {
        guard let physical = realpath(url.path, nil) else { throw Failure("canonical project/build path unavailable") }
        defer { free(physical) }
        return URL(fileURLWithPath: String(cString: physical), isDirectory: true)
    }

    private static func openOwnedDirectory(_ url: URL, privateOnly: Bool) throws -> Int32 {
        let parts = url.pathComponents
        guard url.isFileURL, parts.first == "/", !parts.contains("."), !parts.contains("..") else { throw Failure("unsafe fixture directory") }
        var fd = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Failure("open filesystem root") }
        do {
            for name in parts.dropFirst() {
                let next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard next >= 0 else { throw Failure("fixture path contains a link or inaccessible component") }
                Darwin.close(fd)
                fd = next
            }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_uid == getuid(),
                  !privateOnly || info.st_mode & 0o077 == 0 else { throw Failure("fixture directory ownership or permissions invalid") }
            return fd
        } catch {
            Darwin.close(fd)
            throw error
        }
    }

    private static func directoryIdentity(_ url: URL) throws -> DirectoryIdentity {
        let fd = try openOwnedDirectory(url, privateOnly: true)
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw Failure("stat private fixture root") }
        return DirectoryIdentity(device: info.st_dev, inode: info.st_ino)
    }

    private static func removeEmptyRoot(build: URL, root: URL, expected: DirectoryIdentity, runtime: URL) throws {
        guard root.deletingLastPathComponent().path == build.path,
              root.lastPathComponent.hasPrefix("NativeQuitChecks-"),
              runtime.path == root.path + "/Runtime", try directoryIdentity(root) == expected else {
            throw Failure("refused to remove an unowned fixture root")
        }
        let rootFD = try openOwnedDirectory(root, privateOnly: true)
        defer { Darwin.close(rootFD) }
        var runtimeInfo = stat()
        if fstatat(rootFD, "Runtime", &runtimeInfo, AT_SYMLINK_NOFOLLOW) == 0 {
            guard runtimeInfo.st_mode & S_IFMT == S_IFDIR, runtimeInfo.st_uid == getuid(),
                  runtimeInfo.st_mode & 0o077 == 0,
                  unlinkat(rootFD, "Runtime", AT_REMOVEDIR) == 0 else {
                throw Failure("runtime directory is unsafe or contains remaining generation files")
            }
        } else if errno != ENOENT { throw Failure("cannot inspect owned runtime directory") }
        let buildFD = try openOwnedDirectory(build, privateOnly: false)
        defer { Darwin.close(buildFD) }
        var current = stat()
        guard fstatat(buildFD, root.lastPathComponent, &current, AT_SYMLINK_NOFOLLOW) == 0,
              current.st_dev == expected.device, current.st_ino == expected.inode,
              unlinkat(buildFD, root.lastPathComponent, AT_REMOVEDIR) == 0 else {
            throw Failure("fixture root changed or is not empty")
        }
    }

    private static func processExists(_ pid: Int32) -> Bool {
        guard pid > 1 else { return true }
        if Darwin.kill(pid, 0) == 0 { return true }
        return errno != ESRCH
    }

    private static func processIdentity(_ pid: Int32, executable: URL, arguments: [String]) throws -> ProcessIdentity {
        guard pid > 1, processExists(pid) else { throw Failure("owned process is not alive") }
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var length = MemoryLayout<kinfo_proc>.size
        guard sysctl(&mib, u_int(mib.count), &info, &length, nil, 0) == 0,
              length == MemoryLayout<kinfo_proc>.size, info.kp_eproc.e_ucred.cr_uid == getuid() else {
            throw Failure("cannot confirm reported process owner")
        }
        var argsMIB: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&argsMIB, u_int(argsMIB.count), nil, &size, nil, 0) == 0,
              (5...262_144).contains(size) else { throw Failure("cannot inspect reported process arguments") }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctl(&argsMIB, u_int(argsMIB.count), &bytes, &size, nil, 0) == 0 else { throw Failure("cannot read reported process arguments") }
        let data = Data(bytes.prefix(size))
        let argc = data.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        let strings = data.dropFirst(4).split(separator: 0, omittingEmptySubsequences: true)
        guard argc == arguments.count + 1, strings.count >= Int(argc) + 1 else { throw Failure("owned argument frame mismatch") }
        let image = String(decoding: strings[0], as: UTF8.self)
        let actual = strings[2..<(Int(argc) + 1)].map { String(decoding: $0, as: UTF8.self) }
        guard image == executable.path, actual == arguments else { throw Failure("reported PID executable/private-root arguments do not match") }
        let birth = info.kp_proc.p_un.__p_starttime
        return ProcessIdentity(pid: pid, parent: info.kp_eproc.e_ppid, seconds: Int64(birth.tv_sec), microseconds: Int64(birth.tv_usec))
    }

    private static func verifyLocalFiles(_ directory: URL) throws {
        let fd = try openOwnedDirectory(directory, privateOnly: true)
        defer { Darwin.close(fd) }
        func text(_ name: String) throws -> String {
            let file = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            guard file >= 0 else { throw Failure("local generation file missing") }
            defer { Darwin.close(file) }
            var info = stat()
            guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_uid == getuid(), info.st_mode & 0o077 == 0, info.st_nlink == 1,
                  info.st_size > 0, info.st_size < 65_536 else { throw Failure("local generation file is unsafe") }
            var bytes = [UInt8](repeating: 0, count: Int(info.st_size))
            let count = bytes.withUnsafeMutableBytes { Darwin.read(file, $0.baseAddress, $0.count) }
            guard count == bytes.count else { throw Failure("short read of local generation file") }
            return String(decoding: bytes, as: UTF8.self)
        }
        let corefile = try text("Corefile")
        let mihomo = try text("mihomo.yaml")
        guard corefile.contains("rcode REFUSED"), !corefile.contains("    forward "),
              corefile.contains("ready-"), corefile.contains("networkclient.invalid."),
              mihomo.contains("proxies: []"), mihomo.contains("bind-address: \"127.0.0.1\""),
              mihomo.contains("external-controller: \"\""), mihomo.contains("MATCH,DIRECT") else {
            throw Failure("runtime generation is not the empty direct/local-nonce fixture")
        }
    }

    private static func reserveListeners() throws -> (EngineListenSettings, [Int32]) {
        var held: [Int32] = []
        var ports: [Int] = []
        do {
            for _ in 0..<3 {
                var selected: Int?
                for _ in 0..<32 {
                    let tcp = Darwin.socket(AF_INET, SOCK_STREAM, 0)
                    guard tcp >= 0 else { throw Failure("reserve local TCP port") }
                    _ = fcntl(tcp, F_SETFD, FD_CLOEXEC)
                    var address = sockaddr_in()
                    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    address.sin_family = sa_family_t(AF_INET)
                    address.sin_addr.s_addr = inet_addr("127.0.0.1")
                    let bound = withUnsafePointer(to: &address) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(tcp, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
                    }
                    var size = socklen_t(MemoryLayout<sockaddr_in>.size)
                    let inspected = withUnsafeMutablePointer(to: &address) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(tcp, $0, &size) }
                    }
                    let port = Int(UInt16(bigEndian: address.sin_port))
                    guard bound == 0, inspected == 0, port >= 1024, !ports.contains(port) else { Darwin.close(tcp); continue }
                    let udp = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
                    guard udp >= 0 else { Darwin.close(tcp); throw Failure("reserve local UDP port") }
                    _ = fcntl(udp, F_SETFD, FD_CLOEXEC)
                    let udpBound = withUnsafePointer(to: &address) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(udp, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
                    }
                    guard udpBound == 0 else { Darwin.close(tcp); Darwin.close(udp); continue }
                    held += [tcp, udp]
                    ports.append(port)
                    selected = port
                    break
                }
                guard selected != nil else { throw Failure("reserve three distinct local TCP/UDP ports") }
            }
            return (EngineListenSettings(mixedPort: ports[0], mihomoDNSPort: ports[1], coreDNSPort: ports[2]), held)
        } catch {
            held.forEach { Darwin.close($0) }
            throw error
        }
    }
}
