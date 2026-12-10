import Foundation
import Darwin
import Security
import OpenDirectory
import NetworkSystemAccess
import CSystemTun

struct EngineIdentity: Codable, Sendable {
    let schemaVersion: Int
    let labID: String
    let name: String
    let uid: UInt32
    let gid: UInt32
    let userGUID: UUID
    let groupGUID: UUID
    var completed: Bool

    static func load() throws -> Self {
        try GuestAuthority.require()
        let directory = try RootFiles.openDirectory(ServicePaths.base); defer { close(directory) }
        let identity: Self = try StrictJSON.decode(RootFiles.read(directory, "engine-identity.json", maximum: 4096))
        guard identity.schemaVersion == 1, identity.labID == "VeyraLab-34qbp4i8",
              identity.name == "_veyra_engine", (200...499).contains(identity.uid), identity.uid == identity.gid,
              identity.completed, veyratun_validate_identity(identity.uid, identity.gid) == 0,
              let user = getpwnam(identity.name), user.pointee.pw_uid == identity.uid,
              let group = getgrnam(identity.name), group.pointee.gr_gid == identity.gid else { throw ServiceFailure.installRequired }
        let node = try ODNode(session: ODSession.default(), name: "/Local/Default")
        let userRecord = try node.record(withRecordType: kODRecordTypeUsers, name: identity.name, attributes: [kODAttributeTypeGUID])
        let groupRecord = try node.record(withRecordType: kODRecordTypeGroups, name: identity.name, attributes: [kODAttributeTypeGUID])
        let userGUIDs = try userRecord.values(forAttribute: kODAttributeTypeGUID) as? [String]
        let groupGUIDs = try groupRecord.values(forAttribute: kODAttributeTypeGUID) as? [String]
        guard userGUIDs?.count == 1, groupGUIDs?.count == 1,
              userGUIDs?.first.flatMap(UUID.init(uuidString:)) == identity.userGUID,
              groupGUIDs?.first.flatMap(UUID.init(uuidString:)) == identity.groupGUID else { throw ServiceFailure.installRequired }
        return identity
    }
    static func provision() throws -> Self {
        try GuestAuthority.require()
        let directory = try RootFiles.openDirectory(ServicePaths.base); defer { close(directory) }
        if try RootFiles.readOptional(directory, "engine-identity.json", maximum: 4096) != nil { return try load() }
        guard getpwnam("_veyra_engine") == nil, getgrnam("_veyra_engine") == nil,
              let available = (UInt32(200)...499).first(where: { getpwuid($0) == nil && getgrgid($0) == nil }) else { throw ServiceFailure.invalidInput }
        var identity = Self(schemaVersion: 1, labID: "VeyraLab-34qbp4i8", name: "_veyra_engine", uid: available, gid: available, userGUID: UUID(), groupGUID: UUID(), completed: false)
        // An interrupted account creation is NOT automatically adopted, overwritten or deleted.
        try RootFiles.writeNew(JSONEncoder().encode(identity), directory: directory, name: "engine-identity.json")
        let group = "/Groups/_veyra_engine", user = "/Users/_veyra_engine", id = String(available)
        let commands: [[String]] = [
            ["-create", group], ["-create", group, "GeneratedUID", identity.groupGUID.uuidString],
            ["-create", group, "PrimaryGroupID", id], ["-create", group, "Password", "*"],
            ["-create", user], ["-create", user, "GeneratedUID", identity.userGUID.uuidString], ["-create", user, "UniqueID", id], ["-create", user, "PrimaryGroupID", id],
            ["-create", user, "NFSHomeDirectory", "/var/empty"], ["-create", user, "UserShell", "/usr/bin/false"],
            ["-create", user, "Password", "*"], ["-create", user, "IsHidden", "1"],
            ["-create", user, "RealName", "Veyra isolated network engine"]
        ]
        for command in commands { try GuestInstaller.fixedTool(.directoryService(command)) }
        guard veyratun_validate_identity(available, available) == 0 else { throw ServiceFailure.installRequired }
        identity.completed = true
        try RootFiles.replace(identity, directory: directory, name: "engine-identity.json")
        return try load()
    }
}

enum GuestInstaller {
    enum Tool {
        case directoryService([String])
        case bootstrap
        case bootstrapPhysicalWatchdog
        case bootoutPhysicalWatchdog
        case bootout
    }
    /// No shell and no generic executable/argument forwarding. Output is discarded: dscl/launchd
    /// diagnostics can expose filesystem/account state and are not a proof of successful recovery.
    static func fixedTool(_ tool: Tool) throws {
        try GuestAuthority.require()
        let process = Process()
        switch tool {
        case .directoryService(let arguments):
            guard arguments.count >= 2, arguments.count <= 4, arguments[0] == "-create",
                  ["/Users/_veyra_engine", "/Groups/_veyra_engine"].contains(arguments[1]) else { throw ServiceFailure.invalidInput }
            process.executableURL = URL(fileURLWithPath: "/usr/bin/dscl")
            process.arguments = ["/Local/Default"] + arguments
        case .bootstrap:
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = ["bootstrap", "system", ServicePaths.launchPlist]
        case .bootstrapPhysicalWatchdog:
            guard try !GuestAuthority.isVirtualMac() else { throw ServiceFailure.invalidInput }
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = ["bootstrap", "system", PhysicalHostTrial.jobPlistPath]
        case .bootoutPhysicalWatchdog:
            guard try !GuestAuthority.isVirtualMac(), try !PhysicalHostTrial.hasPendingRecovery() else { throw ServiceFailure.recoveryRequired }
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = ["bootout", "system/" + PhysicalHostTrial.jobLabel]
        case .bootout:
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = ["bootout", "system/" + ServicePaths.label]
        }
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"]
        let null = FileHandle(forUpdatingAtPath: "/dev/null")
        process.standardInput = null; process.standardOutput = null; process.standardError = null
        try process.run()
        let deadline = DispatchTime.now().uptimeNanoseconds + 15_000_000_000
        while process.isRunning, DispatchTime.now().uptimeNanoseconds < deadline { usleep(10_000) }
        if process.isRunning {
            try GuestAuthority.require(); process.terminate()
            throw ServiceFailure.ioFailure
        }
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else { throw ServiceFailure.ioFailure }
    }

    /// Administrator puts binaries AND hashes in a fixed root:wheel staging directory first.
    /// No root read of user-selected paths. Ownership-disabled Forge can never be an install source.
    static func install(ownerUID: UInt32, exactCDHash: Data) async throws {
        try GuestAuthority.require()
        let physical = try !GuestAuthority.isVirtualMac()
        if physical { _ = try InstalledManifest.verifyPhysicalStaging() }
        else { try InstalledManifest.verifyStagedSelf() }
        guard ownerUID >= 500, let user = getpwuid(ownerUID), user.pointee.pw_uid == ownerUID,
              exactCDHash.count == 20 || exactCDHash.count == 32 else { throw ServiceFailure.invalidInput }
        let staged = try RootFiles.openDirectory(ServicePaths.lab + "/staged"); defer { close(staged) }
        let manifest: InstalledManifest = try StrictJSON.decode(RootFiles.read(staged, "installed-manifest.json", maximum: 4096))
        try manifest.validate()
        let dnsProvenance = try GeneratedSystemDNSApproval.validate(
            RootFiles.read(staged, GeneratedSystemDNSApproval.provenanceName, maximum: 4096),
            manifestBinarySHA256: manifest.sha256["coredns"])
        // Fully validate every source before creating installed state. Raw CoreDNS can NEVER be a fallback.
        var artifacts: [String: Data] = [:]
        for name in InstalledManifest.binaries {
            let bytes = try RootFiles.read(staged, name, maximum: 256 * 1024 * 1024, mode: 0o755)
            guard InstalledManifest.digest(bytes) == manifest.sha256[name] else { throw ServiceFailure.digestMismatch }
            artifacts[name] = bytes
        }
        try RootFiles.createDirectory(ServicePaths.base, mode: 0o755)
        try RootFiles.createDirectory(ServicePaths.store)
        try GuestAuthority.require()
        let machineStore = try RootOwnedSystemStore(rootURL: URL(fileURLWithPath: ServicePaths.store))
        let coordinator = try SystemLeaseCoordinator(store: machineStore)
        try await coordinator.requireIdleForUninstall() // Installation/registration cannot race armed ownership.
        defer { withExtendedLifetime(coordinator) {}; withExtendedLifetime(machineStore) {} }
        try RootFiles.createDirectory(ServicePaths.runtime)
        try RootFiles.createDirectory(ServicePaths.base + "/homes", mode: 0o711)
        try RootFiles.createDirectory(ServicePaths.base + "/ipc", mode: 0o711)
        try RootFiles.createDirectory(ServicePaths.install, mode: 0o755)
        let installed = try RootFiles.openDirectory(ServicePaths.install); defer { close(installed) }
        for name in InstalledManifest.binaries {
            try writeNewOrVerify(artifacts[name]!, directory: installed, name: name, mode: 0o755)
        }
        try writeNewOrVerify(encoded(manifest), directory: installed, name: "installed-manifest.json")
        try writeNewOrVerify(encoded(dnsProvenance), directory: installed,
                             name: GeneratedSystemDNSApproval.provenanceName)
        let systemTools = try RootFiles.openDirectory("/sbin"); defer { close(systemTools) }
        var pfInfo = stat()
        guard fstatat(systemTools, "pfctl", &pfInfo, AT_SYMLINK_NOFOLLOW) == 0 else { throw ServiceFailure.unsafeFilesystem }
        let pfMode = mode_t(pfInfo.st_mode & 0o7777)
        // The sealed macOS system copy can be read/execute-only (0555).
        guard pfMode == 0o555 || pfMode == 0o755 else { throw ServiceFailure.unsafeFilesystem }
        let pfctl = try RootFiles.read(systemTools, "pfctl", maximum: 64 * 1024 * 1024, mode: pfMode)
        let integrity: [String: Any] = ["schemaVersion": 1, "backendSHA256": manifest.sha256["VeyraPFBackend"]!,
                                        "pfctlSHA256": InstalledManifest.digest(pfctl)]
        let lab = try RootFiles.openDirectory(ServicePaths.lab); defer { close(lab) }
        try writeNewOrVerify(JSONSerialization.data(withJSONObject: integrity, options: [.sortedKeys]),
                             directory: lab, name: "backend-integrity.json")
        try writeNewOrVerify(Data(), directory: lab, name: "pf-shim.lock")
        let store = try RootFiles.openDirectory(ServicePaths.store); defer { close(store) }
        let registration = try SystemClientRegistration(uid: ownerUID, codeHashes: [exactCDHash])
        if let previous = try RootFiles.readOptional(store, "registered-client.json", maximum: 4096) {
            let old: SystemClientRegistration = try StrictJSON.decode(previous)
            guard old.uid == ownerUID, old.codeHashes.count == 1 else { throw ServiceFailure.invalidInput }
            if old != registration {
                // Explicit root install argument rotates ONLY the exact hash for the same single machine owner,
                // after idle proof under the machine flock. A connecting client can never enroll itself.
                try RootFiles.replace(registration, directory: store, name: "registered-client.json")
            }
        } else { try RootFiles.writeNew(encoded(registration), directory: store, name: "registered-client.json") }
        let identity = try EngineIdentity.provision()
        try createControllerDirectory(identity: identity)
        try registerAdministratorRight(SystemAdministratorAuthorization.unlockRight,
                                       description: "Explicitly unlock Veyra network protection")
        if physical {
            try registerAdministratorRight(SystemAdministratorAuthorization.reconnectRight,
                                           description: "Allow Veyra to reconnect existing network connections once")
        }
        let launchDirectory = try RootFiles.openDirectory("/Library/LaunchDaemons"); defer { close(launchDirectory) }
        let plist: [String: Any] = [
            "Label": ServicePaths.label, "ProgramArguments": [ServicePaths.daemon, "serve"],
            "UserName": "root", "GroupName": "wheel", "RunAtLoad": true,
            "KeepAlive": ["SuccessfulExit": false], "ThrottleInterval": 10,
            "Umask": 63, "ProcessType": "Background", "ExitTimeOut": 20
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try writeNewOrVerify(data, directory: launchDirectory, name: "org.networkclient.system.plist", mode: 0o644)
        if physical {
            try writeNewOrVerify(PhysicalHostTrial.jobPlistData(), directory: launchDirectory,
                                 name: PhysicalHostTrial.jobLabel + ".plist", mode: 0o644)
        }
        // Installation is deliberately separate from capture bootstrap. Never start engines here.
    }

    private static func encoded<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]; return try encoder.encode(value)
    }
    private static func writeNewOrVerify(_ data: Data, directory: Int32, name: String, mode: mode_t = 0o600) throws {
        try GuestAuthority.require()
        if let old = try RootFiles.readOptional(directory, name, maximum: max(4096, data.count), mode: mode) {
            guard old == data else { throw ServiceFailure.digestMismatch }; return
        }
        try RootFiles.writeNew(data, directory: directory, name: name, mode: mode)
    }

    private static func registerAdministratorRight(_ name: String, description: String) throws {
        try GuestAuthority.require()
        let rule: [String: Any] = ["class": "user", "group": "admin", "authenticate-user": true,
                                   "shared": false, "timeout": 60, "version": 1]
        var existing: CFDictionary?
        let status = name.withCString { AuthorizationRightGet($0, &existing) }
        if status == errAuthorizationSuccess {
            guard let existing = existing as? [String: Any], existing["class"] as? String == "user",
                  existing["group"] as? String == "admin", (existing["authenticate-user"] as? NSNumber)?.boolValue == true,
                  (existing["shared"] as? NSNumber)?.boolValue == false,
                  (existing["timeout"] as? NSNumber)?.intValue == 60 else { throw ServiceFailure.invalidInput }
            return // Never overwrite a different/foreign authorization policy.
        }
        guard status == errAuthorizationDenied else { throw ServiceFailure.ioFailure }
        var authorization: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &authorization) == errAuthorizationSuccess, let authorization else { throw ServiceFailure.ioFailure }
        defer { AuthorizationFree(authorization, []) }
        try GuestAuthority.require()
        let created = name.withCString {
            AuthorizationRightSet(authorization, $0, rule as CFDictionary,
                description as CFString, nil, nil)
        }
        guard created == errAuthorizationSuccess else { throw ServiceFailure.ioFailure }
    }

    static func createControllerDirectory(identity: EngineIdentity) throws {
        try GuestAuthority.require()
        let parent = try RootFiles.openDirectory(ServicePaths.base); defer { close(parent) }
        let created = mkdirat(parent, "control", 0o700) == 0
        guard created || errno == EEXIST else { throw ServiceFailure.unsafeFilesystem }
        let fd = openat(parent, "control", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw ServiceFailure.unsafeFilesystem }; defer { close(fd) }
        if !created {
            var info = stat(), fs = statfs()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == 0,
                  info.st_gid == identity.gid, info.st_mode & 0o7777 == 0o730,
                  fstatfs(fd, &fs) == 0, fs.f_flags & UInt32(MNT_LOCAL) != 0,
                  fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) == 0 else { throw ServiceFailure.unsafeFilesystem }
            try RootFiles.noACL(fd); return
        }
        try RootFiles.directory(fd, mode: 0o700, gid: 0)
        try GuestAuthority.require()
        guard fchown(fd, 0, identity.gid) == 0, fchmod(fd, 0o730) == 0, fsync(parent) == 0 else { throw ServiceFailure.ioFailure }
        try RootFiles.noACL(fd)
    }

    /// Refuse removal until offline recovery has positively proved a stopped, restored, explicitly
    /// unlocked state. Account, receipts, config and marker are intentionally retained as evidence.
    static func uninstall() async throws {
        try GuestAuthority.require()
        try await GuestRecovery.requireUninstallable()
        let directory = try RootFiles.openDirectory(ServicePaths.install); defer { close(directory) }
        _ = try InstalledManifest.verify()
        let launch = try RootFiles.openDirectory("/Library/LaunchDaemons"); defer { close(launch) }
        _ = try RootFiles.read(launch, "org.networkclient.system.plist", maximum: 32_768, mode: 0o644)
        if try !GuestAuthority.isVirtualMac() {
            guard try !PhysicalHostTrial.hasPendingRecovery(),
                  try RootFiles.read(launch, PhysicalHostTrial.jobLabel + ".plist", maximum: 32_768, mode: 0o644) == PhysicalHostTrial.jobPlistData()
            else { throw ServiceFailure.recoveryRequired }
            try fixedTool(.bootoutPhysicalWatchdog)
            guard unlinkat(launch, PhysicalHostTrial.jobLabel + ".plist", 0) == 0 else { throw ServiceFailure.ioFailure }
        }
        try GuestAuthority.require()
        guard unlinkat(launch, "org.networkclient.system.plist", 0) == 0, fsync(launch) == 0 else { throw ServiceFailure.ioFailure }
        for name in InstalledManifest.binaries + ["installed-manifest.json", GeneratedSystemDNSApproval.provenanceName] {
            try GuestAuthority.require()
            guard unlinkat(directory, name, 0) == 0 else { throw ServiceFailure.ioFailure }
        }
        guard fsync(directory) == 0 else { throw ServiceFailure.ioFailure }
    }
}
