import Foundation
import Darwin
import Security
import NetworkSystemAccess

/// A real accepted AF_UNIX connection to an owned, same-binary child. This does not install or execute a root service.
/// Run an ad-hoc-signed copy of this checks executable from a fresh internal private directory.
enum PeerIdentitySocketChecks {
    private enum Failure: Error { case check(String) }
    static func run() throws -> Int {
        var template = Array("/private/tmp/veyra-system-access-checks.XXXXXX".utf8CString)
        guard let created = mkdtemp(&template) else { throw Failure.check("private fixture directory") }
        let directory = String(cString: created)
        defer { try? FileManager.default.removeItem(atPath: directory) }
        try validateDirectory(directory)
        let path = directory + "/peer.sock"
        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { throw Failure.check("Unix listener") }
        defer { Darwin.close(listener) }
        try configure(listener)
        var address = try socketAddress(path)
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0, chmod(path, 0o600) == 0, listen(listener, 1) == 0 else { throw Failure.check("private Unix bind") }
        let hash = try ownCodeHash()
        // Preserve this new checks binary's signature byte-for-byte; never sign or launch an older artifact.
        // The CHILD always executes from an owned internal 0700 directory, even when SwiftPM built on Forge.
        let helperURL = URL(fileURLWithPath: directory).appendingPathComponent("peer-fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL, to: helperURL)
        guard chmod(helperURL.path, 0o700) == 0 else { throw Failure.check("private fixture executable") }
        let process = Process()
        process.executableURL = helperURL
        process.arguments = ["--peer-identity-fixture", path]
        process.environment = ["PATH": "/usr/bin:/bin", "LANG": "C"]
        let ended = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in ended.signal() }
        try process.run()
        var childJoined = false
        defer {
            if !childJoined {
                if process.isRunning { process.terminate() }
                _ = ended.wait(timeout: .now() + 2)
            }
        }
        try wait(listener, events: Int16(POLLIN), milliseconds: 3_000)
        let accepted = accept(listener, nil, nil)
        guard accepted >= 0 else { throw Failure.check("accept owned child") }
        defer { Darwin.close(accepted) }
        try configure(accepted)
        let registration = try SystemClientRegistration(uid: getuid(), codeHashes: [hash])
        let peer = try DarwinSocketPeerAuthenticator(registration: registration).authenticate(connectedSocket: accepted)
        guard peer.uid == getuid(), peer.pid == process.processIdentifier, peer.pidVersion != 0, peer.auditSessionID != 0, peer.codeHash == hash else {
            throw Failure.check("kernel + code identity positive match")
        }
        let wrongUID = try SystemClientRegistration(uid: getuid() == 501 ? 502 : 501, codeHashes: [hash])
        do {
            _ = try DarwinSocketPeerAuthenticator(registration: wrongUID).authenticate(connectedSocket: accepted)
            throw Failure.check("wrong UID accepted")
        } catch SystemAccessError.peerRejected { }
        var wrongHash = hash; wrongHash[wrongHash.startIndex] ^= 0x80
        let wrongCode = try SystemClientRegistration(uid: getuid(), codeHashes: [wrongHash])
        do {
            _ = try DarwinSocketPeerAuthenticator(registration: wrongCode).authenticate(connectedSocket: accepted)
            throw Failure.check("wrong full CDHash accepted")
        } catch SystemAccessError.signatureRejected { }
        do {
            _ = try DarwinSocketServiceAuthenticator(expectedCodeHashes: [hash]).authenticate(connectedSocket: accepted)
            throw Failure.check("unprivileged client accepted as root service")
        } catch SystemAccessError.peerRejected { }
        // Tell only our own fixed-protocol child to finish, then join within a fixed deadline.
        var completion: UInt8 = 0x41
        guard Darwin.send(accepted, &completion, 1, MSG_DONTWAIT) == 1 else { throw Failure.check("fixture completion") }
        guard ended.wait(timeout: .now() + 3) == .success else { throw Failure.check("bounded child join") }
        childJoined = true
        guard process.terminationStatus == 0 else { throw Failure.check("fixture child failure") }
        print("Live AF_UNIX authentication: exact registered CDHash accepted; wrong UID and wrong full CDHash rejected.")
        return 5
    }

    /// Fixed fixture only: no arbitrary command, payload, process launch, or network interface operation.
    static func runFixture(socketPath path: String) throws {
        let url = URL(fileURLWithPath: path)
        guard url.lastPathComponent == "peer.sock", path.hasPrefix("/private/tmp/veyra-system-access-checks.") else { throw Failure.check("fixture location") }
        try validateDirectory(url.deletingLastPathComponent().path)
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw Failure.check("fixture Unix socket") }
        defer { Darwin.close(descriptor) }
        try configure(descriptor)
        var address = try socketAddress(path)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard connected == 0 || errno == EINPROGRESS else { throw Failure.check("fixture connect") }
        if connected != 0 {
            try wait(descriptor, events: Int16(POLLOUT), milliseconds: 1_000)
            var error: Int32 = 0; var size = socklen_t(MemoryLayout.size(ofValue: error))
            guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else { throw Failure.check("fixture connection status") }
        }
        try wait(descriptor, events: Int16(POLLIN), milliseconds: 10_000)
        var completion: UInt8 = 0
        guard recv(descriptor, &completion, 1, MSG_DONTWAIT) == 1, completion == 0x41 else { throw Failure.check("fixture protocol") }
    }
    private static func ownCodeHash() throws -> Data {
        var code: SecCode?; var staticCode: SecStaticCode?; var information: CFDictionary?
        guard SecCodeCopySelf(SecCSFlags(rawValue: 0), &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let object = information as? [String: Any], let hash = object[kSecCodeInfoUnique as String] as? Data, hash.count == 20 else {
            throw Failure.check("checks binary needs its own exact ad-hoc signature")
        }
        return hash
    }
    private static func validateDirectory(_ path: String) throws {
        var information = stat()
        guard lstat(path, &information) == 0, information.st_mode & S_IFMT == S_IFDIR,
              information.st_uid == getuid(), information.st_mode & 0o7777 == 0o700 else { throw Failure.check("private owned fixture directory") }
    }
    private static func configure(_ descriptor: Int32) throws {
        var noSignal: Int32 = 1
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout.size(ofValue: noSignal))) == 0 else {
            throw Failure.check("fixture descriptor flags")
        }
    }
    private static func socketAddress(_ path: String) throws -> sockaddr_un {
        var result = sockaddr_un(); result.sun_family = sa_family_t(AF_UNIX); result.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(path.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: result.sun_path) else { throw Failure.check("bounded Unix socket path") }
        withUnsafeMutableBytes(of: &result.sun_path) { target in bytes.withUnsafeBytes { target.copyMemory(from: $0) } }
        return result
    }
    private static func wait(_ descriptor: Int32, events: Int16, milliseconds: Int32) throws {
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(milliseconds) * 1_000_000
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw Failure.check("fixture deadline") }
            var item = pollfd(fd: descriptor, events: events, revents: 0)
            let result = poll(&item, 1, Int32((deadline - now + 999_999) / 1_000_000))
            if result < 0, errno == EINTR { continue }
            guard result > 0, item.revents & events != 0 else { throw Failure.check("fixture poll") }
            return
        }
    }
}
