import Foundation
import Darwin
import Security

/// Must come from root-owned installation state, never a field offered by the connecting client.
/// Ad-hoc development signatures have no stable TeamID: an administrator registers the exact running CDHash.
public struct SystemClientRegistration: Codable, Equatable, Sendable {
    public let uid: UInt32
    public let codeHashes: [Data]
    public init(uid: UInt32, codeHashes: [Data]) throws { self.uid = uid; self.codeHashes = codeHashes; try validate() }
    func validate() throws {
        guard uid > 0, uid != UInt32.max else { throw SystemAccessError.invalidRegistration }
        try validateSystemCodeHashes(codeHashes)
    }
}

/// Not publicly constructible or decodable. This is the GUI/client role; UID zero is never accepted.
public struct AuthenticatedSystemPeer: Equatable, Sendable {
    public let uid: UInt32
    public let pid: Int32
    public let pidVersion: UInt32
    public let auditSessionID: UInt32
    public let codeHash: Data
    let auditTokenDigest: Data
    init(uid: UInt32, pid: Int32, pidVersion: UInt32, auditSessionID: UInt32, codeHash: Data, auditTokenDigest: Data) {
        self.uid = uid; self.pid = pid; self.pidVersion = pidVersion; self.auditSessionID = auditSessionID
        self.codeHash = codeHash; self.auditTokenDigest = auditTokenDigest
    }
}

/// Public SDK APIs only. No KVC, path-derived identity, PID-only SecCode lookup, or authentication fallback.
/// Authenticate on the same accepted socket for EVERY request.
public struct DarwinSocketPeerAuthenticator: Sendable {
    private let registration: SystemClientRegistration
    public init(registration: SystemClientRegistration) throws { try registration.validate(); self.registration = registration }
    public func authenticate(connectedSocket descriptor: Int32) throws -> AuthenticatedSystemPeer {
        let before = try kernelSystemSocketIdentity(descriptor, expectedUID: registration.uid, clientRole: true)
        let hash = try authenticateSystemDynamicCode(tokenData: before.tokenData, expectedCodeHashes: registration.codeHashes)
        let after = try kernelSystemSocketIdentity(descriptor, expectedUID: registration.uid, clientRole: true)
        guard before == after else { throw SystemAccessError.peerRejected }
        return AuthenticatedSystemPeer(uid: after.uid, pid: after.pid, pidVersion: after.pidVersion,
            auditSessionID: after.auditSessionID, codeHash: hash, auditTokenDigest: systemAccessDigest(after.tokenData))
    }
}

/// Separate service role. A root daemon may legitimately have an unset login audit UID/session, but its
/// token's real/effective UID must BOTH be zero and its kernel PID/pidversion must still match exactly.
public struct AuthenticatedSystemService: Equatable, Sendable {
    public let pid: Int32
    public let pidVersion: UInt32
    public let codeHash: Data
    let auditTokenDigest: Data
}
public struct DarwinSocketServiceAuthenticator: Sendable {
    private let expectedCodeHashes: [Data]
    /// Hashes must come from a root-owned installed manifest or the bundled approved helper version,
    /// never from server status, a user-editable preference, or the socket peer itself.
    public init(expectedCodeHashes: [Data]) throws { try validateSystemCodeHashes(expectedCodeHashes); self.expectedCodeHashes = expectedCodeHashes }
    public func authenticate(connectedSocket descriptor: Int32) throws -> AuthenticatedSystemService {
        let before = try kernelSystemSocketIdentity(descriptor, expectedUID: 0, clientRole: false)
        let hash = try authenticateSystemDynamicCode(tokenData: before.tokenData, expectedCodeHashes: expectedCodeHashes)
        let after = try kernelSystemSocketIdentity(descriptor, expectedUID: 0, clientRole: false)
        guard before == after else { throw SystemAccessError.peerRejected }
        return AuthenticatedSystemService(pid: after.pid, pidVersion: after.pidVersion, codeHash: hash, auditTokenDigest: systemAccessDigest(after.tokenData))
    }
}

private func validateSystemCodeHashes(_ hashes: [Data]) throws {
    guard (1...8).contains(hashes.count), hashes.allSatisfy({ $0.count == 20 || $0.count == 32 }), Set(hashes).count == hashes.count else {
        throw SystemAccessError.invalidRegistration
    }
}
private struct KernelSystemSocketIdentity: Equatable {
    let uid: UInt32
    let pid: Int32
    let pidVersion: UInt32
    let auditSessionID: UInt32
    let tokenData: Data
}
private func kernelSystemSocketIdentity(_ descriptor: Int32, expectedUID: UInt32, clientRole: Bool) throws -> KernelSystemSocketIdentity {
    var type: Int32 = 0; var typeSize = socklen_t(MemoryLayout.size(ofValue: type))
    guard getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &type, &typeSize) == 0,
          typeSize == MemoryLayout.size(ofValue: type), type == SOCK_STREAM else { throw SystemAccessError.peerUnavailable }
    var address = sockaddr_storage(); var addressSize = socklen_t(MemoryLayout.size(ofValue: address))
    let named = withUnsafeMutablePointer(to: &address) { pointer in pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(descriptor, $0, &addressSize) } }
    guard named == 0, address.ss_family == AF_UNIX else { throw SystemAccessError.peerUnavailable }
    var uid: uid_t = 0; var gid: gid_t = 0; var pid: pid_t = 0
    var pidSize = socklen_t(MemoryLayout.size(ofValue: pid)); var token = audit_token_t(); var tokenSize = socklen_t(MemoryLayout.size(ofValue: token))
    guard getpeereid(descriptor, &uid, &gid) == 0,
          getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &pidSize) == 0, pidSize == MemoryLayout.size(ofValue: pid),
          getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0, tokenSize == MemoryLayout.size(ofValue: token) else { throw SystemAccessError.peerUnavailable }
    let version = audit_token_to_pidversion(token); let session = UInt32(bitPattern: audit_token_to_asid(token))
    guard uid == expectedUID, audit_token_to_euid(token) == uid, audit_token_to_ruid(token) == uid,
          audit_token_to_egid(token) == gid, pid > 0, audit_token_to_pid(token) == pid, version != 0 else { throw SystemAccessError.peerRejected }
    if clientRole {
        guard uid > 0, audit_token_to_auid(token) == uid, session != 0, session != UInt32.max else { throw SystemAccessError.peerRejected }
    }
    return KernelSystemSocketIdentity(uid: uid, pid: pid, pidVersion: UInt32(bitPattern: version), auditSessionID: session, tokenData: withUnsafeBytes(of: token) { Data($0) })
}
private func authenticateSystemDynamicCode(tokenData: Data, expectedCodeHashes: [Data]) throws -> Data {
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit as String: tokenData] as CFDictionary, SecCSFlags(rawValue: 0), &code) == errSecSuccess, let code,
          SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), nil) == errSecSuccess else { throw SystemAccessError.signatureRejected }
    // Swift requires SecStaticCode for signing information. Derive it from THIS audit-token code,
    // then bind its exact unique CDHash back to the dynamic object to defeat on-disk identity substitution.
    var staticCode: SecStaticCode?; var information: CFDictionary?
    guard SecCodeCopyStaticCode(code, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
          let dictionary = information as? [String: Any], let hash = dictionary[kSecCodeInfoUnique as String] as? Data,
          expectedCodeHashes.contains(where: { systemAccessConstantTimeEqual($0, hash) }) else { throw SystemAccessError.signatureRejected }
    let hexadecimal = hash.map { String(format: "%02x", $0) }.joined(); var requirement: SecRequirement?
    guard SecRequirementCreateWithString("cdhash H\"\(hexadecimal)\"" as CFString, SecCSFlags(rawValue: 0), &requirement) == errSecSuccess, let requirement,
          SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess else { throw SystemAccessError.signatureRejected }
    return hash
}
