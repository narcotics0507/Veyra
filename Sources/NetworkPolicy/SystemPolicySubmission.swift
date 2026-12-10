import Foundation

public enum SystemPolicySubmissionError: String, Error, Codable, Sendable {
    case invalidPolicy, boundsExceeded, credentialReferencesMismatch, invalidCredential
}

/// Ephemeral, typed UI-to-service input. It contains NO rendered YAML, executable, controller, local-file,
/// or output-path field. Never persist, describe, reflect, or log its encoded representation.
/// The service must compile it itself and resolve credentials only through credentialProvider.
public struct SystemPolicySubmission: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public static let maximumEncodedBytes = 24_576
    public static let maximumProxies = 64
    public static let maximumRules = 128
    public static let maximumDNSPolicies = 32
    public static let maximumCredentials = 128
    private let submittedProfile: NetworkProfile
    private let submittedProxies: [ProxyEndpoint]
    private let ephemeralCredentials: [String: String]
    private let submittedSystemAccess: SystemAccessSettings

    public var systemAccess: SystemAccessSettings { submittedSystemAccess }
    public var profile: NetworkProfile { submittedProfile }
    public var proxies: [ProxyEndpoint] { submittedProxies }
    public var credentialProvider: any EngineCredentialProvider { SubmissionCredentialProvider(values: ephemeralCredentials) }
    public var description: String { "SystemPolicySubmission(<private>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }

    public init(profile: NetworkProfile, proxies: [ProxyEndpoint], ephemeralCredentials: [String: String], systemAccess: SystemAccessSettings = .init()) throws {
        submittedProfile = profile; submittedProxies = proxies; self.ephemeralCredentials = ephemeralCredentials
        submittedSystemAccess = systemAccess
        try validate()
    }
    private enum CodingKeys: String, CodingKey, CaseIterable { case profile, proxies, ephemeralCredentials, systemAccess }
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.container(keyedBy: SubmissionKey.self)
        guard Set(raw.allKeys.map(\.stringValue)) == Set(CodingKeys.allCases.map(\.rawValue)) else { throw SystemPolicySubmissionError.invalidPolicy }
        let values = try decoder.container(keyedBy: CodingKeys.self)
        submittedProfile = try values.decode(NetworkProfile.self, forKey: .profile)
        submittedProxies = try values.decode([ProxyEndpoint].self, forKey: .proxies)
        ephemeralCredentials = try values.decode([String: String].self, forKey: .ephemeralCredentials)
        submittedSystemAccess = try values.decode(SystemAccessSettings.self, forKey: .systemAccess)
        try validate()
    }
    public func encode(to encoder: any Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(submittedProfile, forKey: .profile)
        try values.encode(submittedProxies, forKey: .proxies)
        try values.encode(ephemeralCredentials, forKey: .ephemeralCredentials)
        try values.encode(submittedSystemAccess, forKey: .systemAccess)
    }
    public func validate() throws {
        guard submittedProfile.defaultProxyGroup == nil, !submittedProfile.rules.contains(where: { $0.enabled && $0.match.kind == .application }),
              submittedSystemAccess.mode == .systemTunnel, submittedSystemAccess.protection == .globalWhileArmed,
              (1280...1500).contains(submittedSystemAccess.mtu) else { throw SystemPolicySubmissionError.invalidPolicy }
        guard submittedProxies.count <= Self.maximumProxies, submittedProfile.rules.count <= Self.maximumRules,
              submittedProfile.dnsPolicies.count <= Self.maximumDNSPolicies, ephemeralCredentials.count <= Self.maximumCredentials,
              submittedProfile.dnsPolicies.allSatisfy({ $0.domains.count <= 64 && $0.internalResolvers.count <= 8 && $0.publicResolvers.count <= 8 }) else {
            throw SystemPolicySubmissionError.boundsExceeded
        }
        let references = submittedProxies.reduce(into: Set<String>()) { $0.formUnion($1.secretReferences) }
        guard references == Set(ephemeralCredentials.keys) else { throw SystemPolicySubmissionError.credentialReferencesMismatch }
        for (reference, secret) in ephemeralCredentials {
            guard !reference.isEmpty, reference.utf8.count <= 256,
                  reference.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [UInt8(45), 46, 58, 95].contains($0) }),
                  !secret.isEmpty, secret.utf8.count <= 4_096, !secret.utf8.contains(0) else { throw SystemPolicySubmissionError.invalidCredential }
        }
        for proxy in submittedProxies {
            if [.socks5, .http, .https].contains(proxy.kind) {
                guard proxy.username.isEmpty == (proxy.credentialReference == nil) else { throw SystemPolicySubmissionError.invalidCredential }
            } else {
                guard proxy.credentialReference != nil else { throw SystemPolicySubmissionError.invalidCredential }
            }
            if [.vmess, .vless].contains(proxy.kind) {
                guard let reference = proxy.credentialReference, let value = ephemeralCredentials[reference], UUID(uuidString: value) != nil else { throw SystemPolicySubmissionError.invalidCredential }
            }
            if proxy.kind == .shadowsocks, let cipher = proxy.options?.cipher, cipher.hasPrefix("2022-") {
                let expected = cipher == "2022-blake3-aes-128-gcm" ? 16 : 32
                guard let reference = proxy.credentialReference, let value = ephemeralCredentials[reference],
                      Data(base64Encoded: value)?.count == expected else { throw SystemPolicySubmissionError.invalidCredential }
            }
        }
        guard PolicyValidator.validate(profile: submittedProfile, proxies: submittedProxies).allSatisfy({ $0.severity != .error }) else {
            throw SystemPolicySubmissionError.invalidPolicy
        }
        // This is pure validation, not a client-supplied preview used as root input. It also rejects unsupported
        // application-identity rules, ambiguous transport/DNS semantics, and unsafe resolver/endpoint syntax.
        do { _ = try ConfigurationCompiler.compile(profile: submittedProfile, proxies: submittedProxies) }
        catch { throw SystemPolicySubmissionError.invalidPolicy }
        let encoded = try JSONEncoder().encode(self)
        guard encoded.count <= Self.maximumEncodedBytes else { throw SystemPolicySubmissionError.boundsExceeded }
    }
}

private struct SubmissionKey: CodingKey {
    let stringValue: String
    let intValue: Int? = nil
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}
private struct SubmissionCredentialProvider: EngineCredentialProvider, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let values: [String: String]
    func password(for reference: String) async throws -> String? { values[reference] }
    var description: String { "SystemSubmissionCredentials(<private>)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [:]) }
}
