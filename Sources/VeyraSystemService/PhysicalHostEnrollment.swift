import Foundation
import Darwin
import NetworkSystemAccess
import Security
import CPhysicalHostAuthority

/// Installer-only consent. A receipt is neither a PF permit nor a launch or capture request.
/// The guest mutation gate never consults this file.
struct PhysicalHostEnrollment: Codable, Equatable, Sendable {
    static let filename = "physical-host-consent.json"
    let schemaVersion: Int
    let installationID: UUID
    let deviceDigest: String
    let client: SystemClientRegistration
    let artifactDigests: [String: String]

    static func validateHostAdministrator() throws {
        guard getuid() == 0, geteuid() == 0 else { throw ServiceFailure.rootRequired }
        var model = [CChar](repeating: 0, count: 128), size = 128
        guard sysctlbyname("hw.model", &model, &size, nil, 0) == 0, size > 1, size <= model.count,
              model[size - 1] == 0 else { throw ServiceFailure.backendProofUnavailable }
        let name = String(decoding: model.prefix(size - 1).map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard name.hasPrefix("Mac") || name.hasPrefix("iMac"), !name.hasPrefix("VirtualMac") else {
            throw ServiceFailure.backendProofUnavailable
        }
    }

    private static func deviceBinding() throws -> String {
        var uuidBytes = [UInt8](repeating: 0, count: 16)
        var timeout = timespec(tv_sec: 1, tv_nsec: 0)
        guard gethostuuid(&uuidBytes, &timeout) == 0, uuidBytes.contains(where: { $0 != 0 }) else {
            throw ServiceFailure.backendProofUnavailable
        }
        return InstalledManifest.digest(Data(uuidBytes))
    }

    func validate(device: String, exactClient: SystemClientRegistration, manifest: InstalledManifest) throws {
        try manifest.validate()
        guard schemaVersion == 1, deviceDigest == device, client == exactClient,
              client.uid >= 500, client.codeHashes.count == 1,
              artifactDigests == manifest.sha256 else { throw ServiceFailure.invalidInput }
    }

    struct ClientPins: Codable {
        let schemaVersion: Int
        let helperCodeHashes: [Data]
        let engineDigests: [String: String]

        func validate(daemonCodeHash: Data, manifest: InstalledManifest) throws {
            guard schemaVersion == 1, helperCodeHashes == [daemonCodeHash], engineDigests == manifest.sha256 else {
                throw ServiceFailure.digestMismatch
            }
        }
    }

    private static func checkedSigningInformation(_ url: URL, nested: Bool) throws -> [String: Any] {
        var staticCode: SecStaticCode?, information: CFDictionary?
        let validation = kSecCSStrictValidate | (nested ? kSecCSCheckNestedCode : 0)
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess, let staticCode,
              SecStaticCodeCheckValidity(staticCode, SecCSFlags(rawValue: validation), nil) == errSecSuccess,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let signature = information as? [String: Any] else { throw ServiceFailure.digestMismatch }
        return signature
    }

    private static func stagedClient(ownerUID: UInt32, manifest: InstalledManifest) throws -> SystemClientRegistration {
        let staging = URL(fileURLWithPath: ServicePaths.lab + "/staged", isDirectory: true)
        let app = staging.appendingPathComponent("Veyra.app", isDirectory: true)
        let directory = try RootFiles.openDirectory(app.path)
        defer { close(directory) }
        try RootFiles.directory(directory, gid: 0)
        let signature = try checkedSigningInformation(app, nested: true)
        let daemon = try checkedSigningInformation(staging.appendingPathComponent("VeyraSystemService"), nested: false)
        guard signature[kSecCodeInfoIdentifier as String] as? String == "org.networkclient.preview",
              let hash = signature[kSecCodeInfoUnique as String] as? Data,
              let daemonHash = daemon[kSecCodeInfoUnique as String] as? Data else { throw ServiceFailure.digestMismatch }
        let resources = try RootFiles.openDirectory(app.path + "/Contents/Resources")
        defer { close(resources) }
        let data = try RootFiles.read(resources, "SystemServiceManifest.json", maximum: 4096, mode: 0o644)
        let pins: ClientPins = try StrictJSON.decode(data)
        try pins.validate(daemonCodeHash: daemonHash, manifest: manifest)
        // No user-entered CDHash. The two verified, administrator-staged
        // endpoints must pin each other before persistent enrollment.
        return try SystemClientRegistration(uid: ownerUID, codeHashes: [hash])
    }

    /// Called only by the local administrator installer. It reads a fixed,
    /// protected staging tree, checks all artifact hashes, and writes one receipt.
    /// Re-running with different code or device identity is not implicit consent.
    @discardableResult
    static func record(ownerUID: UInt32) throws -> SystemClientRegistration {
        try validateHostAdministrator()
        guard ownerUID >= 500, let account = getpwuid(ownerUID), account.pointee.pw_uid == ownerUID else {
            throw ServiceFailure.invalidInput
        }
        let manifest = try InstalledManifest.verifyPhysicalStaging()
        let client = try stagedClient(ownerUID: ownerUID, manifest: manifest)
        let device = try deviceBinding()
        let directory = try RootFiles.openDirectory(ServicePaths.lab)
        defer { close(directory) }
        try RootFiles.directory(directory, mode: 0o700, gid: 0)
        if let existing = try RootFiles.readOptional(directory, filename, maximum: 4096) {
            let receipt: Self = try StrictJSON.decode(existing)
            try receipt.validate(device: device, exactClient: client, manifest: manifest)
        } else {
            let receipt = Self(schemaVersion: 1, installationID: UUID(), deviceDigest: device,
                               client: client, artifactDigests: manifest.sha256)
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
            try RootFiles.writePhysicalEnrollment(encoder.encode(receipt))
        }
        guard veyra_host_write_enrollment() == 0 else { throw ServiceFailure.ioFailure }
        return client
    }
}
