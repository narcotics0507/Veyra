#!/usr/bin/env swift
import CryptoKit
import Darwin
import Foundation

struct ReleaseManifest: Encodable {
    let version: String
    let sha256: String
    let bytes: Int
    let signature: String
}

enum SigningError: Error { case usage, invalidInput }

func main() throws {
    let args = CommandLine.arguments
    if args.count == 3, args[1] == "keygen" {
        umask(0o077)
        let location = URL(fileURLWithPath: args[2])
        let key = Curve25519.Signing.PrivateKey()
        try key.rawRepresentation.base64EncodedData().write(to: location, options: [.withoutOverwriting])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: location.path)
        print(key.publicKey.rawRepresentation.base64EncodedString())
        return
    }
    if args.count == 3, args[1] == "public-key" {
        let data = try Data(contentsOf: URL(fileURLWithPath: args[2]))
        guard let raw = Data(base64Encoded: data) else { throw SigningError.invalidInput }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
        print(key.publicKey.rawRepresentation.base64EncodedString())
        return
    }
    guard args.count == 4,
          args[1].range(of: #"^[0-9]+\.[0-9]+\.[0-9]+$"#, options: .regularExpression) != nil,
          let secret = ProcessInfo.processInfo.environment["VEYRA_UPDATE_PRIVATE_KEY"],
          let raw = Data(base64Encoded: secret) else { throw SigningError.usage }
    let version = args[1], input = URL(fileURLWithPath: args[2]), output = URL(fileURLWithPath: args[3], isDirectory: true)
    let key = try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
    if let expectedPublicKey = ProcessInfo.processInfo.environment["VEYRA_UPDATE_PUBLIC_KEY"] {
        guard key.publicKey.rawRepresentation.base64EncodedString() == expectedPublicKey else {
            throw SigningError.invalidInput
        }
    }
    let data = try Data(contentsOf: input, options: .mappedIfSafe)
    guard (1...256 * 1024 * 1024).contains(data.count) else { throw SigningError.invalidInput }
    let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    let payload = Data("veyra-update-v1\n\(version)\n\(digest)\n\(data.count)\n".utf8)
    let signature = try key.signature(for: payload).base64EncodedString()
    let package = output.appendingPathComponent("Veyra-\(version).pkg")
    let manifest = output.appendingPathComponent("veyra-update.json")
    guard !FileManager.default.fileExists(atPath: package.path()), !FileManager.default.fileExists(atPath: manifest.path()) else {
        throw SigningError.invalidInput
    }
    try FileManager.default.copyItem(at: input, to: package)
    let info = ReleaseManifest(version: version, sha256: digest, bytes: data.count, signature: signature)
    try JSONEncoder().encode(info).write(to: manifest, options: .atomic)
    print("Created Veyra-\(version).pkg and veyra-update.json")
}

do { try main() } catch {
    FileHandle.standardError.write(Data("""
    Usage: swift Scripts/sign-release.swift keygen <private-key-file>
           swift Scripts/sign-release.swift public-key <private-key-file>
           VEYRA_UPDATE_PRIVATE_KEY=<base64-key> swift Scripts/sign-release.swift <version> <package> <output-directory>
    \n
    """.utf8))
    exit(1)
}
