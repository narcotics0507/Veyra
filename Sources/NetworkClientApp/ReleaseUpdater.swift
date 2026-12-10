import AppKit
import CryptoKit
import Foundation

struct ReleaseUpdater: Sendable {
    struct Channel: Sendable {
        let repository: String
        let key: Curve25519.Signing.PublicKey

        init?(repository: String?, publicKey: String?) {
            let pattern = #"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$"#
            guard let repository, repository.range(of: pattern, options: .regularExpression) != nil,
                  let publicKey, let raw = Data(base64Encoded: publicKey),
                  let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw) else { return nil }
            self.repository = repository
            self.key = key
        }
    }

    struct Manifest: Codable, Sendable {
        let version: String
        let sha256: String
        let bytes: Int
        let signature: String

        var signedBytes: Data { Data("veyra-update-v1\n\(version)\n\(sha256)\n\(bytes)\n".utf8) }

        func verify(version: String, key: Curve25519.Signing.PublicKey) throws {
            guard self.version == version, sha256.count == 64,
                  sha256.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  (1...256 * 1024 * 1024).contains(bytes),
                  let signature = Data(base64Encoded: signature),
                  key.isValidSignature(signature, for: signedBytes) else {
                throw UpdateError.untrustedPackage
            }
        }
    }

    struct Candidate: Sendable {
        let manifest: Manifest
        let url: URL
    }

    enum UpdateError: Error, LocalizedError {
        case invalidRelease, untrustedPackage

        var errorDescription: String? {
            switch self {
            case .invalidRelease: "无法读取 GitHub 上的正式发行版本，请稍后重试。"
            case .untrustedPackage: "更新包签名或文件校验未通过。"
            }
        }
    }

    private struct GitHubRelease: Decodable {
        let tag_name: String
        let draft: Bool
        let prerelease: Bool
        let assets: [Asset]

        struct Asset: Decodable {
            let name: String
            let browser_download_url: URL
        }
    }

    let channel: Channel
    let installedVersion: String

    static var configured: Self? {
        guard let channel = Channel(repository: Bundle.main.object(forInfoDictionaryKey: "VeyraGitHubRepository") as? String,
                                    publicKey: Bundle.main.object(forInfoDictionaryKey: "VeyraUpdatePublicKey") as? String),
              let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String else { return nil }
        return Self(channel: channel, installedVersion: version)
    }

    func check() async throws -> Candidate? {
        guard let url = URL(string: "https://api.github.com/repos/\(channel.repository)/releases/latest") else {
            throw UpdateError.invalidRelease
        }
        let session = makeSession()
        defer { session.invalidateAndCancel() }
        let response = try await bytes(at: url, limit: 512 * 1024, session: session)
        return try await candidate(releaseData: response) { try await bytes(at: $0, limit: 4096, session: session) }
    }

    func candidate(releaseData: Data, manifestData: @Sendable (URL) async throws -> Data) async throws -> Candidate? {
        let release = try JSONDecoder().decode(GitHubRelease.self, from: releaseData)
        guard !release.draft, !release.prerelease, release.tag_name.hasPrefix("v"),
              let current = Self.versionNumber(installedVersion),
              let latest = Self.versionNumber(String(release.tag_name.dropFirst())) else { throw UpdateError.invalidRelease }
        guard current.lexicographicallyPrecedes(latest) else { return nil }
        let version = String(release.tag_name.dropFirst())
        let manifestURL = try asset("veyra-update.json", in: release)
        let manifest = try JSONDecoder().decode(Manifest.self, from: await manifestData(manifestURL))
        try manifest.verify(version: version, key: channel.key)
        return Candidate(manifest: manifest, url: try asset("Veyra-\(version).pkg", in: release))
    }

    func download(_ candidate: Candidate) async throws -> URL {
        try candidate.manifest.verify(version: candidate.manifest.version, key: channel.key)
        let session = makeSession()
        defer { session.invalidateAndCancel() }
        let (stream, response) = try await session.bytes(from: candidate.url)
        try Self.validate(response)
        let directory = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appendingPathComponent("VeyraUpdate-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        var complete = false
        defer { if !complete { try? FileManager.default.removeItem(at: directory) } }
        let file = directory.appendingPathComponent("Veyra-\(candidate.manifest.version).pkg")
        guard FileManager.default.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw UpdateError.untrustedPackage
        }
        let output = try FileHandle(forWritingTo: file)
        defer { try? output.close() }
        var digest = SHA256()
        var count = 0
        var buffer = Data()
        buffer.reserveCapacity(64 * 1024)
        for try await byte in stream {
            count += 1
            guard count <= candidate.manifest.bytes else { throw UpdateError.untrustedPackage }
            buffer.append(byte)
            if buffer.count == 64 * 1024 {
                try output.write(contentsOf: buffer)
                digest.update(data: buffer)
                buffer.removeAll(keepingCapacity: true)
            }
        }
        try output.write(contentsOf: buffer)
        digest.update(data: buffer)
        try output.synchronize()
        guard count == candidate.manifest.bytes,
              digest.finalize().map({ String(format: "%02x", $0) }).joined() == candidate.manifest.sha256 else {
            throw UpdateError.untrustedPackage
        }
        complete = true
        return file
    }

    static func installAfterExit(_ package: URL, version: String, waitingFor processID: Int32) throws {
        let script = """
        on run argv
            set packagePath to item 1 of argv
            set packageDirectory to item 2 of argv
            set oldPID to (item 3 of argv) as integer
            set expectedVersion to item 4 of argv
            set appPath to "/Applications/Veyra.app"
            set exited to false
            repeat 100 times
                try
                    do shell script "/bin/kill -0 " & oldPID
                    delay 0.2
                on error
                    set exited to true
                    exit repeat
                end try
            end repeat
            set failureMessage to ""
            if exited then
                try
                    with timeout of 600 seconds
                        do shell script "/usr/sbin/installer -target / -pkg " & quoted form of packagePath with administrator privileges
                    end timeout
                    set installedVersion to do shell script "/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' " & quoted form of (appPath & "/Contents/Info.plist")
                    if installedVersion is not expectedVersion then set failureMessage to "未能确认新版本已经安装。"
                on error number errorNumber
                    if errorNumber is not -128 then set failureMessage to "macOS 未能安装更新。请重新检查更新后再试。"
                end try
            else
                set failureMessage to "Veyra 尚未退出。请退出后重试。"
            end if
            try
                do shell script "/bin/rm -f " & quoted form of packagePath & " && /bin/rmdir " & quoted form of packageDirectory
            end try
            if failureMessage is not "" then display alert "Veyra 更新未完成" message failureMessage
            if exited then do shell script "/usr/bin/open " & quoted form of appPath
        end run
        """
        let command = Process()
        command.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        command.arguments = ["-e", script, package.path, package.deletingLastPathComponent().path,
                             String(processID), version]
        command.standardInput = FileHandle.nullDevice
        command.standardOutput = FileHandle.nullDevice
        command.standardError = FileHandle.nullDevice
        try command.run()
    }

    private func asset(_ name: String, in release: GitHubRelease) throws -> URL {
        let path = "/\(channel.repository)/releases/download/\(release.tag_name)/\(name)"
        guard let url = release.assets.first(where: { $0.name == name })?.browser_download_url,
              url.scheme == "https", url.host == "github.com", url.path.caseInsensitiveCompare(path) == .orderedSame,
              url.user == nil, url.password == nil else { throw UpdateError.invalidRelease }
        return url
    }

    private func bytes(at url: URL, limit: Int, session: URLSession) async throws -> Data {
        let (stream, response) = try await session.bytes(from: url)
        try Self.validate(response)
        var data = Data()
        for try await byte in stream {
            guard data.count < limit else { throw UpdateError.invalidRelease }
            data.append(byte)
        }
        return data
    }

    private static func validate(_ response: URLResponse) throws {
        guard let result = response as? HTTPURLResponse, result.statusCode == 200 else { throw UpdateError.invalidRelease }
    }

    static func versionNumber(_ value: String) -> [Int]? {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } }) else { return nil }
        let numbers = parts.compactMap { Int($0) }
        return numbers.count == 3 ? numbers : nil
    }

    private func makeSession() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 240
        return URLSession(configuration: configuration, delegate: ReleaseRedirects(), delegateQueue: nil)
    }
}

private final class ReleaseRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        let hosts = ["github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"]
        guard let url = request.url, url.scheme == "https", let host = url.host, hosts.contains(host),
              url.user == nil, url.password == nil else { completionHandler(nil); return }
        completionHandler(request)
    }
}
