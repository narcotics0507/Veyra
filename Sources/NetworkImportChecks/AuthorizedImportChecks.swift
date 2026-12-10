import Darwin
import Foundation
import NetworkImport

/// Explicit, read-only checks. Secret input is read from an owner-only file, never argv or environment.
enum AuthorizedImportChecks {
    private enum Failure: Error, LocalizedError {
        case invalidArguments, unsafeFile, failed
        var errorDescription: String? {
            switch self {
            case .invalidArguments: "Authorized check requires explicitly selected input files."
            case .unsafeFile: "Authorized input must be a bounded, owned regular file; no links are followed."
            case .failed: "Authorized check failed; private input and underlying error were not printed."
            }
        }
    }

    static func runIfRequested() async throws -> Bool {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args.contains("--authorized-subscription-file") || args.contains("--authorized-clash-file") else { return false }
        guard args.count == 2 || args.count == 4 else { throw Failure.invalidArguments }
        var inputs: [String: String] = [:]
        for index in stride(from: 0, to: args.count, by: 2) {
            guard ["--authorized-subscription-file", "--authorized-clash-file"].contains(args[index]), inputs[args[index]] == nil else { throw Failure.invalidArguments }
            inputs[args[index]] = args[index + 1]
        }
        if let path = inputs["--authorized-subscription-file"] {
            let address = try read(path, maximum: 16_384, requirePrivate: true)
            do {
                let url = try SubscriptionInput.validateURL(address)
                let fetched = try await SubscriptionFetcher.fetch(url: url, format: .mihomo)
                let preview = try NodeImporter.preview(text: fetched.body)
                print("AUTHORIZED subscription: response fetched in memory; no raw response or credentials written")
                print(preview.safeDiagnosticText)
                print(try NodeCompatibilityShape.report(text: fetched.body))
            } catch let error as SubscriptionInputError {
                print(error.safeDiagnosticText)
                throw Failure.failed
            } catch let error as NodeImportError {
                print("AUTHORIZED subscription: " + error.localizedDescription)
                throw Failure.failed
            } catch let error as SubscriptionFetchError {
                // This type's localized messages are closed and do not print its associated redirect host.
                print("AUTHORIZED subscription: " + error.localizedDescription)
                throw Failure.failed
            } catch { throw Failure.failed }
        }
        if let path = inputs["--authorized-clash-file"] {
            let text = try read(path, maximum: 2 * 1_024 * 1_024, requirePrivate: false)
            do {
                let preview = try ClashMigrationParser.preview(text: text)
                print("AUTHORIZED Clash migration: source read only; no source settings or credentials changed")
                print(preview.safeDiagnosticText)
                print(try NodeCompatibilityShape.report(text: text))
                let kinds = ["DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6", "DST-PORT", "NETWORK", "MATCH", "unsupported", "invalid"]
                for kind in kinds {
                    let count = preview.rules.filter { $0.kind == kind }.count
                    if count > 0 { print("ruleKind.\(kind)=\(count)") }
                }
                for issue in ClashMigrationIssue.allCases {
                    let count = preview.rules.filter { $0.issue == issue }.count + preview.groups.filter { $0.issue == issue }.count
                    if count > 0 { print("migrationIssue.\(issue.rawValue)=\(count)") }
                }
                print("AUTHORIZED Clash migration: preview only; no scene committed and no engine started")
            } catch let error as ClashMigrationError {
                print("AUTHORIZED Clash migration: " + error.localizedDescription)
                throw Failure.failed
            } catch { throw Failure.failed }
        }
        return true
    }

    private static func read(_ path: String, maximum: Int, requirePrivate: Bool) throws -> String {
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw Failure.unsafeFile }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == getuid(), info.st_nlink == 1, info.st_size >= 0, info.st_size <= maximum,
              !requirePrivate || (info.st_mode & 0o077) == 0 else { throw Failure.unsafeFile }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 8_192)
        while true {
            let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw Failure.unsafeFile
            }
            guard data.count <= maximum - count else { throw Failure.unsafeFile }
            data.append(contentsOf: buffer.prefix(count))
        }
        guard let result = String(data: data, encoding: .utf8) else { throw Failure.unsafeFile }
        return result
    }
}
