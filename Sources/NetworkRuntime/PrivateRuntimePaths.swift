import Foundation
import Darwin
import NetworkPolicy

/// Descriptor traversal deliberately avoids Foundation's /private/var alias normalization.
/// Existing symlinks, traversal components, foreign ownership and non-private roots are refused.
enum PrivateRuntimePaths {
    static func validate(_ url: URL, create: Bool = false) throws {
        guard url.isFileURL, url.path.hasPrefix("/"), url.path != "/", url.path != NSHomeDirectory(), !url.path.utf8.contains(0) else { throw EngineRuntimeError.unsafePath }
        let components = url.path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard !components.contains("."), !components.contains("..") else { throw EngineRuntimeError.unsafePath }
        var descriptor = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard descriptor >= 0 else { throw EngineRuntimeError.unsafePath }
        defer { Darwin.close(descriptor) }
        for component in components {
            var next = openat(descriptor, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if next < 0, errno == ENOENT, create {
                guard mkdirat(descriptor, component, 0o700) == 0 || errno == EEXIST else { throw EngineRuntimeError.unsafePath }
                next = openat(descriptor, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            }
            guard next >= 0 else { throw EngineRuntimeError.unsafePath }
            Darwin.close(descriptor); descriptor = next
        }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_uid == getuid(), info.st_mode & 0o077 == 0 else { throw EngineRuntimeError.unsafePath }
    }

    static func removeGeneration(_ generation: NetworkPolicy.PreparedGeneration, root: URL) throws {
        try validate(root)
        let directory = URL(fileURLWithPath: generation.directoryPath, isDirectory: true)
        guard directory.deletingLastPathComponent().path == root.path,
              directory.lastPathComponent.lowercased() == generation.id.uuidString.lowercased() else { throw EngineRuntimeError.unsafePath }
        if FileManager.default.fileExists(atPath: directory.path) {
            try validate(directory)
            // Foundation removes symbolic-link entries themselves, never their targets.
            try FileManager.default.removeItem(at: directory)
        }
    }

    /// Opens every directory and the final file without following symlinks; all reads use the pinned fd.
    static func readControlAccess(_ generation: PreparedGeneration, root: URL) throws -> Data {
        let directory = URL(fileURLWithPath: generation.directoryPath, isDirectory: true)
        guard directory.deletingLastPathComponent().path == root.path,
              directory.lastPathComponent.lowercased() == generation.id.uuidString.lowercased(),
              generation.controlAccessPath == directory.appendingPathComponent("control.json").path else { throw EngineRuntimeError.unsafePath }
        try validate(root)
        let components = directory.path.split(separator: "/").map(String.init)
        guard !components.contains("."), !components.contains("..") else { throw EngineRuntimeError.unsafePath }
        var descriptor = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard descriptor >= 0 else { throw EngineRuntimeError.unsafePath }
        defer { Darwin.close(descriptor) }
        for component in components {
            let next = openat(descriptor, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard next >= 0 else { throw EngineRuntimeError.unsafePath }
            Darwin.close(descriptor); descriptor = next
        }
        var directoryInfo = stat()
        guard fstat(descriptor, &directoryInfo) == 0, directoryInfo.st_uid == getuid(), directoryInfo.st_mode & 0o077 == 0 else { throw EngineRuntimeError.unsafePath }
        let file = openat(descriptor, "control.json", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard file >= 0 else { throw EngineRuntimeError.unsafePath }
        defer { Darwin.close(file) }
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(),
              info.st_mode & 0o077 == 0, info.st_nlink == 1, info.st_size > 0, info.st_size <= 16_384 else { throw EngineRuntimeError.unsafePath }
        var data = Data(); var bytes = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = Darwin.read(file, &bytes, bytes.count)
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw EngineRuntimeError.unsafePath }
            if count == 0 { break }
            guard data.count + count <= 16_384 else { throw EngineRuntimeError.unsafePath }
            data.append(contentsOf: bytes.prefix(count))
        }
        return data
    }

    static func isPrivateRegularFile(_ url: URL) -> Bool {
        var info = stat()
        return lstat(url.path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_uid == getuid() && info.st_mode & 0o077 == 0 && info.st_nlink == 1
    }
}
