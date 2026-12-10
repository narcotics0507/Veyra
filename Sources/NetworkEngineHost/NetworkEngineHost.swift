import Foundation
import Darwin
import NetworkRuntime

@main
struct NetworkEngineHostMain {
    static func main() async {
        // IPC EOF, not inherited app configuration, is the lifetime authority.
        _ = fcntl(STDIN_FILENO, F_SETFD, FD_CLOEXEC)
        _ = signal(SIGPIPE, SIG_IGN)
        let arguments = Array(CommandLine.arguments.dropFirst())
        guard arguments.count == 6, arguments[0] == "--runtime-root", arguments[2] == "--mihomo", arguments[4] == "--coredns" else { exit(64) }
        let supervisor: EngineHostSupervisor
        do {
            supervisor = try EngineHostSupervisor(runtimeRoot: URL(fileURLWithPath: arguments[1], isDirectory: true), mihomoURL: URL(fileURLWithPath: arguments[3]), coreDNSURL: URL(fileURLWithPath: arguments[5]))
        } catch { exit(65) }
        let monitor = Task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(200))
                await supervisor.monitor()
            }
        }
        // Signal handlers only arrange orderly shutdown; they never kill an unowned PID.
        signal(SIGTERM, SIG_IGN); signal(SIGINT, SIG_IGN)
        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
        let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
        let shutdown: @Sendable () -> Void = { Task { let confirmed = await supervisor.shutdown(); exit(confirmed ? 0 : 70) } }
        term.setEventHandler(handler: shutdown); interrupt.setEventHandler(handler: shutdown)
        term.resume(); interrupt.resume()
        let stream = AsyncStream<Data>(bufferingPolicy: .bufferingOldest(8)) { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var pending = Data()
                while true {
                    var bytes = [UInt8](repeating: 0, count: 4096)
                    let count = Darwin.read(STDIN_FILENO, &bytes, bytes.count)
                    if count < 0, errno == EINTR { continue }
                    guard count > 0 else { break }
                    pending.append(contentsOf: bytes.prefix(count))
                    while let newline = pending.firstIndex(of: 10) {
                        let line = Data(pending[..<newline]); pending.removeSubrange(...newline)
                        guard line.count <= EngineHostProtocol.maximumMessageBytes else {
                            continuation.finish(); Task { await supervisor.shutdown() }; return
                        }
                        if case .dropped = continuation.yield(line) {
                            continuation.finish(); Task { await supervisor.shutdown() }; return
                        }
                    }
                    guard pending.count <= EngineHostProtocol.maximumMessageBytes else {
                        continuation.finish(); Task { await supervisor.shutdown() }; return
                    }
                }
                // Runs even if the current operation is suspended on readiness.
                Task { await supervisor.shutdown() }
                continuation.finish()
            }
        }
        for await line in stream {
            guard let request = try? JSONDecoder().decode(EngineHostRequest.self, from: line) else { break }
            let response = await supervisor.handle(request)
            guard var data = try? JSONEncoder().encode(response), data.count <= EngineHostProtocol.maximumMessageBytes else { break }
            data.append(10)
            do { try FileHandle.standardOutput.write(contentsOf: data) } catch { break }
        }
        monitor.cancel()
        let confirmed = await supervisor.shutdown()
        term.cancel(); interrupt.cancel()
        if !confirmed { exit(70) }
    }
}
