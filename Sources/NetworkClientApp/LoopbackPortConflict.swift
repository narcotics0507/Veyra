import Darwin
import Foundation
import NetworkPolicy

struct LoopbackPortConflict: Sendable {
    struct Owner: Sendable {
        let pid: Int32
        let name: String
        let identity: String?
        let userID: uid_t?
        let executable: String?
        let ports: Set<Int>

        private var isClashEngine: Bool {
            executable == "/Applications/Clash Party.app/Contents/Resources/sidecar/mihomo"
        }

        var displayName: String {
            if isClashEngine { return "Clash Party 的后台内核 mihomo" }
            if let executable {
                let components = URL(fileURLWithPath: executable).pathComponents
                if let app = components.first(where: { $0.hasSuffix(".app") }) {
                    return String(app.dropLast(4))
                }
                return URL(fileURLWithPath: executable).lastPathComponent
            }
            return name
        }

        var canForceStop: Bool {
            guard pid > 1, pid != getpid(), identity != nil, let executable else { return false }
            if userID == 0 { return isClashEngine }
            return userID == getuid() && !executable.hasPrefix("/System/") && !executable.hasPrefix("/usr/libexec/") &&
                !executable.contains("/Veyra.app/")
        }

        func forceStop(ports: [Int], preferred: EngineListenSettings) throws {
            let conflict = try LoopbackPortConflict.inspect(preferred)
            guard canForceStop, let identity, Self.processIdentity(pid) == identity,
                  let current = conflict.owners.first(where: { $0.pid == pid }), current.canForceStop, current.identity == identity,
                  !Set(ports).isDisjoint(with: current.ports) else {
                throw WorkspaceOperationError("占用进程已变化，请重新打开系统代理后再试。")
            }
            if userID == getuid() {
                guard kill(pid, SIGKILL) == 0 else {
                    throw WorkspaceOperationError("无法结束「\(displayName)」。")
                }
            } else {
                // The administrator action checks the same PID, UID, start time and
                // executable immediately before sending the signal.
                let expected = "'" + identity.replacingOccurrences(of: "'", with: "'\\''") + "'"
                let ports = ports.map(String.init).joined(separator: ",")
                let check = """
                /usr/sbin/netstat -anv | /usr/bin/awk -v pid=\(pid) -v ports=\(ports) '
                BEGIN { n=split(ports, p, ","); for(i=1;i<=n;i++) wanted[p[i]]=1 }
                NF>=15 && ($1 ~ /^tcp/ && $6=="LISTEN" || $1 ~ /^udp/ && $5=="*.*") && $(NF-8) ~ (":" pid "$") {
                    n=split($4, a, "."); host=$4; sub(/[.][0-9]+$/, "", host);
                    if (wanted[a[n]] && (host=="127.0.0.1" || host=="*" || host=="::" || host=="::ffff:127.0.0.1")) found=1
                }
                END { exit !found }'
                """
                let shell = "export LC_ALL=C; actual=$(/bin/ps -p \(pid) -o uid= -o lstart= -o comm=) && [ \"$actual\" = \(expected) ] && \(check) && /bin/kill -KILL \(pid)"
                let script = "on run argv\n do shell script (item 1 of argv) with administrator privileges\nend run"
                guard Self.command("/usr/bin/osascript", ["-e", script, shell]) != nil else {
                    throw WorkspaceOperationError("未能结束「\(displayName)」。可以改用临时端口。")
                }
            }
        }

        static func processIdentity(_ pid: Int32) -> String? {
            command("/bin/ps", ["-p", String(pid), "-o", "uid=", "-o", "lstart=", "-o", "comm="])
                .flatMap { $0.isEmpty ? nil : $0 }
        }

        fileprivate static func command(_ executable: String, _ arguments: [String]) -> String? {
            let process = Process()
            let pipe = Pipe()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            process.environment = ProcessInfo.processInfo.environment.merging(["LC_ALL": "C"]) { _, new in new }
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            do { try process.run() } catch { return nil }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { return nil }
            return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .newlines)
        }
    }

    let ports: [Int]
    let owners: [Owner]
    var forceStopOwner: Owner? {
        guard owners.count == 1, let owner = owners.first, owner.canForceStop else { return nil }
        return owner
    }

    var summary: String {
        let addresses = ports.map(String.init).joined(separator: "、")
        let processes = owners.map { "\($0.displayName)（PID \($0.pid)）" }.joined(separator: "、")
        if processes.isEmpty { return "本地端口 \(addresses) 正被占用，暂时未识别到占用者。" }
        return "本地端口 \(addresses) 正被占用。占用进程包括 \(processes)。"
    }

    static func inspect(_ preferred: EngineListenSettings) throws -> LoopbackPortConflict {
        let ports = try LoopbackListenerAvailability.occupiedPorts(preferred)
        guard !ports.isEmpty else { return .init(ports: [], owners: []) }
        let report = ["tcp", "udp"].compactMap { Owner.command("/usr/sbin/netstat", ["-anv", "-p", $0]) }
        var processes: [Int32: (name: String, ports: Set<Int>)] = [:]
        var identifiedPorts = Set<Int>()
        func record(_ pid: Int32, name: String, port: Int) {
            processes[pid, default: (name, [])].ports.insert(port)
            identifiedPorts.insert(port)
        }
        for line in report.flatMap({ $0.split(separator: "\n") }) {
            let columns = line.split(whereSeparator: \.isWhitespace)
            guard columns.count > 8, columns[0].hasPrefix("tcp") || columns[0].hasPrefix("udp") else { continue }
            let address = columns[3]
            guard let dot = address.lastIndex(of: "."),
                  let port = Int(address[address.index(after: dot)...]), ports.contains(port),
                  ["127.0.0.1", "*", "::ffff:127.0.0.1", "::"].contains(String(address[..<dot])) else { continue }
            if columns[0].hasPrefix("tcp") && columns[5] != "LISTEN" { continue }
            if columns[0].hasPrefix("udp") && columns[4] != "*.*" { continue }
            // Verbose netstat places the owner immediately before the kernel
            // state and flags columns. Process names may contain spaces.
            let ownerIndex = columns.count - 9
            let pidField = columns[ownerIndex]
            guard let colon = pidField.lastIndex(of: ":"), let pid = Int32(pidField[pidField.index(after: colon)...]), pid > 0 else { continue }
            record(pid, name: String(pidField[..<colon]), port: port)
        }
        let missing = Set(ports).subtracting(identifiedPorts)
        if !missing.isEmpty {
            let args = ["-nP", "-FpcnT"] + missing.sorted().flatMap { port in ["-iTCP:\(port)", "-iUDP:\(port)"] }
            if let report = Owner.command("/usr/sbin/lsof", args) {
                for socket in lsofBindings(report, ports: missing) { record(socket.pid, name: socket.name, port: socket.port) }
            }
        }
        let owners = processes.sorted(by: { $0.key < $1.key }).map { pid, process in
            let identity = Owner.processIdentity(pid)
            let values = identity?.split(maxSplits: 6, whereSeparator: \.isWhitespace) ?? []
            return Owner(pid: pid, name: process.name, identity: identity, userID: values.first.flatMap { uid_t($0) },
                         executable: values.count == 7 ? String(values[6]).trimmingCharacters(in: .whitespaces) : nil, ports: process.ports)
        }
        return .init(ports: ports, owners: owners)
    }

    static func lsofBindings(_ report: String, ports: Set<Int>) -> [(pid: Int32, name: String, port: Int)] {
        var matches: [(Int32, String, Int)] = []
        var pid: Int32?
        var command = ""
        for line in report.split(separator: "\n") {
            let content = line.dropFirst()
            switch line.first {
            case "p": pid = Int32(content); command = ""
            case "c": command = String(content)
            case "n":
                // Connected sockets can mention 7890 as a remote port or be
                // an accepted connection. Neither is a listening owner.
                guard let pid, pid > 0, !content.contains("->"),
                      let separator = content.lastIndex(of: ":"),
                      let port = Int(content[content.index(after: separator)...]), ports.contains(port),
                      ["127.0.0.1", "*", "[::]", "[::ffff:127.0.0.1]"].contains(String(content[..<separator])) else { continue }
                matches.append((pid, command, port))
            default: continue
            }
        }
        return matches
    }
}
