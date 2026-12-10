import Foundation
import Darwin
import CSystemTun

/// Values copied from the adapter's stable kernel identity. Never accepted from external IPC.
struct EngineLaunchReceipt: Codable, Sendable {
    let pid: Int32
    let uid: UInt32
    let gid: UInt32
    let role: Int32
    let uniqueID: UInt64
    let launcherPIDVersion: Int32
    let launcherExecutableUUID: [UInt8]
    let startSeconds: UInt64
    let startMicroseconds: UInt64
    init(_ value: veyratun_launch_receipt) {
        pid = value.pid; uid = value.engine_uid; gid = value.engine_gid; role = value.role
        uniqueID = value.unique_id; launcherPIDVersion = value.launcher_pid_version
        launcherExecutableUUID = withUnsafeBytes(of: value.launcher_executable_uuid) { Array($0) }
        startSeconds = value.start_seconds; startMicroseconds = value.start_microseconds
    }
    func native() throws -> veyratun_launch_receipt {
        guard pid > 1, (200...499).contains(uid), uid == gid, [Int32(1), 2].contains(role),
              uniqueID != 0, launcherPIDVersion > 0, launcherExecutableUUID.count == 16,
              startSeconds > 0, startMicroseconds < 1_000_000 else { throw ServiceFailure.recoveryRequired }
        var value = veyratun_launch_receipt()
        value.pid = pid; value.engine_uid = uid; value.engine_gid = gid; value.role = role
        value.unique_id = uniqueID; value.launcher_pid_version = launcherPIDVersion
        withUnsafeMutableBytes(of: &value.launcher_executable_uuid) { $0.copyBytes(from: launcherExecutableUUID) }
        value.start_seconds = startSeconds; value.start_microseconds = startMicroseconds; return value
    }
}
struct EngineProcessReceipt: Codable, Sendable {
    let pid: Int32
    let uid: UInt32
    let gid: UInt32
    let role: Int32
    let uniqueID: UInt64
    let pidVersion: Int32
    let executableUUID: [UInt8]
    let startSeconds: UInt64
    let startMicroseconds: UInt64
    init(_ value: veyratun_process_receipt) {
        pid = value.pid; uid = value.uid; gid = value.gid; role = value.role
        uniqueID = value.unique_id; pidVersion = value.pid_version
        executableUUID = withUnsafeBytes(of: value.executable_uuid) { Array($0) }
        startSeconds = value.start_seconds; startMicroseconds = value.start_microseconds
    }
    func native() throws -> veyratun_process_receipt {
        guard pid > 1, (200...499).contains(uid), uid == gid, [Int32(1), 2].contains(role),
              uniqueID != 0, pidVersion > 0, executableUUID.count == 16,
              startSeconds > 0, startMicroseconds < 1_000_000 else { throw ServiceFailure.recoveryRequired }
        var value = veyratun_process_receipt()
        value.pid = pid; value.uid = uid; value.gid = gid; value.role = role
        value.unique_id = uniqueID; value.pid_version = pidVersion
        withUnsafeMutableBytes(of: &value.executable_uuid) { $0.copyBytes(from: executableUUID) }
        value.start_seconds = startSeconds; value.start_microseconds = startMicroseconds; return value
    }
}
