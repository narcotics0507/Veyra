import Foundation
import NetworkPolicy
import NetworkRuntime

/// Explicit signed-app inspection. No real workspace, vault, lease acquisition or capture.
@MainActor
enum SystemServiceInspection {
    static let argument = "--inspect-installed-system-service"

    static func startIfRequested() -> Bool {
        guard CommandLine.arguments.contains(argument) else { return false }
        Task { @MainActor in
            do {
                let store = AppStore(demoMode: true)
                let driver = try store.ensureSystemCaptureDriver()
                let status = try await driver.inspectService()
                guard status.phase == .idle, !status.hasLease, !status.protectionArmed, !status.dataPlaneAvailable else {
                    print("UNVERIFIED installed system service is not idle; no capture requested")
                    exit(1)
                }
                let closed = try await driver.disconnectKeepingProtection()
                guard !closed.hasLease, !closed.protectionArmed else {
                    print("UNVERIFIED system inspection cleanup")
                    exit(1)
                }
                print("PASS signed App authenticated the installed idle root service; no lease, no credentials, no network mutation, no administrator prompt")
                exit(0)
            } catch {
                print("UNVERIFIED signed App inspection of installed service; no capture requested")
                exit(1)
            }
        }
        return true
    }
}

#if DEBUG
/// Runs locally so that evidence collection does not depend on the operator's connection.
@MainActor
enum PhysicalSystemTrialCheck {
    static let argument = "--check-physical-system-trial"
    static let continuousArgument = "--check-physical-system-continuous"
    static let portsArgument = "--check-system-proxy-ports"
    static var requested: Bool {
        [argument, continuousArgument, portsArgument].contains { CommandLine.arguments.contains($0) }
    }

    private enum CheckFailure: Error { case capture, disconnect }

    static func startIfRequested() -> Bool {
        guard requested else { return false }
        Task { @MainActor in exit(await run(continuous: CommandLine.arguments.contains(continuousArgument))) }
        return true
    }

    nonisolated private static func probe() async throws -> SystemOrdinaryTrafficVerification {
        try await SystemOrdinaryTrafficVerifier.verifyDirect()
    }

    private static func line(_ text: String) {
        FileHandle.standardOutput.write(Data((text + "\n").utf8))
    }

    private static func run(continuous: Bool) async -> Int32 {
        let driver: SystemCaptureDriver
        let submission: SystemPolicySubmission
        do {
            driver = try AppStore(demoMode: true).ensureSystemCaptureDriver()
            let idle = try await driver.inspectService()
            guard idle.phase == .idle, !idle.hasLease, !idle.protectionArmed, !idle.dataPlaneAvailable else {
                line("FAIL initial service status is not idle")
                return 1
            }
            let dns = DNSPolicy(name: "Trial DNS", domains: ["."], mode: .publicOnly,
                                publicResolvers: ["223.5.5.5", "1.1.1.1"])
            let profile = NetworkProfile(name: "Physical network check", defaultAction: .direct, dnsPolicies: [dns])
            submission = try SystemPolicySubmission(profile: profile, proxies: [], ephemeralCredentials: [:])
            _ = try await probe()
            line("PASS baseline HTTPS probe without an application proxy")
        } catch {
            line("FAIL initial service, fixture or baseline HTTPS check")
            return 1
        }
        if CommandLine.arguments.contains(portsArgument) {
            return await runProxyPortCheck(driver: driver, submission: submission)
        }
        if continuous { return await runContinuous(driver: driver, submission: submission) }

        let deadline = ContinuousClock.now + .seconds(155)
        var passed = false
        var armed = false
        var testStage = "system service capture receipt"
        do {
            let active = try await driver.applyPolicy(submission)
            armed = active.protectionArmed
            guard armed, active.dataPlaneAvailable else { throw CheckFailure.capture }
            line("PASS system service returned an owned TUN capture receipt")
            testStage = "direct HTTPS through the owned TUN"
            guard try await driver.verifyCurrentRoute().phase == .verified else {
                throw CheckFailure.capture
            }
            line("PASS system capture and ordinary HTTPS verified")
            // Give the independent test runner time to observe the operating
            // system's route and probe a literal destination during capture.
            try await Task.sleep(for: .seconds(5))
            testStage = "disconnect with network protection"
            let stopped = try await driver.disconnectKeepingProtection()
            guard stopped.protectionArmed, !stopped.hasLease else {
                throw CheckFailure.disconnect
            }
            passed = (try? await probe()) == nil
            line(passed ? "PASS ordinary HTTPS blocked while disconnected and protected" : "FAIL ordinary HTTPS remained reachable while protected")
        } catch {
            let status = await driver.status()
            armed = status.protectionArmed
            if let reason = status.admissionRefusal { line("FAIL admission refused: " + reason.rawValue) }
            else if case CheckFailure.disconnect = error { line("FAIL disconnect did not retain protection") }
            else { line("FAIL " + testStage) }
        }

        guard armed else { return 1 }
        while ContinuousClock.now < deadline {
            try? await Task.sleep(for: .seconds(3))
            guard passed || ContinuousClock.now >= deadline - .seconds(25) else { continue }
            if (try? await probe()) != nil {
                line("PASS baseline HTTPS reachable after trial")
                return passed ? 0 : 1
            }
        }
        line("FAIL baseline HTTPS did not recover within trial deadline")
        return 1
    }

    private static func runContinuous(driver: SystemCaptureDriver, submission: SystemPolicySubmission) async -> Int32 {
        do {
            let active = try await driver.applyPolicy(submission)
            guard active.protectionArmed, active.dataPlaneAvailable else { throw CheckFailure.capture }
            line("PASS managed capture connected")
            let minimumRuntime = ContinuousClock.now + .seconds(132)
            repeat {
                guard try await driver.verifyCurrentRoute().phase == .verified else { throw CheckFailure.capture }
                if ContinuousClock.now >= minimumRuntime { break }
                try await Task.sleep(for: .seconds(6))
            } while true
            line("PASS managed capture and HTTPS survived the former 120-second limit")
            let stopped = try await driver.disconnectKeepingProtection()
            guard stopped.protectionArmed, !stopped.hasLease, (try? await probe()) == nil else {
                throw CheckFailure.disconnect
            }
            line("PASS ordinary HTTPS blocked after disconnect")
            try await Task.sleep(for: .seconds(44))
            guard (try? await probe()) == nil else { throw CheckFailure.disconnect }
            line("PASS deliberate disconnect retained protection beyond one watchdog grant")

            let resumed = try await driver.applyPolicy(submission)
            guard resumed.protectionArmed, resumed.dataPlaneAvailable,
                  try await driver.verifyCurrentRoute().phase == .verified else { throw CheckFailure.capture }
            line("PASS reconnected from retained protection")
            // An independent local runner now stops only the identified engine.
            let deadline = ContinuousClock.now + .seconds(65)
            while ContinuousClock.now < deadline {
                try await Task.sleep(for: .seconds(2))
                let status = await driver.refreshAfterTransportFailure()
                guard status.phase == .idle, !status.hasLease, !status.protectionArmed, !status.dataPlaneAvailable else { continue }
                if (try? await probe()) != nil {
                    line("PASS watchdog returned to idle and baseline HTTPS after injected failure")
                    return 0
                }
            }
            line("FAIL injected failure did not return service to verified idle")
        } catch {
            let status = await driver.status()
            if let reason = status.admissionRefusal { line("FAIL admission refused: " + reason.rawValue) }
            else { line("FAIL managed capture, retained protection, or reconnection") }
        }
        return 1
    }

    private static func runProxyPortCheck(driver: SystemCaptureDriver, submission: SystemPolicySubmission) async -> Int32 {
        if CommandLine.arguments.contains("--expect-occupied-proxy-ports") {
            do {
                _ = try await driver.applyPolicy(submission)
            } catch {
                if await driver.status().admissionRefusal == .proxyListenerUnavailable,
                   let status = try? await driver.inspectService(), status.phase == .idle,
                   !status.hasLease, !status.protectionArmed {
                    line("PASS occupied proxy ports refused before system capture")
                    return 0
                }
            }
            line("FAIL occupied proxy port was not cleanly refused")
            return 1
        }
        do {
            let status = try await driver.applyPolicy(submission)
            guard status.dataPlaneAvailable, status.protectionArmed,
                  try await driver.verifyCurrentRoute().phase == .verified else { throw CheckFailure.capture }
            line("PASS Veyra TUN and proxy listeners started")
            // The local acceptance runner checks all four protocol/port pairs
            // before stopping the isolated test session through its service.
            let deadline = ContinuousClock.now + .seconds(80)
            while ContinuousClock.now < deadline {
                try await Task.sleep(for: .seconds(2))
                let current = await driver.refreshAfterTransportFailure()
                if current.phase == .idle, !current.protectionArmed, (try? await probe()) != nil {
                    line("PASS returned to idle after proxy listener check")
                    return 0
                }
            }
        } catch {
            if let refusal = await driver.status().admissionRefusal {
                line("FAIL admission refused: " + refusal.rawValue)
            }
        }
        line("FAIL proxy listener check did not finish")
        return 1
    }
}
#endif
