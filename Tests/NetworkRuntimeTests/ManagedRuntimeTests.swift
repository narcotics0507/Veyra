import Foundation
import Darwin
import XCTest
import NetworkPolicy
import NetworkRuntime

@MainActor
final class ManagedRuntimeTests: XCTestCase {
    func testLegacyManagedApplyExplicitlyRequiresProxyInventory() async throws {
        let missing = URL(fileURLWithPath: "/nonexistent-owned-engine")
        let driver = ManagedEngineDriver(locations: EngineLocations(hostURL: missing, mihomoURL: missing, coreDNSURL: missing), runtimeRoot: missing)
        let profile = NetworkProfile(name: "Local", context: .office, defaultAction: .direct)
        let configuration = try ConfigurationCompiler.compile(profile: profile, proxies: [])
        do {
            try await driver.apply(profile: profile, configuration: configuration)
            XCTFail("The legacy API must not silently omit proxies.")
        } catch { XCTAssertEqual(error as? EngineRuntimeError, .proxyInventoryRequired) }
        let status = await driver.status()
        XCTAssertEqual(status.state, .stopped)
        XCTAssertNil(status.profileID)
    }

    func testManagedTokenContainsOnlySessionAndGenerationIDs() throws {
        let token = ManagedEngineToken(hostSessionID: UUID(), generationID: UUID())
        let data = try JSONEncoder().encode(token)
        let dictionary = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: String])
        XCTAssertEqual(Set(dictionary.keys), Set(["hostSessionID", "generationID"]))
        XCTAssertEqual(try JSONDecoder().decode(ManagedEngineToken.self, from: data), token)
    }

    func testSanitizedEnvironmentCannotInheritProxyOrEngineConfig() {
        let environment = EngineHostProtocol.sanitizedEnvironment
        XCTAssertFalse(environment.keys.contains { $0.lowercased().contains("proxy") })
        XCTAssertNil(environment["CLASH_CONFIG"])
        XCTAssertEqual(environment["HOME"], "/var/empty")
    }

    func testDevelopmentDiscoveryRequiresExplicitBuildRoot() throws {
        XCTAssertThrowsError(try EngineLocations.discover(developmentBuildRoot: URL(fileURLWithPath: "/tmp")))
        XCTAssertThrowsError(try EngineLocations.discover(developmentBuildRoot: nil))
    }

    func testProbePreflightRejectsInvalidAndCollidingListenerSets() {
        XCTAssertThrowsError(try EngineProbe.preflight(listeners: EngineListenSettings(mixedPort: 80, mihomoDNSPort: 21053, coreDNSPort: 25353)))
        XCTAssertThrowsError(try EngineProbe.preflight(listeners: EngineListenSettings(mixedPort: 21053, mihomoDNSPort: 21053, coreDNSPort: 25353)))
    }

    func testPreflightNeverReusesAnActiveTCPListener() throws {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(socket, 0)
        defer { Darwin.close(socket) }
        var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET); address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var reuse: Int32 = 1
        XCTAssertEqual(setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size)), 0)
        let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(socket, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        XCTAssertEqual(bound, 0); XCTAssertEqual(Darwin.listen(socket, 1), 0)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let result = withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(socket, $0, &length) } }
        XCTAssertEqual(result, 0)
        let port = Int(UInt16(bigEndian: address.sin_port))
        XCTAssertThrowsError(try EngineProbe.preflight(listeners: EngineListenSettings(mixedPort: port, mihomoDNSPort: 17001, coreDNSPort: 17002))) { error in
            XCTAssertEqual(error as? EngineRuntimeError, .portUnavailable)
        }
        XCTAssertEqual(Darwin.listen(socket, 1), 0, "The pre-existing listener must remain owned and open.")
    }

    func testHostRejectsInsecureRuntimeRootWithoutLaunchingAnything() throws {
        let root = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
        defer { try? FileManager.default.removeItem(at: root) }
        let binary = URL(fileURLWithPath: "/usr/bin/true")
        XCTAssertThrowsError(try EngineHostSupervisor(runtimeRoot: root, mihomoURL: binary, coreDNSURL: binary))
    }

    func testMalformedProbeNameFailsLocally() async {
        do {
            _ = try await EngineProbe.queryTXT(name: "invalid..name", port: 25000, timeout: 0.01)
            XCTFail("Malformed DNS names must not be sent.")
        } catch { XCTAssertEqual(error as? EngineRuntimeError, .invalidRequest) }
    }
}
