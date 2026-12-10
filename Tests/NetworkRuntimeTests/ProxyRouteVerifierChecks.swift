#if canImport(XCTest)
import XCTest
import NetworkRouteChecks

final class ProxyRouteVerifierRegressionTests: XCTestCase {
    func testNativeLoopbackProxyRouteVerification() async throws {
        let report = try await ProxyRouteVerifierChecks.run()
        XCTAssertGreaterThanOrEqual(report.checks, 25)
        XCTAssertEqual(report.stoppedProxyOriginDelta, 0)
        XCTAssertEqual(report.refusedProxyOriginDelta, 0)
        XCTAssertEqual(report.connectRequests, 1)
        XCTAssertLessThan(report.timeoutMilliseconds, 15000)
        XCTAssertLessThan(report.cancellationMilliseconds, 1500)
    }
}
#endif
