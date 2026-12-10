import Foundation
import Darwin

@main
struct NetworkRouteChecks {
    static func main() async {
        do {
            let report = try await ProxyRouteVerifierChecks.run()
            print("PASS route verifier: \(report.checks) native loopback checks")
            print("proxy GETs=\(report.proxyGETs), origin GETs=\(report.originGETs), CONNECTs=\(report.connectRequests)")
            print("stopped-proxy origin delta=\(report.stoppedProxyOriginDelta), refused-proxy origin delta=\(report.refusedProxyOriginDelta)")
            print("timeout=\(report.timeoutMilliseconds)ms, cancellation=\(report.cancellationMilliseconds)ms")
            print("Loopback-only proof; no public connectivity or trusted remote TLS success is claimed.")
        } catch let error as ProxyRouteVerifierChecks.Failure {
            FileHandle.standardError.write(Data(("FAIL route verifier: " + error.description + "\n").utf8))
            exit(1)
        } catch {
            // Do not print raw URLs, Foundation errors, or OS networking diagnostics.
            FileHandle.standardError.write(Data("FAIL route verifier: unexpected check failure\n".utf8))
            exit(1)
        }
    }
}
