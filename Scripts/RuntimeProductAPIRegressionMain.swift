import Foundation
import NetworkPolicy
import NetworkRuntime

@main
struct RuntimeProductAPIRegressionMain {
    static func main() async {
        do {
            guard CommandLine.arguments.count == 2 else {
                throw RuntimeProductAPIRegression.Failure(description: "Expected the explicit .build directory.")
            }
            let build = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
            let locations = try EngineLocations.discover(developmentBuildRoot: build)
            let count = try await RuntimeProductAPIRegression.run(locations: locations, buildRoot: build)
            print("PASS \(count) runtime product API checks; loopback fixtures and pinned engines only")
        } catch {
            print("FAIL runtime product API checks: \(error)")
            exit(1)
        }
    }
}
