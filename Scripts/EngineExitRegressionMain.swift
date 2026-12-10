import Foundation
import NetworkPolicy
import NetworkRuntime

@main
struct EngineExitRegressionMain {
    static func main() async {
        do {
            guard CommandLine.arguments.count == 2 else {
                throw EngineExitRegression.Failure(description: "Expected the project's explicit .build directory.")
            }
            let buildRoot = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
            guard buildRoot.lastPathComponent == ".build" else {
                throw EngineExitRegression.Failure(description: "Refusing a non-build regression workspace.")
            }
            let locations = try EngineLocations.discover(developmentBuildRoot: buildRoot)
            let count = try await EngineExitRegression.run(locations: locations, buildRoot: buildRoot)
            print("PASS \(count)/4 predetermined real-engine exit/cleanup overlap cases; no XCTest used")
        } catch {
            print("FAIL engine exit regression: \(error)")
            exit(1)
        }
    }
}
