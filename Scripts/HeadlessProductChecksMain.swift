import Darwin
import Foundation

/// Runs the production check entry without creating the native App or opening a user workspace.
@main
struct HeadlessProductChecksMain {
    @MainActor static func main() async {
        do {
            let count = try await ProductAppChecks.run()
            print("PASS headless product app checks: \(count) assertions; no native App main or system networking mutations")
            exit(0)
        } catch {
            print("FAIL headless product app checks: \(error)")
            exit(1)
        }
    }
}
