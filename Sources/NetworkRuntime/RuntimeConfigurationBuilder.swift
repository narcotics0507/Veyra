import Foundation
import NetworkPolicy

/// Prepares an immutable, private on-disk generation without launching an engine or changing networking.
public enum RuntimeConfigurationBuilder {
    public static func prepare(
        profile: NetworkProfile,
        proxies: [ProxyEndpoint],
        listeners: EngineListenSettings,
        runtimeRoot: URL,
        credentialProvider: any EngineCredentialProvider,
        preserving previous: PreparedGeneration? = nil
    ) async throws -> PreparedGeneration {
        // Keep validation ahead of credential access; the compiler selects active references only.
        // Controller authentication is created inside opaque material and written only as 0600 files.
        do { try listeners.validate() }
        catch { throw RuntimePreparationError.invalidConfiguration }
        let prior = try previous.map { generation in
            (generation: generation, controllerSecret: try LocalControlAccess.load(generation: generation, root: runtimeRoot).secret)
        }
        let material = try await ConfigurationCompiler.runtimeMaterial(
            profile: profile, proxies: proxies, listeners: listeners,
            credentialProvider: credentialProvider, preserving: prior
        )
        try Task.checkCancellation()
        return try material.write(to: runtimeRoot)
    }
}
