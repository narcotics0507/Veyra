import Foundation

/// Approved reproducible build, NOT a claim that a physical guest networking acceptance test passed.
/// Regenerate this approval deliberately if the adapter, toolchain, source or binary signing changes.
/// Installer never executes core code as root, including for capability discovery.
enum GeneratedSystemDNSApproval {
    static let binarySHA256 = "a0fa9d32dcfa43e1ef38ef1f8f121149fb1ebad8e2cacd2ab9949e4c2a792ff3"
    static let patchSHA256 = "0a2237509a69cfb4c7e48574ef7899caa69cbfa060985425f7ac5e17456648ae"
    static let sourceSHA256 = "2c938eb4f162a36a29a0e8b63f01afa624ede07b19428fd720bed056a18c564b"
    static let provenanceName = "system-dns-provenance.json"

    struct Provenance: Codable {
        let schemaVersion: Int
        let upstreamVersion: String
        let upstreamSourceSHA256: String
        let adapterPatchSHA256: String
        let systemBinarySHA256: String
        let goToolchain: String
        let socketBinding: String
    }
    static func validate(_ data: Data, manifestBinarySHA256: String?) throws -> Provenance {
        let provenance: Provenance = try StrictJSON.decode(data)
        guard provenance.schemaVersion == 1, provenance.upstreamVersion == "1.15.0",
              provenance.upstreamSourceSHA256 == sourceSHA256,
              provenance.adapterPatchSHA256 == patchSHA256,
              provenance.systemBinarySHA256 == binarySHA256, manifestBinarySHA256 == binarySHA256,
              provenance.goToolchain == "go1.26.5", provenance.socketBinding == "darwin-bound-if" else {
            throw ServiceFailure.digestMismatch
        }
        return provenance
    }
}
