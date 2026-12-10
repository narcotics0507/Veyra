import Foundation
import Security
import NetworkSystemAccess

/// Keeps the preauthorized, dedicated unlock right alive until the explicit unlock response arrives.
/// Creating a driver or checking installation never calls this API or prompts for authorization.
public final class SystemCaptureAdministratorGrant: @unchecked Sendable {
    private let reference: AuthorizationRef
    public let authorization: SystemAdministratorAuthorization

    private init(reference: AuthorizationRef, authorization: SystemAdministratorAuthorization) {
        self.reference = reference
        self.authorization = authorization
    }

    deinit { AuthorizationFree(reference, [.destroyRights]) }

    @MainActor
    public static func requestFromExplicitUserAction() throws -> SystemCaptureAdministratorGrant {
        try request(right: SystemAdministratorAuthorization.unlockRight)
    }

    @MainActor
    public static func requestReconnectFromExplicitUserAction() throws -> SystemCaptureAdministratorGrant {
        try request(right: SystemAdministratorAuthorization.reconnectRight)
    }

    @MainActor
    private static func request(right: String) throws -> SystemCaptureAdministratorGrant {
        var reference: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &reference) == errAuthorizationSuccess, let reference else {
            throw SystemCaptureError.administratorAuthorizationRequired
        }
        var retained = false
        defer { if !retained { AuthorizationFree(reference, [.destroyRights]) } }
        let status = right.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer in
                var rights = AuthorizationRights(count: 1, items: pointer)
                return AuthorizationCopyRights(reference, &rights, nil, [.interactionAllowed, .extendRights, .preAuthorize], nil)
            }
        }
        guard status == errAuthorizationSuccess else { throw SystemCaptureError.administratorAuthorizationRequired }
        var form = AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(reference, &form) == errAuthorizationSuccess else {
            throw SystemCaptureError.administratorAuthorizationRequired
        }
        retained = true
        return SystemCaptureAdministratorGrant(reference: reference, authorization: SystemAdministratorAuthorization(externalForm: form))
    }
}
