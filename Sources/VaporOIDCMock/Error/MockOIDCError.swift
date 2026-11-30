#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// Errors thrown by the development mock OIDC provider.
public enum MockOIDCError: Error, Sendable {
    /// The mock server was mounted in the production environment.
    case productionNotAllowed

    /// The mock could not derive its signing key.
    case invalidSigningKey
}

extension MockOIDCError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .productionNotAllowed:
            return "The mock OIDC server cannot be mounted in the production environment."
        case .invalidSigningKey:
            return "Unable to derive the mock OIDC signing key."
        }
    }
}
