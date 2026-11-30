#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif
import Logging
import RoutingKit
import Vapor

extension Application {
    /// Registers the development mock OIDC provider under the issuer's path.
    ///
    /// This only mounts the mock server. Configure the application's `OIDC`
    /// holder separately with the same issuer using
    /// `app.oidc(configuration:resolver:)`, so the mock and production paths
    /// share the same resolver and registration code.
    ///
    /// - Parameters:
    ///   - issuer: The issuer the mock should serve. Its path is used as the
    ///     mount path.
    ///   - logger: The logger.
    public func registerMockOIDC(
        issuer: URL,
        logger: Logger = Logger.current
    ) async throws {
        // Build the mock server.
        let server = try await MockOIDCServer(
            issuer: issuer,
            environment: self.environment,
            logger: logger
        )

        // Mount it under the issuer's path.
        let path = issuer.path
            .split(separator: "/")
            .map { PathComponent.constant(String($0)) }
        try await self.grouped(path).register(collection: server)
    }
}
