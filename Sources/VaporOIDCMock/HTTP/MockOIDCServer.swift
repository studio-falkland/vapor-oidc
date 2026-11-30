#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif
import HTTPTypes
import JWTKit
import Logging
import Vapor
import VaporOIDCCore

/// The development mock OIDC provider.
///
/// Register it as a route collection under the path that matches the issuer:
///
/// ```swift
/// let mock = try await MockOIDCServer(
///     issuer: URL(string: "http://127.0.0.1:8080/mock-oidc")!,
///     environment: app.environment
/// )
/// try await app.grouped("mock-oidc").register(collection: mock)
/// ```
///
/// The initializer refuses to run in the production environment.
public struct MockOIDCServer: Sendable, RouteCollection {
    public let issuer: URL
    let signer: MockOIDCSigner
    let logger: Logger

    /// Claims the mock controls and never accepts from the form.
    private static let reservedClaims: Set<String> = [
        "iss", "aud", "exp", "iat", "nbf", "nonce", "azp", "at_hash",
    ]

    /// Encodes the snake_case JSON responses.
    private static let jsonEncoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return encoder
    }()

    /// Creates a mock server.
    ///
    /// - Parameters:
    ///   - issuer: The issuer the mock should serve.
    ///   - environment: The application environment. The mock refuses to run in
    ///     `.production`.
    ///   - logger: The logger used by the server.
    public init(
        issuer: URL,
        environment: Environment,
        logger: Logger = Logger.current
    ) async throws {
        guard environment != .production else {
            throw MockOIDCError.productionNotAllowed
        }
        self.issuer = issuer
        self.signer = try await MockOIDCSigner()
        self.logger = logger
    }

    public func boot(routes: any RoutesBuilder) async throws {
        // Register the minimal login surface.
        routes.get(".well-known", "openid-configuration", use: self.discovery)
        routes.get("jwks", use: self.jwks)
        routes.get("authorize", use: self.authorizeForm)
        routes.post("authorize", use: self.authorizeSubmit)
        routes.post("token", use: self.token)
        routes.get("userinfo", use: self.userInfo)
    }

    // MARK: - Discovery and keys

    private func discovery(_ request: Request) async throws -> Response {
        // Describe the endpoints the client needs.
        let discovery = OIDCDiscovery(
            issuer: self.issuer.absoluteString,
            authorizationEndpoint: self.endpoint("authorize"),
            tokenEndpoint: self.endpoint("token"),
            userinfoEndpoint: self.endpoint("userinfo"),
            jwksURI: self.endpoint("jwks"),
            scopesSupported: ["openid", "email", "profile"],
            responseTypesSupported: ["code"],
            codeChallengeMethodsSupported: ["S256"],
            idTokenSigningAlgValuesSupported: ["ES256"]
        )
        let data = try JSONEncoder().encode(discovery)
        return self.jsonResponse(data)
    }

    private func jwks(_ request: Request) async throws -> Response {
        let data = try await self.signer.jwksData()
        return self.jsonResponse(data)
    }

    // MARK: - Authorization

    private func authorizeForm(_ request: Request) async throws -> Response {
        // The page is static; the authorization request stays in the query
        // string and the form posts back to its own URL.
        guard let redirectURI = request.query[String.self, at: "redirect_uri"],
              !redirectURI.isEmpty else {
            return self.htmlResponse(MockOIDCLoginPage.errorPage, status: .badRequest)
        }
        return self.htmlResponse(MockOIDCLoginPage.html)
    }

    private func authorizeSubmit(_ request: Request) async throws -> Response {
        // The body carries only the user input. The authorization request
        // parameters remain in the query string.
        let form = try await request.content.decode(MockAuthorizationForm.self)
        let redirectURI = request.query[String.self, at: "redirect_uri"] ?? ""
        guard !redirectURI.isEmpty else {
            return self.htmlResponse(MockOIDCLoginPage.errorPage, status: .badRequest)
        }

        let state = request.query[String.self, at: "state"]
        let nonce = request.query[String.self, at: "nonce"]
            .flatMap { $0.isEmpty ? nil : $0 }
        let scope = request.query[String.self, at: "scope"]
            .flatMap { $0.isEmpty ? nil : $0 } ?? "openid email profile"

        let username = form.username?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let email = form.email?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let userinfoText = form.userinfo?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        // Parse the optional arbitrary userinfo JSON.
        var claims = OIDCClaims()
        if !userinfoText.isEmpty {
            guard let data = userinfoText.data(using: .utf8),
                  let decoded = try? JSONDecoder().decode(OIDCClaims.self, from: data) else {
                // Send the browser back to the form with an error. The form
                // restores the submitted values from localStorage.
                return request.redirect(
                    to: self.authorizeErrorURL(request, error: "invalid_userinfo")
                )
            }
            claims = decoded
        }

        // Fill in the standard claims when the userinfo did not provide them.
        if claims.string("sub") == nil {
            claims["sub"] = .string(username.isEmpty ? "dev-user" : username)
        }
        if claims.string("email") == nil {
            claims["email"] = .string(email.isEmpty ? "dev@example.com" : email)
        }
        if claims.bool("email_verified") == nil {
            claims["email_verified"] = .bool(true)
        }
        if claims.string("name") == nil {
            claims["name"] = .string(username.isEmpty ? "Dev User" : username)
        }
        if claims.string("preferred_username") == nil {
            claims["preferred_username"] = .string(username.isEmpty ? "dev-user" : username)
        }

        // Drop claims the mock controls.
        for key in Self.reservedClaims {
            claims[key] = nil
        }

        // Encode the claims and nonce into the authorization code.
        let code = MockAuthorizationCode(
            nonce: nonce,
            claims: claims,
            scope: scope
        )
        let codeData = try JSONEncoder().encode(code)
        let codeString = codeData.base64URLEncodedString()

        // Redirect back to the application.
        guard var components = URLComponents(string: redirectURI) else {
            return self.htmlResponse(MockOIDCLoginPage.errorPage, status: .badRequest)
        }
        var items = components.queryItems ?? []
        items.append(URLQueryItem(name: "code", value: codeString))
        if let state, !state.isEmpty {
            items.append(URLQueryItem(name: "state", value: state))
        }
        items.append(URLQueryItem(
            name: "iss",
            value: self.issuer.absoluteString
        ))
        components.queryItems = items
        guard let url = components.url else {
            return self.htmlResponse(MockOIDCLoginPage.errorPage, status: .badRequest)
        }
        return request.redirect(to: url.absoluteString)
    }

    // MARK: - Token

    private func token(_ request: Request) async throws -> Response {
        // Only the authorization code grant is supported.
        let form = try await request.content.decode(MockTokenRequest.self)
        guard form.grantType == "authorization_code" else {
            return self.jsonError(
                "unsupported_grant_type",
                description: "Only authorization_code is supported.",
                status: .badRequest
            )
        }

        // Decode the stateless authorization code.
        guard let codeString = form.code,
              let codeData = Data(base64URLEncoded: codeString),
              let code = try? JSONDecoder().decode(
                  MockAuthorizationCode.self,
                  from: codeData
              ) else {
            return self.jsonError(
                "invalid_grant",
                description: "The authorization code is invalid.",
                status: .badRequest
            )
        }

        let clientID = form.clientID ?? "mock-client"
        let claims = code.claims
        let subject = claims.string("sub") ?? "dev-user"
        let now = Date()

        // Sign the ID token from the standard claims.
        let idTokenClaims = MockIDTokenClaims(
            issuer: IssuerClaim(value: self.issuer.absoluteString),
            subject: SubjectClaim(value: subject),
            audience: AudienceClaim(value: [clientID]),
            expiration: ExpirationClaim(value: now.addingTimeInterval(3600)),
            issuedAt: IssuedAtClaim(value: now),
            nonce: code.nonce,
            email: claims.string("email"),
            emailVerified: claims.bool("email_verified"),
            name: claims.string("name"),
            preferredUsername: claims.string("preferred_username"),
            picture: claims.string("picture")
        )
        let idToken = try await self.signer.sign(idTokenClaims)

        // The access token carries the claims for the UserInfo endpoint.
        let accessTokenData = try JSONEncoder().encode(claims)
        let accessToken = accessTokenData.base64URLEncodedString()

        // Return the token response.
        let response = OIDCTokenResponse(
            accessToken: accessToken,
            tokenType: "Bearer",
            expiresIn: 3600,
            idToken: idToken,
            scope: code.scope
        )
        let data = try Self.jsonEncoder.encode(response)
        return self.jsonResponse(data, cacheControl: "no-store")
    }

    // MARK: - UserInfo

    private func userInfo(_ request: Request) async throws -> Response {
        // Require a bearer token.
        guard let authorization = request.headers[.authorization],
              authorization.hasPrefix("Bearer ") else {
            return self.jsonError(
                "invalid_token",
                description: "Missing bearer token.",
                status: .unauthorized
            )
        }

        // Decode the claims carried by the access token.
        let token = String(authorization.dropFirst("Bearer ".count))
        guard let data = Data(base64URLEncoded: token),
              let claims = try? JSONDecoder().decode(OIDCClaims.self, from: data) else {
            return self.jsonError(
                "invalid_token",
                description: "The access token is invalid.",
                status: .unauthorized
            )
        }

        let body = try JSONEncoder().encode(claims)
        return self.jsonResponse(body, cacheControl: "no-store")
    }

    // MARK: - Helpers

    private func endpoint(_ path: String) -> URL {
        self.issuer.appendingPathComponent(path)
    }

    private func authorizeErrorURL(_ request: Request, error: String) -> String {
        // Keep the authorization request parameters and replace the error.
        guard var components = URLComponents(string: request.url.string) else {
            return request.url.path
        }
        var items = components.queryItems ?? []
        items.removeAll { $0.name == "error" }
        items.append(URLQueryItem(name: "error", value: error))
        components.queryItems = items
        return components.string ?? request.url.path
    }

    private func jsonResponse(
        _ data: Data,
        status: HTTPResponse.Status = .ok,
        cacheControl: String? = nil
    ) -> Response {
        var headers = HTTPFields()
        headers[.contentType] = "application/json"
        if let cacheControl {
            headers[HTTPField.Name("Cache-Control")!] = cacheControl
        }
        return Response(status: status, headers: headers, body: .init(data: data))
    }

    private func htmlResponse(
        _ html: String,
        status: HTTPResponse.Status = .ok
    ) -> Response {
        var headers = HTTPFields()
        headers[.contentType] = "text/html; charset=utf-8"
        return Response(status: status, headers: headers, body: .init(string: html))
    }

    private func jsonError(
        _ error: String,
        description: String,
        status: HTTPResponse.Status
    ) -> Response {
        let body = MockOIDCErrorResponse(
            error: error,
            errorDescription: description
        )
        let data = (try? Self.jsonEncoder.encode(body)) ?? Data()
        return self.jsonResponse(data, status: status)
    }
}
