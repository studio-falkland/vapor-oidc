#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif
import HTTPTypes
import JWTKit
import Testing
import Vapor
import VaporTesting
import VaporOIDCCore
@testable import VaporOIDCMock

@Suite("MockOIDCServer")
struct MockOIDCServerTests {
    private let issuer = URL(string: "http://127.0.0.1:8080/mock-oidc")!
    private let redirectURI = URL(string: "http://127.0.0.1:8080/auth/callback")!

    private func mount(_ app: Application) async throws {
        try await app.registerMockOIDC(issuer: self.issuer)
    }

    @Test
    func mountsInDevelopment() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let response = try await client.get(
                    "mock-oidc/.well-known/openid-configuration"
                )
                #expect(response.status == .ok)
            }
        }
    }

    @Test
    func rejectsProduction() async throws {
        try await withApp(environment: .production) { app in
            await #expect(throws: MockOIDCError.productionNotAllowed) {
                try await app.registerMockOIDC(issuer: self.issuer)
            }
        }
    }

    @Test
    func discoveryDocument() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let response = try await client.get(
                    "mock-oidc/.well-known/openid-configuration"
                )
                #expect(response.status == .ok)

                let data = Data(try await response.body.requireString().utf8)
                let discovery = try JSONDecoder().decode(
                    OIDCDiscovery.self,
                    from: data
                )
                #expect(discovery.issuer == self.issuer.absoluteString)
                #expect(
                    discovery.authorizationEndpoint
                        == self.issuer.appendingPathComponent("authorize")
                )
                #expect(
                    discovery.tokenEndpoint
                        == self.issuer.appendingPathComponent("token")
                )
                #expect(
                    discovery.userinfoEndpoint
                        == self.issuer.appendingPathComponent("userinfo")
                )
                #expect(
                    discovery.jwksURI
                        == self.issuer.appendingPathComponent("jwks")
                )
                #expect(discovery.codeChallengeMethodsSupported == ["S256"])
            }
        }
    }

    @Test
    func jwksContainsOnlyPublicKey() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let response = try await client.get("mock-oidc/jwks")
                #expect(response.status == .ok)

                let body = try await response.body.requireString()
                let data = Data(body.utf8)
                let jwks = try JSONDecoder().decode(JWKS.self, from: data)
                #expect(jwks.keys.count == 1)

                // The JWKS must not contain the private key.
                let raw = try JSONDecoder().decode(RawJWKS.self, from: data)
                #expect(raw.keys.first?.d == nil)
            }
        }
    }

    @Test
    func authorizeRendersForm() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let response = try await client.get(
                    URI(string: self.authorizePath())
                )
                #expect(response.status == .ok)

                let body = try await response.body.requireString()
                #expect(body.contains("name=\"username\""))
                #expect(body.contains("name=\"email\""))
                #expect(body.contains("name=\"userinfo\""))
                #expect(body.contains("URLSearchParams"))
                #expect(body.contains("localStorage"))
            }
        }
    }

    @Test
    func authorizeSubmitRedirectsWithCode() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let response = try await self.submitAuthorize(client)
                #expect(response.status == .seeOther)

                let location = try #require(response.headers[.location])
                let components = try #require(URLComponents(string: location))
                let items = components.queryItems ?? []
                #expect(items.contains { $0.name == "code" && !($0.value ?? "").isEmpty })
                #expect(items.contains { $0.name == "state" && $0.value == "state" })
                #expect(
                    items.contains {
                        $0.name == "iss" && $0.value == self.issuer.absoluteString
                    }
                )
            }
        }
    }

    @Test
    func tokenExchangeReturnsSignedIDToken() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let code = try await self.authorizationCode(client)
                let token = try await self.exchangeCode(client, code: code)

                #expect(!token.accessToken.isEmpty)
                let idToken = try #require(token.idToken)
                #expect(!idToken.isEmpty)
                #expect(token.scope == "openid email profile")

                // Verify the ID token against the published JWKS.
                let jwksResponse = try await client.get("mock-oidc/jwks")
                let jwksData = Data(
                    try await jwksResponse.body.requireString().utf8
                )
                let jwks = try JSONDecoder().decode(JWKS.self, from: jwksData)
                let keys = JWTKeyCollection()
                try await keys.add(jwks: jwks)
                let claims = try await keys.verify(
                    idToken,
                    as: MockIDTokenClaims.self
                )

                #expect(claims.issuer.value == self.issuer.absoluteString)
                #expect(claims.subject.value == "alice")
                #expect(claims.audience.value == ["mock-client"])
                #expect(claims.nonce == "nonce")
                #expect(claims.email == "alice@example.com")
                #expect(claims.emailVerified == true)
                #expect(claims.name == "alice")
                #expect(claims.preferredUsername == "alice")
            }
        }
    }

    @Test
    func userInfoReturnsArbitraryClaims() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let code = try await self.authorizationCode(client)
                let token = try await self.exchangeCode(client, code: code)

                var headers = HTTPFields()
                headers[.authorization] = "Bearer \(token.accessToken)"
                let response = try await client.get(
                    "mock-oidc/userinfo",
                    headers: headers
                )
                #expect(response.status == .ok)

                let data = Data(try await response.body.requireString().utf8)
                let claims = try JSONDecoder().decode(OIDCClaims.self, from: data)
                #expect(claims.string("sub") == "alice")
                #expect(claims.string("email") == "alice@example.com")
                #expect(claims.bool("email_verified") == true)
                #expect(claims.array("groups")?.count == 1)
                #expect(claims.array("roles")?.count == 1)
            }
        }
    }

    @Test
    func invalidUserinfoJSONRendersError() async throws {
        try await withApp { app in
            try await self.mount(app)
            try await app.testing { client in
                let body = self.formBody([
                    URLQueryItem(name: "username", value: "alice"),
                    URLQueryItem(name: "email", value: "alice@example.com"),
                    URLQueryItem(name: "userinfo", value: "{not json"),
                ])
                var headers = HTTPFields()
                headers[.contentType] = "application/x-www-form-urlencoded"
                let response = try await client.post(
                    URI(string: self.authorizePath()),
                    headers: headers,
                    beforeSend: { $0.body = .init(string: body) }
                )
                #expect(response.status == .seeOther)

                let location = try #require(response.headers[.location])
                #expect(location.contains("error=invalid_userinfo"))
            }
        }
    }

    // MARK: - Helpers

    private struct RawJWKS: Decodable {
        let keys: [RawJWK]
    }

    private struct RawJWK: Decodable {
        let d: String?
    }

    private func authorizePath() -> String {
        var components = URLComponents()
        components.path = "/mock-oidc/authorize"
        components.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: "mock-client"),
            URLQueryItem(
                name: "redirect_uri",
                value: self.redirectURI.absoluteString
            ),
            URLQueryItem(name: "scope", value: "openid email profile"),
            URLQueryItem(name: "state", value: "state"),
            URLQueryItem(name: "nonce", value: "nonce"),
            URLQueryItem(name: "code_challenge", value: "challenge"),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        return components.string ?? "/mock-oidc/authorize"
    }

    private func formBody(_ items: [URLQueryItem]) -> String {
        var components = URLComponents()
        components.queryItems = items
        return components.percentEncodedQuery ?? ""
    }

    private func submitAuthorize(
        _ client: any TestClient
    ) async throws -> ClientResponse {
        let body = self.formBody([
            URLQueryItem(name: "username", value: "alice"),
            URLQueryItem(name: "email", value: "alice@example.com"),
            URLQueryItem(
                name: "userinfo",
                value: #"{"groups": ["admin"], "roles": ["editor"]}"#
            ),
        ])
        var headers = HTTPFields()
        headers[.contentType] = "application/x-www-form-urlencoded"
        return try await client.post(
            URI(string: self.authorizePath()),
            headers: headers,
            beforeSend: { $0.body = .init(string: body) }
        )
    }

    private func authorizationCode(
        _ client: any TestClient
    ) async throws -> String {
        let response = try await self.submitAuthorize(client)
        let location = try #require(response.headers[.location])
        let components = try #require(URLComponents(string: location))
        return try #require(
            components.queryItems?.first(where: { $0.name == "code" })?.value
        )
    }

    private func exchangeCode(
        _ client: any TestClient,
        code: String
    ) async throws -> OIDCTokenResponse {
        let body = self.formBody([
            URLQueryItem(name: "grant_type", value: "authorization_code"),
            URLQueryItem(name: "code", value: code),
            URLQueryItem(name: "client_id", value: "mock-client"),
            URLQueryItem(
                name: "redirect_uri",
                value: self.redirectURI.absoluteString
            ),
            URLQueryItem(name: "code_verifier", value: "verifier"),
        ])
        var headers = HTTPFields()
        headers[.contentType] = "application/x-www-form-urlencoded"
        let response = try await client.post(
            "mock-oidc/token",
            headers: headers,
            beforeSend: { $0.body = .init(string: body) }
        )
        #expect(response.status == .ok)

        let data = Data(try await response.body.requireString().utf8)
        return try JSONDecoder().decode(OIDCTokenResponse.self, from: data)
    }
}
