import VaporOIDCCore

/// The stateless authorization code payload.
struct MockAuthorizationCode: Codable, Sendable {
    let nonce: String?
    let claims: OIDCClaims
    let scope: String
}
