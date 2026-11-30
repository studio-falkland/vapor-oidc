import JWTKit

/// The ID token claims signed by the mock provider.
struct MockIDTokenClaims: JWTPayload, Sendable {
    var issuer: IssuerClaim
    var subject: SubjectClaim
    var audience: AudienceClaim
    var expiration: ExpirationClaim
    var issuedAt: IssuedAtClaim
    var nonce: String?
    var email: String?
    var emailVerified: Bool?
    var name: String?
    var preferredUsername: String?
    var picture: String?

    enum CodingKeys: String, CodingKey {
        case issuer = "iss"
        case subject = "sub"
        case audience = "aud"
        case expiration = "exp"
        case issuedAt = "iat"
        case nonce
        case email
        case emailVerified = "email_verified"
        case name
        case preferredUsername = "preferred_username"
        case picture
    }

    func verify(using algorithm: some JWTAlgorithm) async throws {
        // The mock only signs tokens; the client verifies them.
    }
}
