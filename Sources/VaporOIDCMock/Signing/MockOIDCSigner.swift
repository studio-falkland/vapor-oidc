#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif
import Crypto
import JWTKit

/// Signs mock ID tokens and publishes the matching public JWKS.
actor MockOIDCSigner {
    private let keys: JWTKeyCollection
    private let kid: JWKIdentifier
    private let publicJWKS: JWKS

    /// Generates an ephemeral P256 key and prepares the signing collection.
    init() async throws {
        let privateKey = P256.Signing.PrivateKey()
        let kid = "mock-oidc"
        let signingJWK = try Self.signingJWK(from: privateKey, kid: kid)
        let publicJWK = try Self.publicJWK(from: privateKey, kid: kid)

        // Add the private key to the signing collection.
        let keys = JWTKeyCollection()
        try await keys.add(jwk: signingJWK)
        self.keys = keys
        self.kid = JWKIdentifier(string: kid)
        self.publicJWKS = JWKS(keys: [publicJWK])
    }

    /// Returns the public JWKS as JSON.
    func jwksData() throws -> Data {
        try JSONEncoder().encode(self.publicJWKS)
    }

    /// Signs an ID token.
    func sign(_ claims: MockIDTokenClaims) async throws -> String {
        try await self.keys.sign(claims, kid: self.kid)
    }

    private static func signingJWK(
        from privateKey: P256.Signing.PrivateKey,
        kid: String
    ) throws -> JWK {
        let coordinates = try Self.coordinates(of: privateKey)
        let d = privateKey.rawRepresentation.base64URLEncodedString()
        return JWK.ecdsa(
            .es256,
            identifier: JWKIdentifier(string: kid),
            x: coordinates.x,
            y: coordinates.y,
            curve: .p256,
            privateKey: d
        )
    }

    private static func publicJWK(
        from privateKey: P256.Signing.PrivateKey,
        kid: String
    ) throws -> JWK {
        let coordinates = try Self.coordinates(of: privateKey)
        return JWK.ecdsa(
            .es256,
            identifier: JWKIdentifier(string: kid),
            x: coordinates.x,
            y: coordinates.y,
            curve: .p256,
            privateKey: nil
        )
    }

    private static func coordinates(
        of privateKey: P256.Signing.PrivateKey
    ) throws -> (x: String, y: String) {
        // Derive the public key coordinates from the private key.
        let publicKey = try ES256PublicKey(backing: privateKey.publicKey)
        guard let x = publicKey.parameters?.x,
              let y = publicKey.parameters?.y else {
            throw MockOIDCError.invalidSigningKey
        }
        return (x, y)
    }
}
