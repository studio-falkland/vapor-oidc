import Vapor

/// The token endpoint request.
struct MockTokenRequest: Content {
    var grantType: String?
    var code: String?
    var clientID: String?
    var codeVerifier: String?
    var redirectURI: String?

    enum CodingKeys: String, CodingKey {
        case grantType = "grant_type"
        case code
        case clientID = "client_id"
        case codeVerifier = "code_verifier"
        case redirectURI = "redirect_uri"
    }
}
