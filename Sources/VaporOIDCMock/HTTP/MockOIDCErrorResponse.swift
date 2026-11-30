/// An OAuth 2.0 error response.
struct MockOIDCErrorResponse: Codable, Sendable {
    let error: String
    let errorDescription: String
}
