import Vapor

/// The submitted login form.
struct MockAuthorizationForm: Content {
    var username: String?
    var email: String?
    var userinfo: String?
}
