/// The static login page and error page served by the mock provider.
///
/// The page is intentionally static: the authorization request travels in the
/// query string, and the user's previous input is restored from `localStorage`.
/// The backend never needs to render values into the form.
enum MockOIDCLoginPage {
    static let html = """
    <!doctype html>
    <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Mock OIDC login</title>
            <style>
                * { box-sizing: border-box; }
                body {
                    font-family: system-ui, sans-serif;
                    font-size: 1.0625rem;
                    line-height: 1.5;
                    margin: 0;
                    min-height: 100vh;
                    display: grid;
                    place-items: center;
                    background: #fbfbfb;
                    color: #111;
                }
                main {
                    width: min(24rem, calc(100vw - 2rem));
                    padding: 2rem;
                    background: #fff;
                    border: 1px solid #f1f1f1;
                    border-radius: 0.75rem;
                }
                h1 { margin: 0 0 0.5rem; font-size: 1.35rem; }
                .note { margin: 0 0 1.5rem; color: #666; font-size: 0.9rem; }
                label { display: block; margin: 1.25rem 0 0.4rem; font-size: 0.95rem; font-weight: 600; }
                input, textarea {
                    width: 100%;
                    padding: 0.65rem 0.75rem;
                    font: inherit;
                    border: 1px solid #d4d4d4;
                    border-radius: 0.4rem;
                }
                textarea { font-family: ui-monospace, monospace; font-size: 0.9rem; resize: vertical; }
                details { margin-top: 1.25rem; }
                summary { cursor: pointer; color: #666; font-size: 0.9rem; }
                button {
                    width: 100%;
                    margin-top: 1.5rem;
                    padding: 0.75rem;
                    font: inherit;
                    font-weight: 600;
                    color: #fff;
                    background: #111;
                    border: 0;
                    border-radius: 0.4rem;
                    cursor: pointer;
                }
                button:hover { background: #333; }
                .error { margin: 0 0 1rem; color: #b00020; font-size: 0.9rem; }
            </style>
        </head>
        <body>
            <main>
                <h1>Mock OIDC</h1>
                <p id="context" class="note"></p>
                <p id="error" class="error" hidden></p>
                <form method="post">
                    <label for="username">Username</label>
                    <input id="username" name="username" autocomplete="username" placeholder="aldous" required>

                    <label for="email">Email</label>
                    <input id="email" name="email" type="email" autocomplete="email" placeholder="aldous@huxley.dev" required>

                    <details>
                        <summary>Advanced</summary>
                        <label for="userinfo">Additional userinfo (JSON)</label>
                        <textarea id="userinfo" name="userinfo" rows="5" placeholder='{"groups": ["admin"]}'></textarea>
                    </details>

                    <button type="submit">Sign in</button>
                </form>
            </main>
            <script>
                (function () {
                    const params = new URLSearchParams(window.location.search);
                    const fields = ["username", "email", "userinfo"];
                    const form = document.querySelector("form");

                    // Show the client and scope from the authorization request.
                    const client = params.get("client_id") || "unknown";
                    const scope = params.get("scope") || "openid email profile";
                    document.getElementById("context").textContent =
                        client + " · " + scope;

                    // Show an error passed back by the server.
                    const error = params.get("error");
                    if (error) {
                        const messages = {
                            invalid_userinfo: "The additional userinfo is not a valid JSON object."
                        };
                        const element = document.getElementById("error");
                        element.textContent = messages[error] || error;
                        element.hidden = false;
                    }

                    // Restore the last values.
                    for (const name of fields) {
                        const input = form.elements.namedItem(name);
                        if (!input) continue;
                        const saved = localStorage.getItem("vapor-oidc-mock:" + name);
                        if (saved !== null) {
                            input.value = saved;
                        }
                    }

                    // Keep the advanced section open when there is saved userinfo.
                    const userinfo = form.elements.namedItem("userinfo");
                    if (userinfo && userinfo.value) {
                        userinfo.closest("details").open = true;
                    }

                    // Remember the values for the next login.
                    form.addEventListener("submit", function () {
                        for (const name of fields) {
                            const input = form.elements.namedItem(name);
                            if (!input) continue;
                            localStorage.setItem("vapor-oidc-mock:" + name, input.value);
                        }
                    });
                })();
            </script>
        </body>
    </html>
    """

    static let errorPage = """
    <!doctype html>
    <html lang="en">
        <head>
            <meta charset="utf-8">
            <title>Mock OIDC error</title>
        </head>
        <body>
            <h1>Mock OIDC error</h1>
            <p>The authorization request is missing a redirect URI.</p>
        </body>
    </html>
    """
}
