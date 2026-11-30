//! Optional authentication for the API and MCP servers: static bearer tokens, OAuth access
//! tokens (see the oauth module), or both. A static token is checked first and grants full
//! access; anything else is validated as an access token when OAuth is configured.
//!
//! Static tokens come from the environment variable IRULESCAN_AUTH_TOKEN (one token) and/or from a
//! file (one token per line, empty lines and lines starting with '#' are ignored, so a token
//! can be rotated by listing the old and the new one for a while). Without any token the
//! servers accept every request, as before.
//!
//! The token travels in the Authorization header: put TLS in front of a server that is
//! reachable from anything but the local machine.

use std::path::Path;
use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};

use crate::oauth::OAuth;
use crate::oauth::jwt::TokenError;

pub const TOKEN_ENV: &str = "IRULESCAN_AUTH_TOKEN";
/// Shorter tokens are accepted, with a warning in the log.
const RECOMMENDED_TOKEN_LENGTH: usize = 32;

#[derive(Clone)]
pub struct BearerAuth {
    tokens: Arc<Vec<String>>,
}

impl BearerAuth {
    /// Collects the configured tokens. Ok(None): authentication is not configured.
    pub fn from_config(token_file: Option<&Path>) -> Result<Option<Self>, String> {
        let mut tokens = Vec::new();
        match std::env::var(TOKEN_ENV) {
            Ok(value) => tokens.push(value.trim().to_string()),
            Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => return Err(format!("{TOKEN_ENV} is not valid UTF-8")),
        }
        if let Some(path) = token_file {
            let content = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read token file {}: {e}", path.display()))?;
            tokens.extend(content.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from));
        }
        Self::from_tokens(tokens, token_file.is_some())
    }

    fn from_tokens(tokens: Vec<String>, file_given: bool) -> Result<Option<Self>, String> {
        if tokens.iter().any(|t| t.is_empty()) {
            return Err(format!("{TOKEN_ENV} is set but empty"));
        }
        // What may appear in a Bearer credential (RFC 6750 token68), nothing that needs quoting
        if let Some(bad) = tokens.iter().find(|t| !t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))) {
            return Err(format!("a token of length {} contains characters other than A-Z a-z 0-9 - . _ ~ + / =", bad.len()));
        }
        if tokens.is_empty() {
            return if file_given { Err("the token file contains no token".to_string()) } else { Ok(None) };
        }
        Ok(Some(Self { tokens: Arc::new(tokens) }))
    }

    /// True when a token is shorter than recommended.
    pub fn has_short_token(&self) -> bool {
        self.tokens.iter().any(|t| t.len() < RECOMMENDED_TOKEN_LENGTH)
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    fn is_authorized(&self, headers: &HeaderMap) -> bool {
        let Some(value) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Some((scheme, credential)) = value.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("Bearer") {
            return false;
        }
        let credential = credential.trim();
        // every configured token is compared, whether or not an earlier one matched
        self.tokens.iter().fold(false, |ok, token| constant_time_eq(token.as_bytes(), credential.as_bytes()) | ok)
    }
}

/// Comparison whose duration does not depend on where the inputs differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..b.len() {
        // a shorter 'a' is padded with a byte that keeps the result false through the length check
        diff |= (a.get(i).copied().unwrap_or(0) ^ b[i]) as usize;
    }
    std::hint::black_box(diff) == 0
}

/// Why a request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No bearer credential at all.
    Missing,
    Invalid(TokenError),
    /// A valid access token without a required scope.
    InsufficientScope,
}

/// The authentication of a server: static tokens, OAuth, or both.
pub struct Auth {
    static_tokens: Option<BearerAuth>,
    oauth: Option<OAuth>,
}

impl Auth {
    /// None when neither is configured: every request is accepted.
    pub fn new(static_tokens: Option<BearerAuth>, oauth: Option<OAuth>) -> Option<Arc<Self>> {
        if static_tokens.is_none() && oauth.is_none() {
            return None;
        }
        Some(Arc::new(Self { static_tokens, oauth }))
    }

    pub fn static_tokens(&self) -> Option<&BearerAuth> {
        self.static_tokens.as_ref()
    }

    pub fn oauth(&self) -> Option<&OAuth> {
        self.oauth.as_ref()
    }

    pub async fn authorize(&self, headers: &HeaderMap) -> Result<(), AuthError> {
        let static_ok = || self.static_tokens.as_ref().is_some_and(|tokens| tokens.is_authorized(headers));
        let Some(oauth) = &self.oauth else {
            // static tokens only: exactly the behaviour of irulescan 3.0
            return if static_ok() { Ok(()) } else { Err(AuthError::Missing) };
        };
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(value) = values.next() else {
            return Err(AuthError::Missing);
        };
        // with two credentials there would be a question of which one counts
        if values.next().is_some() {
            return Err(AuthError::Invalid(TokenError::Malformed));
        }
        if static_ok() {
            return Ok(());
        }
        let value = value.to_str().map_err(|_| AuthError::Invalid(TokenError::Malformed))?;
        let (scheme, credential) = value.split_once(' ').unwrap_or((value, ""));
        // RFC 6750 section 3.1: a request without a bearer credential gets a challenge without error
        if !scheme.eq_ignore_ascii_case("Bearer") {
            return Err(AuthError::Missing);
        }
        let credential = credential.trim_matches([' ', '\t']);
        if credential.is_empty() {
            return Err(AuthError::Invalid(TokenError::Malformed));
        }
        match oauth.validate(credential).await {
            Ok(claims) => {
                // Debug formatting escapes control characters, so a claim cannot forge log lines
                tracing::debug!("accepted access token: sub {:?}, client {:?}", claims.sub, claims.client_id);
                Ok(())
            }
            Err(error) => {
                // only the fixed text: nothing of the token is logged
                tracing::info!("rejected access token: {}", error.description());
                Err(if error == TokenError::InsufficientScope { AuthError::InsufficientScope } else { AuthError::Invalid(error) })
            }
        }
    }

    /// The response to a refused request to `path` (RFC 6750 section 3, RFC 9728 section 5.1).
    pub fn challenge(&self, error: AuthError, path: &str) -> Response {
        let Some(oauth) = &self.oauth else {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer realm=\"irulescan\"")],
                "unauthorized: a valid bearer token is required\n",
            )
                .into_response();
        };
        let metadata = format!("resource_metadata=\"{}\"", oauth.resource().metadata_url(path));
        let scopes = oauth.scopes().join(" ");
        let scope = if scopes.is_empty() { String::new() } else { format!(", scope=\"{scopes}\"") };
        let (status, value, body) = match error {
            AuthError::Missing => (
                StatusCode::UNAUTHORIZED,
                format!("Bearer realm=\"irulescan\", {metadata}{scope}"),
                "unauthorized: a valid bearer token is required\n".to_string(),
            ),
            AuthError::Invalid(error) => (
                StatusCode::UNAUTHORIZED,
                format!(
                    "Bearer realm=\"irulescan\", error=\"invalid_token\", error_description=\"{}\", {metadata}{scope}",
                    error.description()
                ),
                format!("unauthorized: {}\n", error.description()),
            ),
            AuthError::InsufficientScope => (
                StatusCode::FORBIDDEN,
                format!(
                    "Bearer realm=\"irulescan\", error=\"insufficient_scope\", error_description=\"{}\"{scope}, {metadata}",
                    TokenError::InsufficientScope.description()
                ),
                format!("forbidden: {} ({scopes})\n", TokenError::InsufficientScope.description()),
            ),
        };
        // every part was checked at start to be a valid header value; should one not be, the
        // plain challenge is still correct
        let value = HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static("Bearer realm=\"irulescan\""));
        (status, [(header::WWW_AUTHENTICATE, value), (header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))], body)
            .into_response()
    }
}

async fn require_auth(State(auth): State<Arc<Auth>>, request: Request, next: Next) -> Response {
    match auth.authorize(request.headers()).await {
        Ok(()) => next.run(request).await,
        Err(error) => auth.challenge(error, request.uri().path()),
    }
}

/// Puts the routes of `router` behind the authentication when it is configured. Only the
/// routes: an unknown path answers 404 without a token.
pub fn protect(router: Router, auth: Option<Arc<Auth>>) -> Router {
    match auth {
        Some(auth) => router.route_layer(middleware::from_fn_with_state(auth, require_auth)),
        None => router,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(tokens: &[&str]) -> BearerAuth {
        BearerAuth::from_tokens(tokens.iter().map(|t| t.to_string()).collect(), false).unwrap().unwrap()
    }

    fn headers(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, value.parse().unwrap());
        h
    }

    #[test]
    fn accepts_only_configured_tokens() {
        let a = auth(&["first-token-0123456789", "second-token-0123456789"]);
        assert!(a.is_authorized(&headers("Bearer first-token-0123456789")));
        assert!(a.is_authorized(&headers("bearer second-token-0123456789")));
        assert!(a.is_authorized(&headers("Bearer  second-token-0123456789 ")));
        assert!(!a.is_authorized(&headers("Bearer first-token-012345678")));
        assert!(!a.is_authorized(&headers("Bearer first-token-01234567890")));
        assert!(!a.is_authorized(&headers("Bearer ")));
        assert!(!a.is_authorized(&headers("Basic first-token-0123456789")));
        assert!(!a.is_authorized(&headers("first-token-0123456789")));
        assert!(!a.is_authorized(&HeaderMap::new()));
    }

    #[test]
    fn rejects_unusable_configuration() {
        assert!(BearerAuth::from_tokens(vec![], false).unwrap().is_none());
        assert!(BearerAuth::from_tokens(vec![], true).is_err());
        assert!(BearerAuth::from_tokens(vec![String::new()], false).is_err());
        assert!(BearerAuth::from_tokens(vec!["has space".to_string()], false).is_err());
        assert!(BearerAuth::from_tokens(vec!["quote\"d".to_string()], false).is_err());
    }

    #[test]
    fn constant_time_eq_matches_plain_comparison() {
        for (a, b) in [("", ""), ("a", "a"), ("a", "b"), ("abc", "ab"), ("ab", "abc"), ("", "a"), ("a", "")] {
            assert_eq!(constant_time_eq(a.as_bytes(), b.as_bytes()), a == b, "{a:?} vs {b:?}");
        }
    }

    async fn oauth_auth(static_tokens: Option<BearerAuth>, scopes: &[&str]) -> Arc<Auth> {
        use crate::oauth::{keys, resource::ServerKind, testkeys};
        let store = keys::KeyStore::load(keys::KeySource::File(testkeys::dir().join("jwks.json"))).await.unwrap();
        Auth::new(static_tokens, Some(OAuth::for_tests(Arc::new(store), ServerKind::Mcp, scopes))).unwrap()
    }

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(crate::oauth::testkeys::dir().join(name)).unwrap().trim_end().to_string()
    }

    fn bearer(token: &str) -> HeaderMap {
        headers(&format!("Bearer {token}"))
    }

    #[tokio::test]
    async fn authorize_static_then_oauth() {
        const STATIC: &str = "static-token-0123456789abcdef0123";
        let both = oauth_auth(Some(auth(&[STATIC])), &["irulescan:scan"]).await;
        let oauth_only = oauth_auth(None, &["irulescan:scan"]).await;
        let static_only = Auth::new(Some(auth(&[STATIC])), None).unwrap();
        let valid = fixture("valid.jwt");

        assert_eq!(both.authorize(&bearer(STATIC)).await, Ok(()));
        assert_eq!(both.authorize(&bearer(&valid)).await, Ok(()));
        assert_eq!(both.authorize(&headers(&format!("bearer  {valid} "))).await, Ok(()));
        assert_eq!(oauth_only.authorize(&bearer(STATIC)).await, Err(AuthError::Invalid(TokenError::Malformed)));
        assert_eq!(oauth_only.authorize(&bearer(&valid)).await, Ok(()));
        assert_eq!(static_only.authorize(&bearer(STATIC)).await, Ok(()));
        assert_eq!(static_only.authorize(&bearer(&valid)).await, Err(AuthError::Missing));

        assert_eq!(both.authorize(&HeaderMap::new()).await, Err(AuthError::Missing));
        assert_eq!(both.authorize(&headers(&format!("Basic {STATIC}"))).await, Err(AuthError::Missing));
        assert_eq!(both.authorize(&headers("Bearer")).await, Err(AuthError::Invalid(TokenError::Malformed)));
        assert_eq!(both.authorize(&headers("Bearer   ")).await, Err(AuthError::Invalid(TokenError::Malformed)));
        assert_eq!(both.authorize(&bearer(&fixture("expired.jwt"))).await, Err(AuthError::Invalid(TokenError::Expired)));
        assert_eq!(both.authorize(&bearer(&fixture("no-scope.jwt"))).await, Err(AuthError::InsufficientScope));
        assert_eq!(both.authorize(&bearer(&fixture("unknown-kid.jwt"))).await, Err(AuthError::Invalid(TokenError::UnknownKey)));
        // a static token does not get in next to a second header
        let mut two = bearer(STATIC);
        two.append(header::AUTHORIZATION, format!("Bearer {valid}").parse().unwrap());
        assert_eq!(both.authorize(&two).await, Err(AuthError::Invalid(TokenError::Malformed)));
        let mut binary = HeaderMap::new();
        binary.insert(header::AUTHORIZATION, HeaderValue::from_bytes(b"Bearer \xff").unwrap());
        assert_eq!(both.authorize(&binary).await, Err(AuthError::Invalid(TokenError::Malformed)));
    }

    async fn challenge_of(auth: &Auth, error: AuthError, path: &str) -> (StatusCode, String, String) {
        let response = auth.challenge(error, path);
        let status = response.status();
        let value = response.headers().get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap().to_string();
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        (status, value, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn challenges() {
        const ROOT: &str = "resource_metadata=\"http://127.0.0.1:8000/.well-known/oauth-protected-resource\"";
        const MCP: &str = "resource_metadata=\"http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp\"";
        let scoped = oauth_auth(None, &["irulescan:scan", "b"]).await;
        assert_eq!(
            challenge_of(&scoped, AuthError::Missing, "/mcp").await,
            (StatusCode::UNAUTHORIZED, format!("Bearer realm=\"irulescan\", {MCP}, scope=\"irulescan:scan b\""), "unauthorized: a valid bearer token is required\n".into())
        );
        assert_eq!(
            challenge_of(&scoped, AuthError::Invalid(TokenError::Expired), "/").await,
            (
                StatusCode::UNAUTHORIZED,
                format!("Bearer realm=\"irulescan\", error=\"invalid_token\", error_description=\"the access token has expired\", {ROOT}, scope=\"irulescan:scan b\""),
                "unauthorized: the access token has expired\n".into()
            )
        );
        assert_eq!(
            challenge_of(&scoped, AuthError::InsufficientScope, "/mcp").await,
            (
                StatusCode::FORBIDDEN,
                format!("Bearer realm=\"irulescan\", error=\"insufficient_scope\", error_description=\"the access token lacks a required scope\", scope=\"irulescan:scan b\", {MCP}"),
                "forbidden: the access token lacks a required scope (irulescan:scan b)\n".into()
            )
        );
        let unscoped = oauth_auth(None, &[]).await;
        assert_eq!(challenge_of(&unscoped, AuthError::Missing, "/").await.1, format!("Bearer realm=\"irulescan\", {ROOT}"));
        assert_eq!(
            challenge_of(&unscoped, AuthError::Invalid(TokenError::Malformed), "/").await.1,
            format!("Bearer realm=\"irulescan\", error=\"invalid_token\", error_description=\"the access token is malformed\", {ROOT}")
        );
        let static_only = Auth::new(Some(auth(&["t"])), None).unwrap();
        assert_eq!(
            challenge_of(&static_only, AuthError::Missing, "/mcp").await,
            (StatusCode::UNAUTHORIZED, "Bearer realm=\"irulescan\"".into(), "unauthorized: a valid bearer token is required\n".into())
        );
    }

    #[test]
    fn short_tokens_are_flagged() {
        assert!(auth(&["short"]).has_short_token());
        assert!(!auth(&["0123456789abcdef0123456789abcdef"]).has_short_token());
    }
}
