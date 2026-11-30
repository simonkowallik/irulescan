//! OAuth 2.1 resource server: the servers accept JWT access tokens of one authorization
//! server (RFC 9068), publish protected resource metadata (RFC 9728) and answer with the
//! challenges of RFC 6750 and the MCP authorization specification.

pub mod base64url;
pub mod discovery;
pub mod fetch;
pub mod jwk;
pub mod jwt;
pub mod keys;
pub mod resource;

#[cfg(test)]
pub mod testkeys;
#[cfg(test)]
mod nettests;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::Uri;
use clap::Args;

use keys::{KeySource, KeyStore};
use resource::{PublicUrl, Resource, ServerKind};

/// The OAuth options of both servers.
#[derive(Args, Debug, Clone, Default)]
pub struct OAuthArgs {
    /// Accept OAuth 2.1 access tokens (JWT) of this authorization server, eg.
    /// https://idp.example.com/realms/main. Compared exactly with the "iss" claim of a token.
    /// Requires --public-url.
    #[arg(long, env = "IRULESCAN_OAUTH_ISSUER", value_name = "URL", requires = "public_url")]
    pub oauth_issuer: Option<String>,

    /// Audiences ("aud") a token is accepted with, instead of the public URL (and the public URL
    /// with /mcp for mcpserver). Entra ID: the application ID URI (api://...) or the client ID.
    #[arg(long, env = "IRULESCAN_OAUTH_AUDIENCE", value_delimiter = ',', value_name = "AUD,AUD", requires = "oauth_issuer")]
    pub oauth_audience: Vec<String>,

    /// Scopes a token must carry, all of them (exact names). Advertised in the resource metadata
    /// and in challenges.
    #[arg(long, env = "IRULESCAN_OAUTH_SCOPES", value_delimiter = ',', value_name = "SCOPE,SCOPE", requires = "oauth_issuer")]
    pub oauth_scopes: Vec<String>,

    /// Read the keys of the authorization server from this JWK Set file instead of fetching them.
    /// The file is read again for a token with an unknown key and every hour.
    #[arg(long, env = "IRULESCAN_OAUTH_JWKS_FILE", value_name = "FILE", requires = "oauth_issuer", conflicts_with = "oauth_jwks_uri")]
    pub oauth_jwks_file: Option<PathBuf>,

    /// Fetch the keys of the authorization server from this URL instead of the jwks_uri its
    /// metadata names (by default the metadata is discovered from the issuer).
    #[arg(long, env = "IRULESCAN_OAUTH_JWKS_URI", value_name = "URL", requires = "oauth_issuer")]
    pub oauth_jwks_uri: Option<String>,

    /// Trust the CA certificates of this PEM file, instead of the built-in Mozilla roots, for
    /// the connections to the authorization server.
    #[arg(long, env = "IRULESCAN_OAUTH_CA_FILE", value_name = "FILE", requires = "oauth_issuer", conflicts_with = "oauth_jwks_file")]
    pub oauth_ca_file: Option<PathBuf>,
}

/// Printable ASCII without what would end or escape a quoted-string in WWW-Authenticate.
fn check_token_value(value: &str, what: &str) -> Result<(), String> {
    if value.is_empty() || !value.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'"' && b != b'\\') {
        return Err(format!("{what} {value:?} must be printable ASCII without spaces, quotes or backslashes"));
    }
    Ok(())
}

/// An issuer URL: https, or http to this machine; no query or fragment. Kept as given (the
/// issuer is compared as a string, some end with a slash).
pub fn check_url(value: &str, what: &str) -> Result<Uri, String> {
    if value.contains('?') {
        return Err(format!("{what} {value:?}: must not contain a query"));
    }
    check_key_url(value, what)
}

/// A URL keys or metadata are fetched from: as an issuer URL, but a query is allowed (Entra ID
/// names jwks_uri with ?appid= for applications with their own signing keys).
pub fn check_key_url(value: &str, what: &str) -> Result<Uri, String> {
    let invalid = |why: &str| format!("{what} {value:?}: {why}");
    check_token_value(value, what)?;
    if value.contains('#') || value.contains('@') {
        return Err(invalid("must not contain a fragment or a user name"));
    }
    let uri: Uri = value.parse().map_err(|_| invalid("is not a valid URL"))?;
    let host = uri.host().ok_or_else(|| invalid("has no host"))?.to_ascii_lowercase();
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if resource::is_loopback(&host) => {}
        _ => return Err(invalid("must use https (http only for localhost, 127.0.0.0/8 and [::1])")),
    }
    if host.is_empty() {
        return Err(invalid("has no host"));
    }
    Ok(uri)
}

fn unix_time() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The validation of access tokens, configured once at start.
pub struct OAuth {
    policy: jwt::Policy,
    keys: Arc<KeyStore>,
    resource: Resource,
    now: fn() -> i64,
}

impl OAuth {
    /// Ok(None): OAuth is not configured. The keys are loaded here, so a wrong configuration
    /// stops the server at start.
    pub async fn from_args(args: &OAuthArgs, public_url: Option<&PublicUrl>, kind: ServerKind) -> Result<Option<Self>, String> {
        let Some(issuer) = &args.oauth_issuer else {
            return Ok(None);
        };
        // clap requires it already; checked again so that this function stands on its own
        let public_url = public_url.ok_or("--oauth-issuer requires --public-url")?;
        check_url(issuer, "the issuer")?;
        for scope in &args.oauth_scopes {
            check_token_value(scope, "the scope")?;
            // MCP authorization 2026-07-28: a refresh token scope is the client's business
            if scope == "offline_access" {
                return Err("offline_access cannot be a required scope".to_string());
            }
        }
        for audience in &args.oauth_audience {
            check_token_value(audience, "the audience")?;
        }
        let resource = Resource::new(public_url, kind, issuer, &args.oauth_scopes)?;
        let audiences = if args.oauth_audience.is_empty() { resource.default_audiences() } else { args.oauth_audience.clone() };
        let source = match (&args.oauth_jwks_file, &args.oauth_jwks_uri) {
            (Some(path), _) => KeySource::File(path.clone()),
            (None, configured) => {
                let client = Arc::new(fetch::Client::new(args.oauth_ca_file.as_deref())?);
                let url = match configured {
                    Some(url) => check_key_url(url, "the JWKS URI")?,
                    None => discovery::jwks_uri(&client, issuer).await.map_err(|e| format!("cannot find the keys of {issuer}: {e}"))?,
                };
                KeySource::Url { url, client }
            }
        };
        let keys = Arc::new(KeyStore::load(source).await?);
        keys.spawn_periodic();
        let policy = jwt::Policy { issuer: issuer.clone(), audiences, scopes: args.oauth_scopes.clone() };
        Ok(Some(Self { policy, keys, resource, now: unix_time }))
    }

    /// Validates a bearer token; a token whose key is unknown makes the keys reload first.
    pub async fn validate(&self, token: &str) -> Result<jwt::Claims, jwt::TokenError> {
        let unverified = jwt::parse(token)?;
        match jwt::verify_signature(&unverified, &self.keys.current()) {
            Err(jwt::TokenError::UnknownKey) => {
                jwt::verify_signature(&unverified, &self.keys.refresh_for_unknown_key().await)?;
            }
            result => result?,
        }
        jwt::check_claims(&unverified, &self.policy, (self.now)())
    }

    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    pub fn issuer(&self) -> &str {
        &self.policy.issuer
    }

    pub fn scopes(&self) -> &[String] {
        &self.policy.scopes
    }

    /// One line for the start-up log.
    pub fn describe(&self) -> String {
        let scopes = if self.policy.scopes.is_empty() { "none".to_string() } else { self.policy.scopes.join(" ") };
        format!(
            "OAuth access tokens from {} for audience {}, scopes {scopes}, keys from {} ({} keys)",
            self.policy.issuer,
            self.policy.audiences.join(", "),
            self.keys.source(),
            self.keys.current().len()
        )
    }

    #[cfg(test)]
    pub fn for_tests(keys: Arc<KeyStore>, kind: ServerKind, scopes: &[&str]) -> Self {
        let public_url: PublicUrl = "http://127.0.0.1:8000".parse().unwrap();
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let resource = Resource::new(&public_url, kind, testkeys::ISSUER, &scopes).unwrap();
        let policy = jwt::Policy { issuer: testkeys::ISSUER.to_string(), audiences: vec![testkeys::AUDIENCE.to_string()], scopes };
        Self { policy, keys, resource, now: || testkeys::NOW }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// rustls defaults to aws-lc-rs, which needs cmake and a different C build: only ring is wanted.
    #[test]
    fn cargo_lock_has_no_aws_lc() {
        let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
        let names: Vec<&str> = lock.lines().filter_map(|l| l.strip_prefix("name = \"")).collect();
        assert!(names.contains(&"ring\""), "Cargo.lock lists packages as name = \"...\"");
        assert!(!names.iter().any(|n| n.starts_with("aws-lc")), "aws-lc in Cargo.lock");
    }

    #[test]
    fn url_rule() {
        for ok in ["https://idp.example.com", "https://idp.example.com/", "https://idp.example.com/realms/r", "http://127.0.0.1:8080/realms/r", "http://localhost/x", "http://[::1]:1"] {
            assert!(check_url(ok, "the issuer").is_ok(), "{ok}");
        }
        assert!(check_key_url("https://login.example.com/t/discovery/v2.0/keys?appid=x", "the JWKS URI").is_ok());
        assert!(check_key_url("https://login.example.com/keys#x", "the JWKS URI").is_err());
        assert!(check_key_url("http://login.example.com/keys", "the JWKS URI").is_err());
        for bad in ["", "idp.example.com", "http://idp.example.com", "ftp://idp.example.com", "https://idp.example.com/?a", "https://idp.example.com/#a", "https://u@idp.example.com", "https://idp example.com", "https://idp.example.com/\"", "https:///x"] {
            assert!(check_url(bad, "the issuer").is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn configuration_errors() {
        let url: PublicUrl = "https://irulescan.example.com".parse().unwrap();
        let jwks = Some(testkeys::dir().join("jwks.json"));
        let args = |f: &dyn Fn(&mut OAuthArgs)| {
            let mut a = OAuthArgs { oauth_issuer: Some("https://issuer.test".into()), oauth_jwks_file: jwks.clone(), ..Default::default() };
            f(&mut a);
            a
        };
        assert!(OAuth::from_args(&OAuthArgs::default(), Some(&url), ServerKind::Api).await.unwrap().is_none());
        let oauth = OAuth::from_args(&args(&|_| {}), Some(&url), ServerKind::Mcp).await.unwrap().unwrap();
        assert_eq!(oauth.policy.audiences, ["https://irulescan.example.com", "https://irulescan.example.com/", "https://irulescan.example.com/mcp"]);
        assert!(oauth.describe().contains("(4 keys)"));
        let oauth = OAuth::from_args(&args(&|a| a.oauth_audience = vec!["api://x".into()]), Some(&url), ServerKind::Api).await.unwrap().unwrap();
        assert_eq!(oauth.policy.audiences, ["api://x"]);
        for bad in [
            args(&|a| a.oauth_scopes = vec!["offline_access".into()]),
            args(&|a| a.oauth_scopes = vec!["a b".into()]),
            args(&|a| a.oauth_scopes = vec!["a\"b".into()]),
            args(&|a| a.oauth_scopes = vec![String::new()]),
            args(&|a| a.oauth_audience = vec!["a\\b".into()]),
            args(&|a| a.oauth_issuer = Some("http://issuer.test".into())),
            args(&|a| a.oauth_jwks_file = Some("/nonexistent".into())),
        ] {
            assert!(OAuth::from_args(&bad, Some(&url), ServerKind::Api).await.is_err(), "{bad:?}");
        }
        assert!(OAuth::from_args(&args(&|_| {}), None, ServerKind::Api).await.is_err());
    }
}
