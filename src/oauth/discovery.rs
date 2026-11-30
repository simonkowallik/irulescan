//! Where the keys of the authorization server are: its metadata (RFC 8414) or its OpenID
//! Connect configuration, both of which name the jwks_uri.

use axum::http::Uri;
use serde::Deserialize;

use super::check_key_url;
use super::fetch::Client;

/// Larger than any authorization server metadata document.
const MAX_METADATA_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    jwks_uri: Option<String>,
}

/// The metadata URLs of an issuer, in the order they are tried. RFC 8414 section 3.1 inserts
/// the well-known path between host and issuer path; OpenID Connect Discovery 1.0 appends it
/// (Keycloak, Entra ID); providers without an issuer path answer at the root (Auth0, Okta).
pub fn candidates(issuer: &Uri) -> Vec<String> {
    let scheme = issuer.scheme_str().unwrap_or("https");
    let authority = issuer.authority().map(|a| a.as_str()).unwrap_or_default();
    let path = issuer.path().trim_end_matches('/');
    let base = format!("{scheme}://{authority}");
    if path.is_empty() {
        vec![format!("{base}/.well-known/oauth-authorization-server"), format!("{base}/.well-known/openid-configuration")]
    } else {
        vec![
            format!("{base}/.well-known/oauth-authorization-server{path}"),
            format!("{base}/.well-known/openid-configuration{path}"),
            format!("{base}{path}/.well-known/openid-configuration"),
        ]
    }
}

async fn try_candidate(client: &Client, url: &str, issuer: &str) -> Result<Uri, String> {
    let uri: Uri = url.parse().map_err(|_| "not a valid URL".to_string())?;
    let body = client.get(&uri, MAX_METADATA_BYTES).await?;
    let metadata: Metadata = serde_json::from_slice(&body).map_err(|e| format!("not authorization server metadata: {e}"))?;
    // RFC 8414 section 3.3: metadata of another issuer must not be used
    if metadata.issuer != issuer {
        return Err(format!("the metadata is of the issuer {:?}", metadata.issuer));
    }
    let jwks_uri = metadata.jwks_uri.ok_or("the metadata names no jwks_uri")?;
    check_key_url(&jwks_uri, "the jwks_uri")
}

/// The jwks_uri of the first candidate that answers with metadata of exactly this issuer.
pub async fn jwks_uri(client: &Client, issuer: &str) -> Result<Uri, String> {
    let issuer_uri: Uri = issuer.parse().map_err(|_| format!("the issuer {issuer:?} is not a valid URL"))?;
    let mut failures = Vec::new();
    for url in candidates(&issuer_uri) {
        match try_candidate(client, &url, issuer).await {
            Ok(jwks_uri) => {
                tracing::debug!("discovered the jwks_uri {jwks_uri} at {url}");
                return Ok(jwks_uri);
            }
            Err(why) => failures.push(format!("{url}: {why}")),
        }
    }
    Err(format!("discovery failed: {}", failures.join("; ")))
}
