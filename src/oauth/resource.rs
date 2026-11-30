//! The public URL of a server and what is derived from it: the resource identifiers, the
//! protected resource metadata (RFC 9728) and the URLs of it that challenges point to.

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use axum::{
    Router,
    http::{HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;

use crate::hostcheck::strict_authority;

/// The path of the metadata of the resource at the root (RFC 9728 section 3.1).
pub const METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
/// The path of the metadata of the MCP endpoint "/mcp": the well-known path with the resource path appended.
pub const MCP_METADATA_PATH: &str = "/.well-known/oauth-protected-resource/mcp";

/// The origin clients use to reach the server (--public-url), eg. "https://irulescan.example.com".
/// Always in normal form: lowercase scheme and host, default port dropped, no trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicUrl {
    /// "scheme://host[:port]"
    url: String,
    /// "host[:port]", as it appears in a Host header
    authority: String,
}

impl PublicUrl {
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// "host[:port]" for the allowed hosts: the port is only there when it is not the default of
    /// the scheme, which is how clients send it in the Host header.
    pub fn host(&self) -> &str {
        &self.authority
    }
}

/// Plain http is only for a server that is reached on the same machine.
pub fn is_loopback(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Ipv4Addr::is_loopback(&ip),
        Ok(ip) => ip.to_canonical().is_loopback(),
        Err(_) => false,
    }
}

impl FromStr for PublicUrl {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let value = value.trim();
        let invalid = |why: &str| format!("{why}: {value:?}");
        // checked on the text: the URI parser is more lenient about where these may appear
        if value.contains('?') || value.contains('#') {
            return Err(invalid("a public URL must not contain a query or fragment"));
        }
        if value.contains('@') {
            return Err(invalid("a public URL must not contain a user name or password"));
        }
        let uri: Uri = value.parse().map_err(|_| invalid("not a valid URL, expected scheme://host[:port]"))?;
        let scheme = uri.scheme_str().map(str::to_ascii_lowercase).ok_or_else(|| invalid("a public URL needs a scheme (https://...)"))?;
        if scheme != "https" && scheme != "http" {
            return Err(invalid("the scheme of a public URL must be https (or http for localhost)"));
        }
        let authority = uri.authority().and_then(|a| strict_authority(a.as_str())).ok_or_else(|| invalid("a public URL needs a valid host and port"))?;
        if !matches!(uri.path(), "" | "/") {
            // a path prefix would need every route and every metadata URL to know it
            return Err(invalid("a public URL must not contain a path (a path prefix is not supported)"));
        }
        let host = authority.host().to_ascii_lowercase();
        if host.is_empty() {
            return Err(invalid("a public URL needs a host"));
        }
        if scheme == "http" && !is_loopback(&host) {
            return Err(invalid("a public URL must use https, http is only accepted for localhost, 127.0.0.0/8 and [::1]"));
        }
        let default = if scheme == "https" { 443 } else { 80 };
        let port = match authority.port_u16() {
            Some(0) => return Err(invalid("port 0 is not a usable port")),
            Some(port) if port != default => Some(port),
            _ => None,
        };
        let authority = match port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        Ok(Self { url: format!("{scheme}://{authority}"), authority })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKind {
    Api,
    Mcp,
}

/// Key order as in RFC 9728 section 2, fixed by the struct.
#[derive(Serialize)]
struct Metadata<'a> {
    resource: &'a str,
    authorization_servers: [&'a str; 1],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    scopes_supported: &'a [String],
    bearer_methods_supported: [&'static str; 1],
    resource_name: &'static str,
}

/// What a server publishes about itself as an OAuth protected resource.
#[derive(Debug, Clone)]
pub struct Resource {
    public_url: PublicUrl,
    kind: ServerKind,
    /// (path, JSON document) of every metadata route
    documents: Vec<(&'static str, String)>,
}

impl Resource {
    pub fn new(public_url: &PublicUrl, kind: ServerKind, issuer: &str, scopes: &[String]) -> Result<Self, String> {
        let document = |resource: &str| {
            let metadata = Metadata {
                resource,
                authorization_servers: [issuer],
                scopes_supported: scopes,
                bearer_methods_supported: ["header"],
                resource_name: "irulescan",
            };
            serde_json::to_string(&metadata).map_err(|e| format!("cannot write the resource metadata: {e}"))
        };
        let base = public_url.as_str();
        let mut documents = vec![(METADATA_PATH, document(base)?)];
        if kind == ServerKind::Mcp {
            documents.push((MCP_METADATA_PATH, document(&format!("{base}/mcp"))?));
        }
        Ok(Self { public_url: public_url.clone(), kind, documents })
    }

    pub fn public_url(&self) -> &PublicUrl {
        &self.public_url
    }

    /// The audiences a token for this server is accepted with when --oauth-audience is not given.
    /// The resource identifiers with and without a trailing slash, as clients spell the
    /// resource parameter differently (RFC 8707).
    pub fn default_audiences(&self) -> Vec<String> {
        let base = self.public_url.as_str();
        let mut audiences = vec![base.to_string(), format!("{base}/")];
        if self.kind == ServerKind::Mcp {
            audiences.push(format!("{base}/mcp"));
        }
        audiences
    }

    /// The metadata URL a challenge for a request to `path` names (RFC 9728 section 5.1).
    pub fn metadata_url(&self, path: &str) -> String {
        let is_mcp = self.kind == ServerKind::Mcp && (path == "/mcp" || path.starts_with("/mcp/"));
        let metadata_path = if is_mcp { MCP_METADATA_PATH } else { METADATA_PATH };
        format!("{}{metadata_path}", self.public_url.as_str())
    }

    /// The metadata routes. They hold only public configuration and need neither a token nor an
    /// allowed Host or Origin: browser-based clients fetch them cross-origin.
    pub fn routes(&self) -> Router {
        self.documents.iter().fold(Router::new(), |router, (path, document)| {
            let document = document.clone();
            // get() answers HEAD too, without the body
            router.route(path, get(move || metadata_response(document.clone())).options(metadata_preflight))
        })
    }
}

async fn metadata_response(document: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600")),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*")),
        ],
        document,
    )
        .into_response()
}

async fn metadata_preflight() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, HEAD, OPTIONS"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "*"),
            (header::ACCESS_CONTROL_MAX_AGE, "86400"),
        ],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> Result<PublicUrl, String> {
        value.parse()
    }

    #[test]
    fn normalises() {
        for (input, url, host) in [
            ("https://irulescan.example.com", "https://irulescan.example.com", "irulescan.example.com"),
            ("HTTPS://X.example:443/", "https://x.example", "x.example"),
            ("https://x.example:8443", "https://x.example:8443", "x.example:8443"),
            ("  https://x.example/  ", "https://x.example", "x.example"),
            ("http://localhost:8000", "http://localhost:8000", "localhost:8000"),
            ("http://127.0.0.1:80/", "http://127.0.0.1", "127.0.0.1"),
            ("http://127.1.2.3:9000", "http://127.1.2.3:9000", "127.1.2.3:9000"),
            ("http://[::1]:8000", "http://[::1]:8000", "[::1]:8000"),
            ("https://[2001:db8::1]", "https://[2001:db8::1]", "[2001:db8::1]"),
            ("http://LOCALHOST", "http://localhost", "localhost"),
        ] {
            let parsed = parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!((parsed.as_str(), parsed.host()), (url, host), "{input}");
        }
    }

    #[test]
    fn rejects() {
        for input in [
            "",
            "irulescan.example.com",
            "//irulescan.example.com",
            "https://",
            "ftp://x.example",
            "https://x.example/prefix",
            "https://x.example/prefix/",
            "https://x.example//",
            "https://x.example?a=b",
            "https://x.example/?",
            "https://x.example#frag",
            "https://user@x.example",
            "https://user:pw@x.example",
            "http://x.example",
            "http://192.0.2.1",
            "http://localhost.example",
            "https://x.example:0",
            "https://x.example:99999",
            "https://bad host",
        ] {
            assert!(parse(input).is_err(), "{input:?} must be rejected");
        }
    }

    #[test]
    fn metadata_documents() {
        let url = parse("https://irulescan.example.com").unwrap();
        let scopes = vec!["irulescan:scan".to_string()];
        let mcp = Resource::new(&url, ServerKind::Mcp, "https://idp.example.com/realms/r", &scopes).unwrap();
        assert_eq!(mcp.documents.len(), 2);
        assert_eq!(
            mcp.documents[1],
            (
                MCP_METADATA_PATH,
                r#"{"resource":"https://irulescan.example.com/mcp","authorization_servers":["https://idp.example.com/realms/r"],"scopes_supported":["irulescan:scan"],"bearer_methods_supported":["header"],"resource_name":"irulescan"}"#.to_string()
            )
        );
        assert!(mcp.documents[0].1.starts_with(r#"{"resource":"https://irulescan.example.com","#));
        assert_eq!(mcp.default_audiences(), ["https://irulescan.example.com", "https://irulescan.example.com/", "https://irulescan.example.com/mcp"]);
        assert_eq!(mcp.metadata_url("/mcp"), "https://irulescan.example.com/.well-known/oauth-protected-resource/mcp");
        assert_eq!(mcp.metadata_url("/"), "https://irulescan.example.com/.well-known/oauth-protected-resource");

        let api = Resource::new(&url, ServerKind::Api, "https://idp.example.com/", &[]).unwrap();
        assert_eq!(
            api.documents,
            vec![(
                METADATA_PATH,
                r#"{"resource":"https://irulescan.example.com","authorization_servers":["https://idp.example.com/"],"bearer_methods_supported":["header"],"resource_name":"irulescan"}"#.to_string()
            )]
        );
        assert_eq!(api.default_audiences(), ["https://irulescan.example.com", "https://irulescan.example.com/"]);
        assert_eq!(api.metadata_url("/mcp"), "https://irulescan.example.com/.well-known/oauth-protected-resource");
    }
}
