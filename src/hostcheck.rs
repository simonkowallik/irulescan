//! Host and Origin checks, shared by the API server and the MCP server.
//!
//! A web page can reach a server on the local machine through the user's browser (DNS
//! rebinding, cross-origin requests). Checking the Host and Origin headers stops that.
//!
//! The MCP server leaves the check to rmcp and only uses this module to validate the
//! configured entries and to name the loopback hosts. The API server uses [Policy] as
//! middleware. The matching rules mirror rmcp 3.12 (streamable_http_server/tower.rs) so that
//! the same entry means the same on both servers:
//! - Host is compared case-insensitively with IPv6 brackets stripped; an entry without a port
//!   matches any port, an entry with a port only that port.
//! - An origin entry is "scheme://host[:port]", "scheme://host:*" or "null"; one without a
//!   port matches any port (as in rmcp 3.12).
//! - A request without an Origin header passes the Origin check.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode, Uri, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};

/// Names a client on the same machine uses, always accepted as Host on a loopback listener.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

pub fn loopback_hosts() -> [&'static str; 3] {
    LOOPBACK_HOSTS
}

/// A host name or address with an optional port. The host is lowercase, without brackets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPort {
    host: String,
    port: Option<u16>,
}

impl HostPort {
    fn new(host: &str, port: Option<u16>) -> Self {
        Self { host: host.trim_matches('[').trim_matches(']').to_ascii_lowercase(), port }
    }

    /// Does the Host header value "actual" match this allow-list entry?
    fn allows(&self, actual: &HostPort) -> bool {
        self.host == actual.host && self.port.is_none_or(|port| actual.port == Some(port))
    }
}

impl std::fmt::Display for HostPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bracket = self.host.contains(':');
        if bracket {
            write!(f, "[{}]", self.host)?;
        } else {
            write!(f, "{}", self.host)?;
        }
        match self.port {
            Some(port) => write!(f, ":{port}"),
            None => Ok(()),
        }
    }
}

/// Parses "host", "host:port" or "[v6]" / "[v6]:port". The http crate accepts a port that is not
/// a number and drops it, which would turn "host:80a" into "any port".
pub fn strict_authority(text: &str) -> Option<Authority> {
    let authority = Authority::try_from(text).ok().filter(|a| !a.host().is_empty())?;
    let after_host = match text.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map(|(_, after)| after)?,
        None => text.find(':').map_or("", |i| &text[i..]),
    };
    if after_host.is_empty() {
        return Some(authority);
    }
    // what follows the host must be ":" and the port, and the crate must have understood it
    let digits = after_host.strip_prefix(':')?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && authority.port_u16().is_some()).then_some(authority)
}

/// An allow-list entry: "host", "host:port", "[v6]:port" or a bare IPv6 address.
fn parse_allowed_host(entry: &str) -> Option<HostPort> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    if let Some(authority) = strict_authority(entry) {
        // userinfo has no place in a Host value
        if entry.contains('@') {
            return None;
        }
        return Some(HostPort::new(authority.host(), authority.port_u16()));
    }
    // "::1" without brackets is not an authority, but a natural way to write the address
    entry.parse::<Ipv6Addr>().ok().map(|_| HostPort::new(entry, None))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    Null,
    Tuple { scheme: String, host: String, port: Option<u16> },
}

fn parse_origin(value: &str) -> Option<Origin> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.eq_ignore_ascii_case("null") {
        return Some(Origin::Null);
    }
    let uri = Uri::try_from(value).ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let host = HostPort::new(authority.host(), authority.port_u16());
    Some(Origin::Tuple { scheme, host: host.host, port: host.port })
}

/// The port a scheme implies when an origin leaves it out (RFC 6454 section 4).
fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedPort {
    /// ":*"
    Any,
    /// No port in the entry: matches any port, like rmcp 3.12.
    Unspecified,
    Exact(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowedOrigin {
    Null,
    Tuple { scheme: String, host: String, port: AllowedPort },
}

fn parse_allowed_origin(entry: &str) -> Option<AllowedOrigin> {
    let entry = entry.trim();
    if let Some(base) = entry.strip_suffix(":*") {
        let Origin::Tuple { scheme, host, port: None } = parse_origin(base)? else {
            return None;
        };
        return Some(AllowedOrigin::Tuple { scheme, host, port: AllowedPort::Any });
    }
    Some(match parse_origin(entry)? {
        Origin::Null => AllowedOrigin::Null,
        Origin::Tuple { scheme, host, port } => AllowedOrigin::Tuple {
            scheme,
            host,
            port: port.map_or(AllowedPort::Unspecified, AllowedPort::Exact),
        },
    })
}

impl AllowedOrigin {
    fn allows(&self, origin: &Origin) -> bool {
        match (self, origin) {
            (AllowedOrigin::Null, Origin::Null) => true,
            (
                AllowedOrigin::Tuple { scheme: a_scheme, host: a_host, port: a_port },
                Origin::Tuple { scheme, host, port },
            ) => {
                a_scheme == scheme
                    && a_host == host
                    && match a_port {
                        AllowedPort::Any | AllowedPort::Unspecified => true,
                        AllowedPort::Exact(allowed) => port.or_else(|| default_port(scheme)) == Some(*allowed),
                    }
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for AllowedOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AllowedOrigin::Null => write!(f, "null"),
            AllowedOrigin::Tuple { scheme, host, port } => {
                let host = HostPort { host: host.clone(), port: None };
                match port {
                    AllowedPort::Any => write!(f, "{scheme}://{host}:*"),
                    AllowedPort::Unspecified => write!(f, "{scheme}://{host}"),
                    AllowedPort::Exact(port) => write!(f, "{scheme}://{host}:{port}"),
                }
            }
        }
    }
}

/// An origin is the same origin as the page when host and port equal the Host header's. The
/// scheme is not compared: TLS ends in front of the server, which only sees http.
fn is_same_origin(origin: &Origin, host: &HostPort) -> bool {
    match origin {
        Origin::Null => false,
        Origin::Tuple { scheme, host: origin_host, port } => {
            *origin_host == host.host && port.or_else(|| default_port(scheme)) == host.port.or_else(|| default_port(scheme))
        }
    }
}

/// Accepted Host values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hosts {
    Any,
    List(Vec<HostPort>),
}

/// Accepted Origin values (beside the same origin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origins {
    Any,
    List(Vec<AllowedOrigin>),
}

/// Entries that are only blank (a trailing comma, an empty environment variable) are ignored.
fn entries(list: &[String]) -> impl Iterator<Item = &str> {
    list.iter().map(|e| e.trim()).filter(|e| !e.is_empty())
}

/// Validates --allowed-hosts: "*" accepts any host, every other entry must be a host name or
/// address with an optional port. rmcp skips entries it cannot parse, so a typo would go
/// unnoticed there.
pub fn parse_hosts(list: &[String]) -> Result<Hosts, String> {
    let mut hosts = Vec::new();
    let mut any = false;
    for entry in entries(list) {
        if entry == "*" {
            any = true;
            continue;
        }
        match parse_allowed_host(entry) {
            Some(host) => hosts.push(host),
            None => {
                return Err(format!(
                    "invalid entry {entry:?} in --allowed-hosts: expected a host name or address with an optional port (eg. api.example.com or api.example.com:8443)"
                ));
            }
        }
    }
    Ok(if any { Hosts::Any } else { Hosts::List(hosts) })
}

/// Validates --allowed-origins: "*", "null" or "scheme://host[:port]" ("scheme://host:*" for any port).
pub fn parse_origins(list: &[String]) -> Result<Origins, String> {
    let mut origins = Vec::new();
    let mut any = false;
    for entry in entries(list) {
        if entry == "*" {
            any = true;
            continue;
        }
        match parse_allowed_origin(entry) {
            Some(origin) => origins.push(origin),
            None => {
                return Err(format!(
                    "invalid entry {entry:?} in --allowed-origins: expected scheme://host[:port] (eg. https://app.example.com), scheme://host:* or null"
                ));
            }
        }
    }
    Ok(if any { Origins::Any } else { Origins::List(origins) })
}

/// Why a request is refused.
#[derive(Debug, PartialEq, Eq)]
enum Rejection {
    InvalidHost,
    MissingHost,
    HostNotAllowed,
    InvalidOrigin,
    OriginNotAllowed,
}

impl Rejection {
    // Same texts as rmcp, so that both servers answer alike.
    fn parts(&self) -> (StatusCode, &'static str) {
        match self {
            Rejection::InvalidHost => (StatusCode::BAD_REQUEST, "Bad Request: Invalid Host header"),
            Rejection::MissingHost => (StatusCode::BAD_REQUEST, "Bad Request: missing Host header"),
            Rejection::HostNotAllowed => (StatusCode::FORBIDDEN, "Forbidden: Host header is not allowed"),
            Rejection::InvalidOrigin => (StatusCode::FORBIDDEN, "Forbidden: Invalid Origin header"),
            Rejection::OriginNotAllowed => (StatusCode::FORBIDDEN, "Forbidden: Origin header is not allowed"),
        }
    }
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        let (status, text) = self.parts();
        // the header values are not logged: they come from the client
        tracing::warn!("rejected request: {text}");
        (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], format!("{text}\n")).into_response()
    }
}

/// What the API server accepts as Host and Origin.
#[derive(Debug, Clone)]
pub struct Policy {
    hosts: Hosts,
    origins: Origins,
}

impl Policy {
    /// The policy of the API server, depending on where it listens.
    ///
    /// On a loopback address a web page of the user's browser can reach the server, so only
    /// the loopback names, the entries and the public host are accepted as Host, and an Origin
    /// must be the same origin or listed. On any other address the server is meant to be
    /// reached by name from elsewhere: without entries nothing is restricted (the operator
    /// has not said which names are right), with entries the restriction applies.
    /// "*" lifts a restriction in both cases. The same origin always passes.
    pub fn for_apiserver(
        listen: SocketAddr,
        allowed_hosts: &[String],
        allowed_origins: &[String],
        public_host: Option<&str>,
    ) -> Result<Self, String> {
        let loopback = listen.ip().to_canonical().is_loopback();
        let hosts = match parse_hosts(allowed_hosts)? {
            Hosts::List(given) if !loopback && given.is_empty() => Hosts::Any,
            Hosts::List(given) => {
                let mut list: Vec<HostPort> = LOOPBACK_HOSTS.iter().filter_map(|h| parse_allowed_host(h)).collect();
                list.extend(given);
                if let Some(public) = public_host {
                    list.push(parse_allowed_host(public).ok_or_else(|| {
                        format!("the host of the public URL ({public}) is not usable as an allowed host")
                    })?);
                }
                Hosts::List(list)
            }
            any => any,
        };
        let origins = match parse_origins(allowed_origins)? {
            Origins::List(given) if !loopback && given.is_empty() => Origins::Any,
            origins => origins,
        };
        Ok(Self { hosts, origins })
    }

    fn check(&self, uri: &Uri, headers: &HeaderMap) -> Result<(), Rejection> {
        if self.hosts == Hosts::Any && self.origins == Origins::Any {
            return Ok(());
        }
        let host = parse_host_header(uri, headers)?;
        if let Hosts::List(list) = &self.hosts {
            if !list.iter().any(|allowed| allowed.allows(&host)) {
                return Err(Rejection::HostNotAllowed);
            }
        }
        self.check_origin(&host, headers)
    }

    fn check_origin(&self, host: &HostPort, headers: &HeaderMap) -> Result<(), Rejection> {
        let Origins::List(list) = &self.origins else {
            return Ok(());
        };
        let Some(value) = headers.get(header::ORIGIN) else {
            return Ok(());
        };
        let origin = value.to_str().ok().and_then(parse_origin).ok_or(Rejection::InvalidOrigin)?;
        if is_same_origin(&origin, host) || list.iter().any(|allowed| allowed.allows(&origin)) {
            Ok(())
        } else {
            Err(Rejection::OriginNotAllowed)
        }
    }

    /// For the start-up log.
    pub fn describe(&self) -> String {
        let hosts = match &self.hosts {
            Hosts::Any => "any".to_string(),
            Hosts::List(list) => list.iter().map(|h| h.to_string()).collect::<Vec<_>>().join(", "),
        };
        let origins = match &self.origins {
            Origins::Any => "any".to_string(),
            Origins::List(list) if list.is_empty() => "same origin only".to_string(),
            Origins::List(list) => {
                format!("same origin, {}", list.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(", "))
            }
        };
        format!("allowed hosts: {hosts}; allowed origins: {origins}")
    }
}

fn parse_host_header(uri: &Uri, headers: &HeaderMap) -> Result<HostPort, Rejection> {
    if let Some(value) = headers.get(header::HOST) {
        let text = value.to_str().map_err(|_| Rejection::InvalidHost)?;
        // a browser never sends userinfo, and "user@host" must not pass as "host"
        if text.contains('@') {
            return Err(Rejection::InvalidHost);
        }
        let authority = strict_authority(text).ok_or(Rejection::InvalidHost)?;
        return Ok(HostPort::new(authority.host(), authority.port_u16()));
    }
    // HTTP/2 carries the host as :authority; userinfo is refused there as in a Host header
    let authority = uri.authority().ok_or(Rejection::MissingHost)?;
    if authority.as_str().contains('@') {
        return Err(Rejection::InvalidHost);
    }
    Ok(HostPort::new(authority.host(), authority.port_u16()))
}

async fn enforce(State(policy): State<Arc<Policy>>, request: Request, next: Next) -> Response {
    match policy.check(request.uri(), request.headers()) {
        Ok(()) => next.run(request).await,
        Err(rejection) => rejection.into_response(),
    }
}

/// Checks Host and Origin of every request to the routes of "router", its fallback included.
pub fn protect(router: Router, policy: Arc<Policy>) -> Router {
    router.layer(middleware::from_fn_with_state(policy, enforce))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(list: &[&str]) -> Vec<String> {
        list.iter().map(|e| e.to_string()).collect()
    }

    fn policy(listen: &str, hosts: &[&str], origins: &[&str], public: Option<&str>) -> Policy {
        Policy::for_apiserver(listen.parse().unwrap(), &s(hosts), &s(origins), public).unwrap()
    }

    fn headers(host: Option<&str>, origin: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(host) = host {
            h.insert(header::HOST, host.parse().unwrap());
        }
        if let Some(origin) = origin {
            h.insert(header::ORIGIN, origin.parse().unwrap());
        }
        h
    }

    fn check(p: &Policy, host: Option<&str>, origin: Option<&str>) -> Result<(), Rejection> {
        p.check(&"/scan".parse().unwrap(), &headers(host, origin))
    }

    #[test]
    fn host_entries() {
        let host = |e: &str| parse_allowed_host(e);
        assert_eq!(host("Example.COM"), Some(HostPort { host: "example.com".into(), port: None }));
        assert_eq!(host("example.com:8443"), Some(HostPort { host: "example.com".into(), port: Some(8443) }));
        assert_eq!(host("[::1]:80"), Some(HostPort { host: "::1".into(), port: Some(80) }));
        assert_eq!(host("[::1]"), Some(HostPort { host: "::1".into(), port: None }));
        assert_eq!(host("::1"), Some(HostPort { host: "::1".into(), port: None }));
        assert_eq!(host("127.0.0.1"), Some(HostPort { host: "127.0.0.1".into(), port: None }));
        for bad in ["", "bad host", "a b:80", "host:port", "host:80a", "host:", ":80", "[::1]x", "host/path", "user@host", "http://host", "host:99999", "::1:80:"] {
            assert_eq!(host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn origin_entries() {
        let tuple = |scheme: &str, host: &str, port: AllowedPort| {
            Some(AllowedOrigin::Tuple { scheme: scheme.into(), host: host.into(), port })
        };
        assert_eq!(parse_allowed_origin("https://client.example:*"), tuple("https", "client.example", AllowedPort::Any));
        assert_eq!(parse_allowed_origin("http://[::1]:*"), tuple("http", "::1", AllowedPort::Any));
        assert_eq!(parse_allowed_origin("https://client.example"), tuple("https", "client.example", AllowedPort::Unspecified));
        assert_eq!(parse_allowed_origin("HTTPS://Client.Example:8443"), tuple("https", "client.example", AllowedPort::Exact(8443)));
        assert_eq!(parse_allowed_origin("null"), Some(AllowedOrigin::Null));
        for bad in ["https://client.example:443:*", "null:*", "", "client.example", "bad origin", "https://user@client.example"] {
            assert_eq!(parse_allowed_origin(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn bad_entries_are_errors() {
        assert!(parse_hosts(&s(&["ok.example", "bad host"])).is_err());
        assert!(parse_origins(&s(&["https://ok.example", "ok.example"])).is_err());
        assert!(Policy::for_apiserver("127.0.0.1:1".parse().unwrap(), &s(&["bad host"]), &[], None).is_err());
        assert_eq!(parse_hosts(&s(&["a.example", "*"])), Ok(Hosts::Any));
        assert_eq!(parse_origins(&s(&["*"])), Ok(Origins::Any));
        // blank entries (trailing comma, empty variable) are not entries
        assert_eq!(parse_hosts(&s(&["", " "])), Ok(Hosts::List(vec![])));
    }

    #[test]
    fn loopback_listener_defaults() {
        for listen in ["127.0.0.1:80", "[::1]:80", "127.9.9.9:80", "[::ffff:127.0.0.1]:80"] {
            let p = policy(listen, &[], &[], None);
            assert_eq!(check(&p, Some("localhost:8000"), None), Ok(()), "{listen}");
            assert_eq!(check(&p, Some("LOCALHOST"), None), Ok(()), "{listen}");
            assert_eq!(check(&p, Some("127.0.0.1:8000"), None), Ok(()), "{listen}");
            assert_eq!(check(&p, Some("[::1]:8000"), None), Ok(()), "{listen}");
            assert_eq!(check(&p, Some("attacker.example"), None), Err(Rejection::HostNotAllowed), "{listen}");
            assert_eq!(check(&p, None, None), Err(Rejection::MissingHost), "{listen}");
            assert_eq!(check(&p, Some("bad host"), None), Err(Rejection::InvalidHost), "{listen}");
            assert_eq!(check(&p, Some("user@localhost"), None), Err(Rejection::InvalidHost), "{listen}");
        }
    }

    #[test]
    fn other_listener_defaults_do_not_restrict() {
        for listen in ["0.0.0.0:80", "[::]:80", "192.0.2.1:80"] {
            let p = policy(listen, &[], &[], None);
            assert_eq!(check(&p, Some("attacker.example"), Some("https://attacker.example")), Ok(()), "{listen}");
            assert_eq!(check(&p, None, None), Ok(()), "{listen}");
            // the public URL alone does not make the server restrictive
            let p = policy(listen, &[], &[], Some("api.example.com"));
            assert_eq!(check(&p, Some("attacker.example"), None), Ok(()), "{listen}");
        }
    }

    #[test]
    fn entries_restrict_on_any_listener() {
        for listen in ["127.0.0.1:80", "0.0.0.0:80"] {
            let p = policy(listen, &["api.example.com", "other.example:8443"], &[], Some("pub.example:9443"));
            assert_eq!(check(&p, Some("api.example.com"), None), Ok(()));
            assert_eq!(check(&p, Some("API.example.com:1234"), None), Ok(()));
            assert_eq!(check(&p, Some("other.example:8443"), None), Ok(()));
            assert_eq!(check(&p, Some("other.example:1"), None), Err(Rejection::HostNotAllowed));
            assert_eq!(check(&p, Some("pub.example:9443"), None), Ok(()));
            assert_eq!(check(&p, Some("pub.example"), None), Err(Rejection::HostNotAllowed));
            assert_eq!(check(&p, Some("localhost"), None), Ok(()));
            assert_eq!(check(&p, Some("attacker.example"), None), Err(Rejection::HostNotAllowed));
        }
    }

    #[test]
    fn star_lifts_restrictions() {
        let p = policy("127.0.0.1:80", &["*"], &["*"], None);
        assert_eq!(check(&p, Some("attacker.example"), Some("https://attacker.example")), Ok(()));
        assert_eq!(check(&p, Some("attacker.example"), Some("not an origin")), Ok(()));
        let p = policy("127.0.0.1:80", &["*"], &[], None);
        assert_eq!(check(&p, Some("attacker.example"), Some("https://other.example")), Err(Rejection::OriginNotAllowed));
        let p = policy("127.0.0.1:80", &[], &["*"], None);
        assert_eq!(check(&p, Some("attacker.example"), None), Err(Rejection::HostNotAllowed));
        assert_eq!(check(&p, Some("localhost"), Some("https://anything.example")), Ok(()));
    }

    #[test]
    fn same_origin_passes() {
        let p = policy("127.0.0.1:80", &[], &[], None);
        assert_eq!(check(&p, Some("localhost:8000"), Some("http://localhost:8000")), Ok(()));
        assert_eq!(check(&p, Some("LocalHost:8000"), Some("http://localhost:8000")), Ok(()));
        // the scheme is not compared, TLS ends in front of the server
        assert_eq!(check(&p, Some("localhost:8000"), Some("https://localhost:8000")), Ok(()));
        // default ports
        assert_eq!(check(&p, Some("localhost"), Some("http://localhost:80")), Ok(()));
        assert_eq!(check(&p, Some("localhost:443"), Some("https://localhost")), Ok(()));
        assert_eq!(check(&p, Some("localhost"), Some("https://localhost:8443")), Err(Rejection::OriginNotAllowed));
        assert_eq!(check(&p, Some("[::1]:8000"), Some("http://[::1]:8000")), Ok(()));
        // another port is another origin
        assert_eq!(check(&p, Some("localhost:8000"), Some("http://localhost:9000")), Err(Rejection::OriginNotAllowed));
        assert_eq!(check(&p, Some("localhost:8000"), Some("http://127.0.0.1:8000")), Err(Rejection::OriginNotAllowed));
        // null is never the same origin
        assert_eq!(check(&p, Some("localhost"), Some("null")), Err(Rejection::OriginNotAllowed));
        assert_eq!(check(&p, Some("localhost"), Some("garbage")), Err(Rejection::InvalidOrigin));
        // the same origin also passes when other origins are listed
        let p = policy("127.0.0.1:80", &[], &["https://app.example.com"], None);
        assert_eq!(check(&p, Some("localhost:8000"), Some("http://localhost:8000")), Ok(()));
        assert_eq!(check(&p, Some("localhost:8000"), Some("https://app.example.com")), Ok(()));
        assert_eq!(check(&p, Some("localhost:8000"), Some("https://attacker.example")), Err(Rejection::OriginNotAllowed));
    }

    #[test]
    fn origin_entries_match_like_rmcp() {
        let p = policy("127.0.0.1:80", &[], &["https://a.example:8443", "https://b.example", "https://c.example:*", "null"], None);
        let origin = |o: &str| check(&p, Some("localhost"), Some(o));
        assert_eq!(origin("https://a.example:8443"), Ok(()));
        assert_eq!(origin("https://a.example"), Err(Rejection::OriginNotAllowed));
        assert_eq!(origin("https://b.example"), Ok(()));
        assert_eq!(origin("https://b.example:1234"), Ok(()));
        assert_eq!(origin("http://b.example"), Err(Rejection::OriginNotAllowed));
        assert_eq!(origin("https://c.example:1"), Ok(()));
        assert_eq!(origin("null"), Ok(()));
    }

    #[test]
    fn http2_authority_replaces_host() {
        let p = policy("127.0.0.1:80", &[], &[], None);
        let uri: Uri = "http://localhost:8000/scan".parse().unwrap();
        assert_eq!(p.check(&uri, &HeaderMap::new()), Ok(()));
        let uri: Uri = "http://attacker.example/scan".parse().unwrap();
        assert_eq!(p.check(&uri, &HeaderMap::new()), Err(Rejection::HostNotAllowed));
        // "attacker@localhost" must not pass as localhost
        let uri: Uri = "http://attacker.example@localhost:8000/scan".parse().unwrap();
        assert_eq!(p.check(&uri, &HeaderMap::new()), Err(Rejection::InvalidHost));
    }

    #[test]
    fn describes_the_policy() {
        let p = policy("127.0.0.1:80", &["a.example:8443"], &["https://x.example"], Some("pub.example"));
        assert_eq!(
            p.describe(),
            "allowed hosts: localhost, 127.0.0.1, [::1], a.example:8443, pub.example; allowed origins: same origin, https://x.example"
        );
        assert_eq!(policy("0.0.0.0:80", &[], &[], None).describe(), "allowed hosts: any; allowed origins: any");
    }
}
