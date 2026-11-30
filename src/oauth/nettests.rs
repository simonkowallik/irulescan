//! Fetching, discovery and key reloads against local servers, plain and with TLS.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::{self, ServerConfig, pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject}};

use super::fetch::Client;
use super::keys::{KeySource, KeyStore};
use super::resource::ServerKind;
use super::testkeys::{self, Signer, claims, header, sign, with_kid};
use super::{OAuth, OAuthArgs, discovery};

async fn serve(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    addr
}

fn url(addr: SocketAddr, path: &str) -> Uri {
    format!("http://{addr}{path}").parse().unwrap()
}

fn client() -> Client {
    Client::new(None).unwrap()
}

#[tokio::test]
async fn get_accepts_only_a_200_within_the_limits() {
    let addr = serve(
        Router::new()
            .route("/ok", get(|| async { "{}" }))
            .route("/redirect", get(|| async { Redirect::temporary("/ok") }))
            .route("/error", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
            .route("/large", get(|| async { "x".repeat(2048) }))
            .route("/slow", get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            }))
            .route("/headers", get(|headers: axum::http::HeaderMap| async move {
                format!("{:?} {:?}", headers.get(header::HOST), headers.get(header::USER_AGENT))
            })),
    )
    .await;
    let c = client();
    assert_eq!(c.get(&url(addr, "/ok"), 1024).await.unwrap(), "{}");
    let headers = c.get(&url(addr, "/headers"), 1024).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&headers), format!("Some(\"{addr}\") Some(\"irulescan/{}\")", env!("CARGO_PKG_VERSION")));
    assert!(c.get(&url(addr, "/redirect"), 1024).await.unwrap_err().contains("redirects are not followed"));
    assert!(c.get(&url(addr, "/error"), 1024).await.unwrap_err().contains("500"));
    assert!(c.get(&url(addr, "/nope"), 1024).await.unwrap_err().contains("404"));
    assert!(c.get(&url(addr, "/large"), 1024).await.is_err());
    assert_eq!(c.get(&url(addr, "/large"), 2048).await.unwrap().len(), 2048);
    let quick = client().with_timeout(Duration::from_millis(200));
    assert!(quick.get(&url(addr, "/slow"), 1024).await.unwrap_err().contains("no answer within"));
    // nothing listens on port 1
    assert!(c.get(&"http://127.0.0.1:1/".parse().unwrap(), 1024).await.unwrap_err().contains("cannot connect"));
    // plain http only to this machine, whatever the caller checked before
    for bad in ["http://192.0.2.1/keys", "ftp://127.0.0.1/keys"] {
        assert!(c.get(&bad.parse().unwrap(), 1024).await.unwrap_err().contains("only https"), "{bad}");
    }
}

/// A server that answers metadata for `issuer` at `at` and counts every request.
async fn idp(at: &'static str, issuer_path: &'static str, jwks: Arc<Mutex<(StatusCode, String)>>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let issuer = format!("http://{addr}{issuer_path}");
    let metadata = json!({"issuer": issuer, "jwks_uri": format!("http://{addr}/keys")}).to_string();
    let counted = hits.clone();
    let router = Router::new()
        .route(at, get(move || async move { metadata }))
        .route("/keys", get(move || {
            let jwks = jwks.clone();
            async move {
                let (status, body) = jwks.lock().unwrap().clone();
                (status, body).into_response()
            }
        }))
        .layer(axum::middleware::from_fn(move |request: axum::extract::Request, next: axum::middleware::Next| {
            let counted = counted.clone();
            async move {
                counted.fetch_add(1, Ordering::Relaxed);
                next.run(request).await
            }
        }));
    tokio::spawn(async move { axum::serve(listener, router).await });
    (addr, hits)
}

fn jwks_of(signers: &[(&Signer, &str)]) -> Arc<Mutex<(StatusCode, String)>> {
    let keys: Vec<_> = signers.iter().map(|(s, kid)| with_kid(s, kid, None)).collect();
    Arc::new(Mutex::new((StatusCode::OK, json!({"keys": keys}).to_string())))
}

#[test]
fn discovery_candidates() {
    let with_path: Uri = "https://idp.example.com/realms/main/".parse().unwrap();
    assert_eq!(
        discovery::candidates(&with_path),
        [
            "https://idp.example.com/.well-known/oauth-authorization-server/realms/main",
            "https://idp.example.com/.well-known/openid-configuration/realms/main",
            "https://idp.example.com/realms/main/.well-known/openid-configuration",
        ]
    );
    let root: Uri = "https://tenant.auth0.example:8443/".parse().unwrap();
    assert_eq!(
        discovery::candidates(&root),
        ["https://tenant.auth0.example:8443/.well-known/oauth-authorization-server", "https://tenant.auth0.example:8443/.well-known/openid-configuration"]
    );
}

#[tokio::test]
async fn discovery_tries_the_candidates_in_order() {
    let keys = jwks_of(&[]);
    // Keycloak style: only the appended OpenID Connect path answers
    let (addr, hits) = idp("/realms/main/.well-known/openid-configuration", "/realms/main", keys.clone()).await;
    let issuer = format!("http://{addr}/realms/main");
    assert_eq!(discovery::jwks_uri(&client(), &issuer).await.unwrap(), url(addr, "/keys"));
    assert_eq!(hits.load(Ordering::Relaxed), 3);
    // RFC 8414 style: the first candidate answers
    let (addr, hits) = idp("/.well-known/oauth-authorization-server/realms/main", "/realms/main", keys.clone()).await;
    assert_eq!(discovery::jwks_uri(&client(), &format!("http://{addr}/realms/main")).await.unwrap(), url(addr, "/keys"));
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    // root issuer, OpenID Connect
    let (addr, _) = idp("/.well-known/openid-configuration", "", keys.clone()).await;
    assert_eq!(discovery::jwks_uri(&client(), &format!("http://{addr}")).await.unwrap(), url(addr, "/keys"));
    // the issuer in the metadata must be exactly the configured one: a trailing slash is another issuer
    let error = discovery::jwks_uri(&client(), &format!("http://{addr}/")).await.unwrap_err();
    assert!(error.starts_with("discovery failed: "), "{error}");
    assert!(error.contains("404") && error.contains("the metadata is of the issuer"), "{error}");
}

#[tokio::test]
async fn discovery_rejects_a_jwks_uri_off_the_url_rule() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metadata = json!({"issuer": format!("http://{addr}"), "jwks_uri": "http://192.0.2.1/keys"}).to_string();
    let router = Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { metadata }))
        .route("/.well-known/oauth-authorization-server", get(|| async { "not json" }));
    tokio::spawn(async move { axum::serve(listener, router).await });
    let error = discovery::jwks_uri(&client(), &format!("http://{addr}")).await.unwrap_err();
    assert!(error.contains("not authorization server metadata") && error.contains("must use https"), "{error}");
}

#[tokio::test]
async fn keys_from_a_url_are_reloaded_for_unknown_keys_only_once_a_minute() {
    let (a, b) = (Signer::generate_p256(), Signer::generate_p256());
    let jwks = jwks_of(&[(&a, "a")]);
    let (addr, hits) = idp("/.well-known/openid-configuration", "", jwks.clone()).await;
    let issuer = format!("http://{addr}");
    let args = OAuthArgs { oauth_issuer: Some(issuer.clone()), oauth_audience: vec![testkeys::AUDIENCE.into()], ..Default::default() };
    let public_url = "https://irulescan.example.com".parse().unwrap();
    let oauth = OAuth::from_args(&args, Some(&public_url), ServerKind::Mcp).await.unwrap().unwrap();
    // discovery (oauth-authorization-server: 404, openid-configuration) and the keys
    assert_eq!(hits.load(Ordering::Relaxed), 3);
    assert!(oauth.describe().contains(&format!("keys from http://{addr}/keys (1 keys)")), "{}", oauth.describe());

    let mut c = claims();
    c["iss"] = json!(issuer);
    c["exp"] = json!(4_102_444_800i64);
    let token_a = sign(&header("ES256", "a"), &c, &a);
    let token_b = sign(&header("ES256", "b"), &c, &b);
    let mut oauth = oauth;
    oauth.now = || 1_900_000_000;
    assert!(oauth.validate(&token_a).await.is_ok());
    assert_eq!(hits.load(Ordering::Relaxed), 3);

    // the provider rotates: within a minute of the last load the new key is not fetched
    *jwks.lock().unwrap() = jwks_of(&[(&a, "a"), (&b, "b")]).lock().unwrap().clone();
    assert_eq!(oauth.validate(&token_b).await, Err(super::jwt::TokenError::UnknownKey));
    assert_eq!(hits.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn a_failed_reload_keeps_the_keys() {
    let (a, b) = (Signer::generate_p256(), Signer::generate_p256());
    let jwks = jwks_of(&[(&a, "a")]);
    let (addr, hits) = idp("/.well-known/openid-configuration", "", jwks.clone()).await;
    let client = Arc::new(client());
    let store = KeyStore::load(KeySource::Url { url: url(addr, "/keys"), client }).await.unwrap();
    let store = store.with_unknown_key_interval(Duration::from_millis(20));
    tokio::time::sleep(Duration::from_millis(30)).await;
    jwks.lock().unwrap().0 = StatusCode::INTERNAL_SERVER_ERROR;
    assert_eq!(store.refresh_for_unknown_key().await.len(), 1);
    assert_eq!(hits.load(Ordering::Relaxed), 2);
    // and a working one picks up the new key; a second one right after does not fetch
    tokio::time::sleep(Duration::from_millis(30)).await;
    *jwks.lock().unwrap() = jwks_of(&[(&a, "a"), (&b, "b")]).lock().unwrap().clone();
    assert_eq!(store.refresh_for_unknown_key().await.len(), 2);
    assert_eq!(store.refresh_for_unknown_key().await.len(), 2);
    assert_eq!(hits.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn start_errors() {
    let public_url = "https://irulescan.example.com".parse().unwrap();
    let unreachable = OAuthArgs { oauth_issuer: Some("http://127.0.0.1:1".into()), ..Default::default() };
    let error = OAuth::from_args(&unreachable, Some(&public_url), ServerKind::Api).await.err().unwrap();
    assert!(error.starts_with("cannot find the keys of http://127.0.0.1:1: discovery failed: "), "{error}");
    let bad_uri = OAuthArgs { oauth_issuer: Some("https://issuer.test".into()), oauth_jwks_uri: Some("http://example.com/keys".into()), ..Default::default() };
    assert!(OAuth::from_args(&bad_uri, Some(&public_url), ServerKind::Api).await.is_err());
    let no_keys = OAuthArgs { oauth_issuer: Some("https://issuer.test".into()), oauth_jwks_uri: Some("http://127.0.0.1:1/keys".into()), ..Default::default() };
    let error = OAuth::from_args(&no_keys, Some(&public_url), ServerKind::Api).await.err().unwrap();
    assert!(error.starts_with("cannot load the keys of http://127.0.0.1:1/keys: cannot connect"), "{error}");
    for bad_ca in ["/nonexistent.pem", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/oauth/jwks.json")] {
        assert!(Client::new(Some(std::path::Path::new(bad_ca))).is_err(), "{bad_ca}");
    }
}

/// An HTTPS server for "localhost" with the fixture certificate: one fixed answer per connection.
async fn tls_server(body: &'static str) -> u16 {
    let dir = testkeys::dir();
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(dir.join("tls-localhost.crt")).unwrap().map(Result::unwrap).collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("tls-localhost.key")).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let response = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn tls_with_the_configured_ca_only() {
    let port = tls_server(r#"{"keys": []}"#).await;
    let ca = testkeys::dir().join("tls-ca.crt");
    let trusting = Client::new(Some(&ca)).unwrap();
    for host in ["localhost", "127.0.0.1"] {
        let url: Uri = format!("https://{host}:{port}/keys").parse().unwrap();
        assert_eq!(trusting.get(&url, 1024).await.unwrap(), r#"{"keys": []}"#, "{host}");
    }
    let url: Uri = format!("https://localhost:{port}/keys").parse().unwrap();
    // the built-in roots do not know the test CA
    let error = client().get(&url, 1024).await.unwrap_err();
    assert!(error.starts_with("TLS: ") && error.contains("UnknownIssuer"), "{error}");
    // a CA file replaces the built-in roots: the server certificate itself is no CA
    let leaf_only = Client::new(Some(&testkeys::dir().join("tls-localhost.crt"))).unwrap();
    assert!(leaf_only.get(&url, 1024).await.unwrap_err().starts_with("TLS: "));
    // plain http to a TLS port
    let plain: Uri = format!("http://localhost:{port}/keys").parse().unwrap();
    assert!(client().get(&plain, 1024).await.is_err());
}
