//! One HTTPS GET for the metadata and the keys of the authorization server.
//!
//! Own code on hyper's connection API and tokio-rustls instead of a full HTTP client: a fetch
//! needs no pool, no redirects, no proxies and no cookies, and every limit is explicit here.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode, Uri, header};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore, pki_types::{CertificateDer, ServerName, pem::PemObject}};

use super::resource::is_loopback;

/// The whole fetch, from name resolution to the last byte of the body.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Larger than any CA bundle in use (the Mozilla bundle is about 220 KiB).
const MAX_CA_FILE_BYTES: u64 = 4 * 1024 * 1024;
const USER_AGENT: &str = concat!("irulescan/", env!("CARGO_PKG_VERSION"));

pub struct Client {
    tls: TlsConnector,
    timeout: Duration,
}

fn read_ca_file(path: &Path) -> Result<RootCertStore, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read the CA file {}: {e}", path.display()))?;
    let mut pem = Vec::new();
    file.take(MAX_CA_FILE_BYTES + 1).read_to_end(&mut pem).map_err(|e| format!("cannot read the CA file {}: {e}", path.display()))?;
    if pem.len() as u64 > MAX_CA_FILE_BYTES {
        return Err(format!("the CA file {} is larger than {} MiB", path.display(), MAX_CA_FILE_BYTES >> 20));
    }
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| format!("the CA file {} is not valid PEM: {e}", path.display()))?;
        roots.add(cert).map_err(|e| format!("the CA file {} holds an unusable certificate: {e}", path.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("the CA file {} holds no certificate", path.display()));
    }
    Ok(roots)
}

/// Host, port and whether TLS is used, for a URL that follows the URL rule of the oauth module.
fn target(url: &Uri) -> Result<(String, u16, bool), String> {
    let host = url.host().ok_or("the URL has no host")?;
    let tls = match url.scheme_str() {
        Some("https") => true,
        // checked again here: a discovered URL must follow the same rule as a configured one
        Some("http") if is_loopback(&host.to_ascii_lowercase()) => false,
        _ => return Err("only https URLs (http only for localhost) are fetched".to_string()),
    };
    let port = url.port_u16().unwrap_or(if tls { 443 } else { 80 });
    Ok((host.trim_start_matches('[').trim_end_matches(']').to_string(), port, tls))
}

impl Client {
    /// Trusts the roots of `ca_file` (PEM) or, without it, the Mozilla roots built in.
    pub fn new(ca_file: Option<&Path>) -> Result<Self, String> {
        let roots = match ca_file {
            Some(path) => read_ca_file(path)?,
            None => RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() },
        };
        let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("cannot set up TLS: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self { tls: TlsConnector::from(Arc::new(config)), timeout: TIMEOUT })
    }

    #[cfg(test)]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The body of a 200 answer to a GET of `url`, at most `max_bytes`. Every other answer,
    /// a redirect included, is an error.
    pub async fn get(&self, url: &Uri, max_bytes: usize) -> Result<Bytes, String> {
        match tokio::time::timeout(self.timeout, self.get_unlimited(url, max_bytes)).await {
            Ok(result) => result,
            Err(_) => Err(format!("no answer within {} s", self.timeout.as_secs_f32())),
        }
    }

    async fn get_unlimited(&self, url: &Uri, max_bytes: usize) -> Result<Bytes, String> {
        let (host, port, tls) = target(url)?;
        let tcp = TcpStream::connect((host.as_str(), port)).await.map_err(|e| format!("cannot connect: {e}"))?;
        if tls {
            let name = ServerName::try_from(host).map_err(|e| format!("not a valid TLS server name: {e}"))?;
            let stream = self.tls.connect(name, tcp).await.map_err(|e| format!("TLS: {e}"))?;
            self.request(TokioIo::new(stream), url, max_bytes).await
        } else {
            self.request(TokioIo::new(tcp), url, max_bytes).await
        }
    }

    async fn request<T>(&self, io: T, url: &Uri, max_bytes: usize) -> Result<Bytes, String>
    where
        T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, connection) = hyper::client::conn::http1::handshake::<_, Body>(io).await.map_err(|e| format!("HTTP: {e}"))?;
        // the connection task ends with the request; the timeout bounds a peer that never closes
        tokio::spawn(tokio::time::timeout(self.timeout, connection));
        let authority = url.authority().map(|a| a.as_str()).ok_or("the URL has no host")?;
        let path = url.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let request = Request::get(path)
            .header(header::HOST, authority)
            .header(header::ACCEPT, "application/json")
            .header(header::USER_AGENT, USER_AGENT)
            .body(Body::empty())
            .map_err(|e| format!("HTTP: {e}"))?;
        let response = sender.send_request(request).await.map_err(|e| format!("HTTP: {e}"))?;
        match response.status() {
            StatusCode::OK => {}
            status if status.is_redirection() => return Err(format!("HTTP {status} (redirects are not followed)")),
            status => return Err(format!("HTTP {status}")),
        }
        axum::body::to_bytes(Body::new(response.into_body()), max_bytes)
            .await
            .map_err(|e| format!("cannot read the answer (larger than {} KiB?): {e}", max_bytes / 1024))
    }
}
