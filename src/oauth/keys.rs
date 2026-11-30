//! The signing keys of the authorization server, kept current.
//!
//! Tokens with a known key never wait: the keys are read under a std RwLock that is never held
//! across an await. A token with an unknown key triggers one reload, at most once a minute
//! however many such tokens arrive (they wait for the reload in progress instead of starting
//! their own), and the keys are reloaded every hour so that removed keys disappear. A failed
//! reload keeps the keys that were there.

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::http::Uri;

use super::fetch::Client;
use super::jwk::{self, Jwk, MAX_JWKS_BYTES};

/// The least time between two reloads for an unknown key.
const UNKNOWN_KEY_INTERVAL: Duration = Duration::from_secs(60);
/// Reloads without a reason.
const PERIODIC_INTERVAL: Duration = Duration::from_secs(3600);

pub enum KeySource {
    /// A JWK Set file; read again like a URL is fetched again, so it can be rotated in place.
    File(PathBuf),
    /// The jwks_uri of the authorization server.
    Url { url: Uri, client: Arc<Client> },
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => write!(f, "{}", path.display()),
            Self::Url { url, .. } => write!(f, "{url}"),
        }
    }
}

fn read_file(path: &PathBuf) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    // one byte more than allowed tells an oversized file from one of exactly the limit
    file.take(MAX_JWKS_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

pub struct KeyStore {
    source: KeySource,
    keys: RwLock<Arc<Vec<Jwk>>>,
    /// When the last reload was started; also serialises reloads.
    last_reload: tokio::sync::Mutex<Instant>,
    unknown_key_interval: Duration,
    /// Number of loads, for the tests of the rate limit.
    loads: AtomicUsize,
}

impl KeyStore {
    /// The first load must succeed: a server that cannot accept any token should not start.
    pub async fn load(source: KeySource) -> Result<Self, String> {
        let store = Self {
            source,
            keys: RwLock::new(Arc::new(Vec::new())),
            last_reload: tokio::sync::Mutex::new(Instant::now()),
            unknown_key_interval: UNKNOWN_KEY_INTERVAL,
            loads: AtomicUsize::new(0),
        };
        let keys = store.fetch().await.map_err(|e| format!("cannot load the keys of {}: {e}", store.source))?;
        store.replace(keys);
        Ok(store)
    }

    #[cfg(test)]
    pub fn with_unknown_key_interval(mut self, interval: Duration) -> Self {
        self.unknown_key_interval = interval;
        self
    }

    pub fn source(&self) -> &KeySource {
        &self.source
    }

    async fn fetch(&self) -> Result<Vec<Jwk>, String> {
        self.loads.fetch_add(1, Ordering::Relaxed);
        let bytes = match &self.source {
            KeySource::File(path) => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || read_file(&path)).await.map_err(|e| e.to_string())??
            }
            KeySource::Url { url, client } => client.get(url, MAX_JWKS_BYTES).await?.to_vec(),
        };
        let (keys, skipped) = jwk::parse_jwks(&bytes)?;
        for reason in skipped {
            tracing::debug!("key set {}: skipped {reason}", self.source);
        }
        Ok(keys)
    }

    fn replace(&self, keys: Vec<Jwk>) {
        // a poisoned lock still holds a complete Arc: a writer only ever swaps it
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(keys);
    }

    pub fn current(&self) -> Arc<Vec<Jwk>> {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reloads unless that was done less than `interval` ago. Returns the keys after it.
    async fn reload(&self, interval: Duration) -> Arc<Vec<Jwk>> {
        let mut last = self.last_reload.lock().await;
        if last.elapsed() < interval {
            return self.current();
        }
        *last = Instant::now();
        match self.fetch().await {
            Ok(keys) => {
                tracing::debug!("reloaded {} keys from {}", keys.len(), self.source);
                self.replace(keys);
            }
            Err(e) => tracing::warn!("cannot reload the keys of {}, keeping the previous keys: {e}", self.source),
        }
        self.current()
    }

    /// For a token whose key is not among the current keys.
    pub async fn refresh_for_unknown_key(&self) -> Arc<Vec<Jwk>> {
        self.reload(self.unknown_key_interval).await
    }

    /// Reloads every hour for as long as the server runs.
    pub fn spawn_periodic(self: &Arc<Self>) {
        let store = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + PERIODIC_INTERVAL, PERIODIC_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let Some(store) = store.upgrade() else { break };
                store.reload(Duration::ZERO).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::testkeys::{self, Signer};
    use serde_json::json;

    struct TempFile(PathBuf);

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn temp(name: &str, content: &[u8]) -> TempFile {
        let path = std::env::temp_dir().join(format!("irulescan-keys-{}-{name}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        TempFile(path)
    }

    fn jwks(signers: &[(&Signer, &str)]) -> Vec<u8> {
        json!({"keys": signers.iter().map(|(s, kid)| testkeys::with_kid(s, kid, None)).collect::<Vec<_>>()}).to_string().into_bytes()
    }

    fn kids(keys: &[Jwk]) -> Vec<String> {
        keys.iter().filter_map(|k| k.kid.clone()).collect()
    }

    #[tokio::test]
    async fn load_errors() {
        let missing = KeyStore::load(KeySource::File("/nonexistent/jwks.json".into())).await;
        assert!(missing.err().unwrap().starts_with("cannot load the keys of /nonexistent/jwks.json: "));
        let empty = temp("empty", br#"{"keys": []}"#);
        assert!(KeyStore::load(KeySource::File(empty.0.clone())).await.err().unwrap().contains("no usable"));
        let large = temp("large", &vec![b' '; MAX_JWKS_BYTES + 1]);
        assert!(KeyStore::load(KeySource::File(large.0.clone())).await.err().unwrap().contains("larger"));
    }

    #[tokio::test]
    async fn unknown_key_reload_is_rate_limited_and_keeps_keys_on_failure() {
        let (a, b, c) = (Signer::generate_p256(), Signer::generate_p256(), Signer::generate_p256());
        let file = temp("rotate", &jwks(&[(&a, "a")]));
        let mut store = KeyStore::load(KeySource::File(file.0.clone())).await.unwrap();
        assert_eq!(kids(&store.current()), ["a"]);
        assert_eq!(store.loads.load(Ordering::Relaxed), 1);

        // within the interval after the first load: no reload
        std::fs::write(&file.0, jwks(&[(&a, "a"), (&b, "b")])).unwrap();
        assert_eq!(kids(&store.refresh_for_unknown_key().await), ["a"]);
        assert_eq!(store.loads.load(Ordering::Relaxed), 1);

        // the interval passed: the new key is picked up
        store.unknown_key_interval = Duration::from_millis(50);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(kids(&store.refresh_for_unknown_key().await), ["a", "b"]);
        assert_eq!(store.loads.load(Ordering::Relaxed), 2);

        // many tokens with unknown keys at once: one reload
        tokio::time::sleep(Duration::from_millis(60)).await;
        std::fs::write(&file.0, jwks(&[(&c, "c")])).unwrap();
        let store = Arc::new(store);
        let tasks: Vec<_> = (0..20).map(|_| {
            let store = store.clone();
            tokio::spawn(async move { store.refresh_for_unknown_key().await })
        }).collect();
        for task in tasks {
            assert_eq!(kids(&task.await.unwrap()), ["c"]);
        }
        assert_eq!(store.loads.load(Ordering::Relaxed), 3);

        // a broken file keeps the previous keys
        tokio::time::sleep(Duration::from_millis(60)).await;
        std::fs::write(&file.0, b"{").unwrap();
        assert_eq!(kids(&store.refresh_for_unknown_key().await), ["c"]);
        std::fs::remove_file(&file.0).unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(kids(&store.refresh_for_unknown_key().await), ["c"]);
        assert_eq!(store.loads.load(Ordering::Relaxed), 5);
    }
}
