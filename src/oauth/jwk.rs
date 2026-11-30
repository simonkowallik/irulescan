//! Public keys of the authorization server (JWK Set, RFC 7517) and signature verification with ring.
//!
//! Only signature keys of the types on the fixed algorithm list are kept. Everything else in a key
//! set (encryption keys, certificates, unknown key types) is skipped, because identity providers
//! publish such keys next to the signing keys.

use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;

use super::base64url;

/// Largest key set document accepted.
pub const MAX_JWKS_BYTES: usize = 256 * 1024;
/// More keys than any provider publishes; bounds the work per token without a kid.
pub const MAX_KEYS: usize = 100;

/// The accepted JWS algorithms (RFC 7518 section 3, RFC 8037). Not configurable: "none", the
/// HMAC algorithms (the "secret" would be the public key) and ES512 (not in ring) are absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

impl Alg {
    /// Case-sensitive, as RFC 7515 section 4.1.1 requires.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "RS256" => Self::RS256,
            "RS384" => Self::RS384,
            "RS512" => Self::RS512,
            "PS256" => Self::PS256,
            "PS384" => Self::PS384,
            "PS512" => Self::PS512,
            "ES256" => Self::ES256,
            "ES384" => Self::ES384,
            "EdDSA" => Self::EdDSA,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// Big-endian modulus and exponent, without leading zero bytes (ring rejects them).
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// Uncompressed point 04 || x || y, 65 bytes.
    P256(Vec<u8>),
    /// Uncompressed point 04 || x || y, 97 bytes.
    P384(Vec<u8>),
    Ed25519([u8; 32]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    pub kid: Option<String>,
    /// The key's own "alg": when present, the only algorithm the key may be used with.
    pub alg: Option<Alg>,
    pub key: PublicKey,
}

/// The members of a JWK this server reads; others (x5c, x5t, d of a private key published by
/// mistake, ...) are ignored. Any type mismatch makes the key unusable.
#[derive(Deserialize)]
struct RawJwk {
    kty: String,
    crv: Option<String>,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<Value>,
}

fn strip_leading_zeros(bytes: Vec<u8>) -> Vec<u8> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[start..].to_vec()
}

fn member(value: Option<String>, name: &str) -> Result<Vec<u8>, String> {
    let text = value.ok_or_else(|| format!("no \"{name}\""))?;
    base64url::decode(&text).ok_or_else(|| format!("\"{name}\" is not base64url"))
}

fn fixed<const N: usize>(value: Option<String>, name: &str) -> Result<[u8; N], String> {
    member(value, name)?.try_into().map_err(|_| format!("\"{name}\" is not {N} bytes long"))
}

fn ec_point<const N: usize>(x: Option<String>, y: Option<String>) -> Result<Vec<u8>, String> {
    let (x, y) = (fixed::<N>(x, "x")?, fixed::<N>(y, "y")?);
    let mut point = Vec::with_capacity(1 + 2 * N);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Ok(point)
}

impl Jwk {
    /// Err: why the key is skipped.
    fn from_raw(raw: RawJwk) -> Result<Self, String> {
        if let Some(use_) = &raw.use_
            && use_ != "sig"
        {
            return Err(format!("\"use\" is {use_:?}, not \"sig\""));
        }
        if let Some(ops) = &raw.key_ops
            && !ops.iter().any(|op| op == "verify")
        {
            return Err("\"key_ops\" does not contain \"verify\"".to_string());
        }
        let alg = match raw.alg.as_deref() {
            None => None,
            Some(name) => Some(Alg::from_name(name).ok_or_else(|| format!("\"alg\" {name:?} is not accepted"))?),
        };
        let key = match (raw.kty.as_str(), raw.crv.as_deref()) {
            ("RSA", _) => {
                let n = strip_leading_zeros(member(raw.n, "n")?);
                let e = strip_leading_zeros(member(raw.e, "e")?);
                // 2048 to 8192 bits, the range of ring's RSA_*_2048_8192_* algorithms
                if !(256..=1024).contains(&n.len()) {
                    return Err(format!("an RSA modulus of {} bits is not accepted", n.len() * 8));
                }
                // ring accepts exponents of up to 33 bits
                if !(1..=5).contains(&e.len()) {
                    return Err("the RSA exponent is not accepted".to_string());
                }
                PublicKey::Rsa { n, e }
            }
            ("EC", Some("P-256")) => PublicKey::P256(ec_point::<32>(raw.x, raw.y)?),
            ("EC", Some("P-384")) => PublicKey::P384(ec_point::<48>(raw.x, raw.y)?),
            ("OKP", Some("Ed25519")) => PublicKey::Ed25519(fixed::<32>(raw.x, "x")?),
            (kty, crv) => return Err(format!("key type {kty:?} {crv:?} is not supported")),
        };
        let jwk = Self { kid: raw.kid, alg, key };
        if let Some(alg) = alg
            && !jwk.fits(alg)
        {
            return Err(format!("\"alg\" {alg:?} does not fit the key type"));
        }
        Ok(jwk)
    }

    /// The key type is the one the algorithm is defined for.
    fn fits(&self, alg: Alg) -> bool {
        use Alg::*;
        matches!(
            (&self.key, alg),
            (PublicKey::Rsa { .. }, RS256 | RS384 | RS512 | PS256 | PS384 | PS512)
                | (PublicKey::P256(_), ES256)
                | (PublicKey::P384(_), ES384)
                | (PublicKey::Ed25519(_), EdDSA)
        )
    }

    /// May this key verify a token whose header names `alg`?
    pub fn usable_for(&self, alg: Alg) -> bool {
        self.fits(alg) && self.alg.is_none_or(|own| own == alg)
    }

    /// True only for a valid signature by this key with this algorithm.
    pub fn verify(&self, alg: Alg, message: &[u8], sig: &[u8]) -> bool {
        if !self.usable_for(alg) {
            return false;
        }
        let rsa = |params: &'static signature::RsaParameters, n: &[u8], e: &[u8]| {
            RsaPublicKeyComponents { n, e }.verify(params, message, sig).is_ok()
        };
        match (&self.key, alg) {
            (PublicKey::Rsa { n, e }, Alg::RS256) => rsa(&signature::RSA_PKCS1_2048_8192_SHA256, n, e),
            (PublicKey::Rsa { n, e }, Alg::RS384) => rsa(&signature::RSA_PKCS1_2048_8192_SHA384, n, e),
            (PublicKey::Rsa { n, e }, Alg::RS512) => rsa(&signature::RSA_PKCS1_2048_8192_SHA512, n, e),
            (PublicKey::Rsa { n, e }, Alg::PS256) => rsa(&signature::RSA_PSS_2048_8192_SHA256, n, e),
            (PublicKey::Rsa { n, e }, Alg::PS384) => rsa(&signature::RSA_PSS_2048_8192_SHA384, n, e),
            (PublicKey::Rsa { n, e }, Alg::PS512) => rsa(&signature::RSA_PSS_2048_8192_SHA512, n, e),
            // JWS uses the fixed-length R || S form (RFC 7518 section 3.4), not ASN.1
            (PublicKey::P256(point), Alg::ES256) => {
                sig.len() == 64
                    && UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point).verify(message, sig).is_ok()
            }
            (PublicKey::P384(point), Alg::ES384) => {
                sig.len() == 96
                    && UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point).verify(message, sig).is_ok()
            }
            (PublicKey::Ed25519(x), Alg::EdDSA) => {
                sig.len() == 64 && UnparsedPublicKey::new(&signature::ED25519, x).verify(message, sig).is_ok()
            }
            _ => false,
        }
    }
}

/// The usable keys of a JWK Set, and why each other key was skipped (for a debug log: the key
/// set is public). Err: the document is unusable as a whole, including a document without any
/// usable key.
pub fn parse_jwks(bytes: &[u8]) -> Result<(Vec<Jwk>, Vec<String>), String> {
    if bytes.len() > MAX_JWKS_BYTES {
        return Err(format!("the key set is larger than {} KiB", MAX_JWKS_BYTES / 1024));
    }
    let raw: RawJwks = serde_json::from_slice(bytes).map_err(|e| format!("the key set is not a JWK Set: {e}"))?;
    if raw.keys.len() > MAX_KEYS {
        return Err(format!("the key set holds {} keys, more than {MAX_KEYS}", raw.keys.len()));
    }
    let mut keys = Vec::new();
    let mut skipped = Vec::new();
    for (index, value) in raw.keys.into_iter().enumerate() {
        let parsed = serde_json::from_value::<RawJwk>(value).map_err(|e| e.to_string()).and_then(Jwk::from_raw);
        match parsed {
            Ok(jwk) => keys.push(jwk),
            Err(why) => skipped.push(format!("key {index}: {why}")),
        }
    }
    if keys.is_empty() {
        return Err(format!("the key set holds no usable signature key ({} skipped)", skipped.len()));
    }
    Ok((keys, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::base64url::encode;
    use crate::oauth::testkeys::{self, with_kid};
    use serde_json::json;

    fn parse_one(key: Value) -> Result<Jwk, String> {
        let (mut keys, skipped) = parse_jwks(json!({"keys": [key]}).to_string().as_bytes())?;
        assert!(skipped.is_empty());
        Ok(keys.remove(0))
    }

    #[test]
    fn parses_every_supported_key_type() {
        let keys = testkeys::keys();
        let rsa = parse_one(with_kid(&keys.rsa, "r", None)).unwrap();
        assert!(matches!(&rsa.key, PublicKey::Rsa { n, e } if n.len() == 256 && e == &[1, 0, 1]));
        assert_eq!(rsa.kid.as_deref(), Some("r"));
        assert!(matches!(parse_one(with_kid(&keys.p256, "a", Some("ES256"))).unwrap().key, PublicKey::P256(ref p) if p.len() == 65));
        assert!(matches!(parse_one(with_kid(&keys.p384, "b", Some("ES384"))).unwrap().key, PublicKey::P384(ref p) if p.len() == 97));
        assert!(matches!(parse_one(keys.ed25519.public_jwk()).unwrap().key, PublicKey::Ed25519(_)));
    }

    #[test]
    fn strips_leading_zeros_of_rsa_members() {
        let keys = testkeys::keys();
        let mut jwk = keys.rsa.public_jwk();
        let mut n = crate::oauth::base64url::decode(jwk["n"].as_str().unwrap()).unwrap();
        n.insert(0, 0);
        jwk["n"] = json!(encode(&n));
        jwk["e"] = json!(encode(&[0, 1, 0, 1]));
        let PublicKey::Rsa { n: parsed, e } = parse_one(jwk).unwrap().key else { panic!("RSA") };
        assert_eq!((parsed.len(), e), (256, vec![1, 0, 1]));
    }

    #[test]
    fn skips_unusable_keys() {
        let keys = testkeys::keys();
        let rsa = keys.rsa.public_jwk();
        let p256 = keys.p256.public_jwk();
        let mut skipped_keys = vec![
            json!({"kty": "RSA", "use": "enc", "n": rsa["n"], "e": "AQAB"}),
            json!({"kty": "RSA", "key_ops": ["encrypt"], "n": rsa["n"], "e": "AQAB"}),
            json!({"kty": "oct", "k": "c2VjcmV0"}),
            json!({"kty": "RSA", "e": "AQAB"}),
            json!({"kty": "RSA", "n": encode(&[0xff; 128]), "e": "AQAB"}),
            json!({"kty": "RSA", "n": encode(&[0xff; 1025]), "e": "AQAB"}),
            json!({"kty": "RSA", "n": rsa["n"], "e": encode(&[1; 6])}),
            json!({"kty": "RSA", "n": rsa["n"], "e": "AQAB", "alg": "RSA-OAEP"}),
            json!({"kty": "RSA", "n": rsa["n"], "e": "AQAB", "alg": "ES256"}),
            json!({"kty": "RSA", "n": "not base64!", "e": "AQAB"}),
            json!({"kty": "RSA", "n": 5, "e": "AQAB"}),
            json!({"kty": "EC", "crv": "P-256", "x": p256["x"], "y": encode(&[1; 31])}),
            json!({"kty": "EC", "crv": "P-256", "x": p256["x"]}),
            json!({"kty": "EC", "crv": "P-521", "x": p256["x"], "y": p256["y"]}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": encode(&[1; 31])}),
            json!({"kty": "OKP", "crv": "X25519", "x": encode(&[1; 32])}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": encode(&[1; 32]), "alg": "ES256"}),
            json!({"x5c": ["MIIB"]}),
            json!("a string"),
        ];
        let expected = skipped_keys.len();
        skipped_keys.push(rsa.clone());
        let (keys, skipped) = parse_jwks(json!({"keys": skipped_keys}).to_string().as_bytes()).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(skipped.len(), expected, "{skipped:#?}");
    }

    #[test]
    fn rejects_unusable_key_sets() {
        let rsa = testkeys::keys().rsa.public_jwk();
        assert!(parse_jwks(b"").is_err());
        assert!(parse_jwks(b"[]").is_err());
        assert!(parse_jwks(br#"{"keys": {}}"#).is_err());
        assert!(parse_jwks(br#"{"keys": []}"#).is_err());
        assert!(parse_jwks(br#"{"keys": [{"kty": "RSA", "use": "enc"}]}"#).is_err());
        let many = json!({"keys": vec![rsa.clone(); MAX_KEYS + 1]}).to_string();
        assert!(parse_jwks(many.as_bytes()).unwrap_err().contains("more than"));
        assert_eq!(parse_jwks(json!({"keys": vec![rsa.clone(); MAX_KEYS]}).to_string().as_bytes()).unwrap().0.len(), MAX_KEYS);
        let mut large = json!({"keys": [rsa], "padding": ""});
        large["padding"] = json!("x".repeat(MAX_JWKS_BYTES));
        assert!(parse_jwks(large.to_string().as_bytes()).unwrap_err().contains("larger"));
    }

    #[test]
    fn usable_for_matrix() {
        let keys = testkeys::keys();
        let rsa = parse_one(keys.rsa.public_jwk()).unwrap();
        let rsa_rs256 = parse_one(with_kid(&keys.rsa, "r", Some("RS256"))).unwrap();
        let p256 = parse_one(keys.p256.public_jwk()).unwrap();
        let p384 = parse_one(keys.p384.public_jwk()).unwrap();
        let ed = parse_one(keys.ed25519.public_jwk()).unwrap();
        use Alg::*;
        let all = [RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA];
        let usable = |key: &Jwk| all.iter().copied().filter(|&a| key.usable_for(a)).collect::<Vec<_>>();
        assert_eq!(usable(&rsa), vec![RS256, RS384, RS512, PS256, PS384, PS512]);
        assert_eq!(usable(&rsa_rs256), vec![RS256]);
        assert_eq!(usable(&p256), vec![ES256]);
        assert_eq!(usable(&p384), vec![ES384]);
        assert_eq!(usable(&ed), vec![EdDSA]);
    }

    #[test]
    fn verifies_only_matching_signatures() {
        let keys = testkeys::keys();
        let message = b"header.payload";
        for (signer, algs) in [
            (&keys.rsa, &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"][..]),
            (&keys.p256, &["ES256"][..]),
            (&keys.p384, &["ES384"][..]),
            (&keys.ed25519, &["EdDSA"][..]),
        ] {
            let jwk = parse_one(signer.public_jwk()).unwrap();
            for name in algs {
                let alg = Alg::from_name(name).unwrap();
                let sig = signer.sign(name, message);
                assert!(jwk.verify(alg, message, &sig), "{name}");
                assert!(!jwk.verify(alg, b"header.payloaD", &sig), "{name}: other message");
                let mut bad = sig.clone();
                bad[sig.len() / 2] ^= 1;
                assert!(!jwk.verify(alg, message, &bad), "{name}: changed signature");
                assert!(!jwk.verify(alg, message, &sig[..sig.len() - 1]), "{name}: short signature");
                let mut long = sig.clone();
                long.push(0);
                assert!(!jwk.verify(alg, message, &long), "{name}: long signature");
            }
        }
        // a PKCS#1 v1.5 signature is no PSS signature, and SHA-256 is not SHA-384
        let rsa = parse_one(keys.rsa.public_jwk()).unwrap();
        let sig = keys.rsa.sign("RS256", message);
        assert!(!rsa.verify(Alg::PS256, message, &sig));
        assert!(!rsa.verify(Alg::RS384, message, &sig));
        // the right signature with a key that names another algorithm
        let rs384_only = parse_one(with_kid(&keys.rsa, "r", Some("RS384"))).unwrap();
        assert!(!rs384_only.verify(Alg::RS256, message, &sig));
        // another key of the same type
        let other = parse_one(testkeys::Signer::generate_p256().public_jwk()).unwrap();
        assert!(!other.verify(Alg::ES256, message, &keys.p256.sign("ES256", message)));
    }

    #[test]
    fn invalid_points_do_not_verify() {
        let jwk = parse_one(json!({"kty": "EC", "crv": "P-256", "x": encode(&[1; 32]), "y": encode(&[2; 32])})).unwrap();
        assert!(!jwk.verify(Alg::ES256, b"m", &[1; 64]));
    }
}
