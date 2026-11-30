//! Test keys and tokens: the fixtures under tests/oauth/ and helpers that sign tokens.
//!
//! The fixtures are regenerated with
//!   cargo test --release -- --ignored write_oauth_fixtures
//! The RSA key comes from openssl (ring cannot generate RSA keys), see tests/oauth/README.md;
//! missing EC and Ed25519 keys are generated.

use std::path::PathBuf;

use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents};
use serde_json::{Value, json};

use super::base64url::encode;
use super::jwk::{self, Jwk};
use super::jwt::{self, Policy, TokenError};

pub const ISSUER: &str = "https://issuer.test";
pub const AUDIENCE: &str = "irulescan-test";
pub const SCOPE: &str = "irulescan:scan";
/// The clock of the consistency test; the shell tests use the real one, so tokens that are
/// meant to be valid expire only in 2100.
pub const NOW: i64 = 1_900_000_000;
pub const EXP_VALID: i64 = 4_102_444_800;

pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("oauth")
}

pub fn policy() -> Policy {
    Policy { issuer: ISSUER.to_string(), audiences: vec![AUDIENCE.to_string()], scopes: vec![SCOPE.to_string()] }
}

pub enum Signer {
    Rsa(RsaKeyPair),
    P256(EcdsaKeyPair),
    P384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl Signer {
    pub fn sign(&self, alg: &str, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self {
            Self::Rsa(key) => {
                let padding: &'static dyn signature::RsaEncoding = match alg {
                    "RS256" => &signature::RSA_PKCS1_SHA256,
                    "RS384" => &signature::RSA_PKCS1_SHA384,
                    "RS512" => &signature::RSA_PKCS1_SHA512,
                    "PS256" => &signature::RSA_PSS_SHA256,
                    "PS384" => &signature::RSA_PSS_SHA384,
                    "PS512" => &signature::RSA_PSS_SHA512,
                    // any other name signs as RS256, for tokens with a wrong header
                    _ => &signature::RSA_PKCS1_SHA256,
                };
                let mut sig = vec![0; key.public().modulus_len()];
                key.sign(padding, &rng, message, &mut sig).unwrap();
                sig
            }
            Self::P256(key) | Self::P384(key) => key.sign(&rng, message).unwrap().as_ref().to_vec(),
            Self::Ed25519(key) => key.sign(message).as_ref().to_vec(),
        }
    }

    /// The public JWK, without kid and alg.
    pub fn public_jwk(&self) -> Value {
        match self {
            Self::Rsa(key) => {
                let c: RsaPublicKeyComponents<Vec<u8>> = key.public().into();
                json!({"kty": "RSA", "n": encode(&c.n), "e": encode(&c.e)})
            }
            Self::P256(key) | Self::P384(key) => {
                let point = key.public_key().as_ref();
                let half = (point.len() - 1) / 2;
                let crv = if half == 32 { "P-256" } else { "P-384" };
                json!({"kty": "EC", "crv": crv, "x": encode(&point[1..1 + half]), "y": encode(&point[1 + half..])})
            }
            Self::Ed25519(key) => json!({"kty": "OKP", "crv": "Ed25519", "x": encode(key.public_key().as_ref())}),
        }
    }

    pub fn generate_p256() -> Self {
        let rng = SystemRandom::new();
        let pk8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self::P256(EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pk8.as_ref(), &rng).unwrap())
    }
}

/// A compact JWS of the given header and payload, signed with the algorithm the header names.
pub fn sign(header: &Value, payload: &Value, signer: &Signer) -> String {
    sign_raw(&header.to_string(), &payload.to_string(), signer)
}

/// As sign, with the JSON text as given (for duplicate members and other odd encodings).
pub fn sign_raw(header: &str, payload: &str, signer: &Signer) -> String {
    let alg = serde_json::from_str::<Value>(header)
        .ok()
        .and_then(|h| h.get("alg").and_then(Value::as_str).map(String::from))
        .unwrap_or_default();
    let input = format!("{}.{}", encode(header.as_bytes()), encode(payload.as_bytes()));
    let sig = signer.sign(&alg, input.as_bytes());
    format!("{input}.{}", encode(&sig))
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(dir().join(name)).unwrap_or_else(|e| panic!("tests/oauth/{name}: {e}"))
}

pub struct Keys {
    pub rsa: Signer,
    pub p256: Signer,
    pub p384: Signer,
    pub ed25519: Signer,
}

/// The fixture private keys.
pub fn keys() -> Keys {
    let rng = SystemRandom::new();
    let ec = |alg, name| EcdsaKeyPair::from_pkcs8(alg, &read(name), &rng).unwrap();
    Keys {
        rsa: Signer::Rsa(RsaKeyPair::from_pkcs8(&read("rsa.pk8")).unwrap()),
        p256: Signer::P256(ec(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, "p256.pk8")),
        p384: Signer::P384(ec(&signature::ECDSA_P384_SHA384_FIXED_SIGNING, "p384.pk8")),
        ed25519: Signer::Ed25519(Ed25519KeyPair::from_pkcs8(&read("ed25519.pk8")).unwrap()),
    }
}

pub fn with_kid(signer: &Signer, kid: &str, alg: Option<&str>) -> Value {
    let mut jwk = signer.public_jwk();
    jwk["kid"] = json!(kid);
    jwk["use"] = json!("sig");
    if let Some(alg) = alg {
        jwk["alg"] = json!(alg);
    }
    jwk
}

/// The fixture key set: the RSA key may sign with any RSA algorithm, the others name theirs.
pub fn jwks_json(keys: &Keys) -> Value {
    json!({"keys": [
        with_kid(&keys.rsa, "rsa-1", None),
        with_kid(&keys.p256, "p256-1", Some("ES256")),
        with_kid(&keys.p384, "p384-1", Some("ES384")),
        with_kid(&keys.ed25519, "ed25519-1", Some("EdDSA")),
        // an encryption key, as providers publish them next to the signing keys
        {"kty": "RSA", "use": "enc", "kid": "rsa-enc", "alg": "RSA-OAEP", "n": with_kid(&keys.rsa, "x", None)["n"], "e": "AQAB"},
    ]})
}

pub fn claims() -> Value {
    json!({"iss": ISSUER, "aud": AUDIENCE, "sub": "test-user", "client_id": "test-client",
           "scope": format!("{SCOPE} other"), "iat": NOW - 60, "exp": EXP_VALID})
}

pub fn header(alg: &str, kid: &str) -> Value {
    json!({"alg": alg, "typ": "at+jwt", "kid": kid})
}

/// Every fixture token and the outcome it must have against jwks.json at NOW.
fn fixture_tokens(keys: &Keys) -> Vec<(&'static str, String, Result<(), TokenError>)> {
    let rs = header("RS256", "rsa-1");
    let with = |key: &str, value: Value| {
        let mut c = claims();
        c[key] = value;
        c
    };
    let valid = sign(&rs, &claims(), &keys.rsa);
    // the payload of the valid token with a different subject, under the valid signature
    let (head, rest) = valid.split_once('.').unwrap();
    let (_, sig) = rest.split_once('.').unwrap();
    let tampered = format!("{head}.{}.{sig}", encode(with("sub", json!("admin")).to_string().as_bytes()));
    let none = format!("{}.{}.", encode(br#"{"alg":"none","typ":"at+jwt"}"#), encode(claims().to_string().as_bytes()));
    vec![
        ("valid.jwt", valid, Ok(())),
        ("valid-es256.jwt", sign(&header("ES256", "p256-1"), &claims(), &keys.p256), Ok(())),
        ("expired.jwt", sign(&rs, &with("exp", json!(1_000_000_000)), &keys.rsa), Err(TokenError::Expired)),
        ("wrong-aud.jwt", sign(&rs, &with("aud", json!("someone-else")), &keys.rsa), Err(TokenError::Audience)),
        ("wrong-iss.jwt", sign(&rs, &with("iss", json!("https://attacker.test")), &keys.rsa), Err(TokenError::Issuer)),
        ("no-scope.jwt", sign(&rs, &with("scope", json!("other")), &keys.rsa), Err(TokenError::InsufficientScope)),
        ("alg-none.jwt", none, Err(TokenError::Malformed)),
        ("tampered.jwt", tampered, Err(TokenError::Signature)),
        ("unknown-kid.jwt", sign(&header("RS256", "rsa-2"), &claims(), &keys.rsa), Err(TokenError::UnknownKey)),
    ]
}

fn fixture_keys() -> Vec<Jwk> {
    jwk::parse_jwks(&read("jwks.json")).unwrap().0
}

#[test]
#[ignore = "rewrites the fixtures under tests/oauth/"]
fn write_oauth_fixtures() {
    let rng = SystemRandom::new();
    let dir = dir();
    for (name, alg) in [("p256.pk8", &signature::ECDSA_P256_SHA256_FIXED_SIGNING), ("p384.pk8", &signature::ECDSA_P384_SHA384_FIXED_SIGNING)] {
        if !dir.join(name).exists() {
            std::fs::write(dir.join(name), EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap().as_ref()).unwrap();
        }
    }
    if !dir.join("ed25519.pk8").exists() {
        std::fs::write(dir.join("ed25519.pk8"), Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
    }
    let keys = keys();
    let jwks = serde_json::to_string_pretty(&jwks_json(&keys)).unwrap();
    std::fs::write(dir.join("jwks.json"), jwks + "\n").unwrap();
    for (name, token, _) in fixture_tokens(&keys) {
        std::fs::write(dir.join(name), token + "\n").unwrap();
    }
}

/// The committed tokens still have the outcomes the shell tests rely on.
#[test]
fn oauth_fixtures_are_consistent() {
    let keys = fixture_keys();
    assert_eq!(keys.len(), 4, "jwks.json: four signing keys, the encryption key is skipped");
    let expected = fixture_tokens(&self::keys());
    let mut on_disk: Vec<String> = std::fs::read_dir(dir())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|name| name.ends_with(".jwt"))
        .collect();
    on_disk.sort();
    let mut names: Vec<String> = expected.iter().map(|(name, _, _)| name.to_string()).collect();
    names.sort();
    assert_eq!(on_disk, names, "every .jwt file has an expected outcome");
    for (name, _, outcome) in expected {
        let token = String::from_utf8(read(name)).unwrap();
        let result = jwt::validate(token.trim_end(), &keys, &policy(), NOW).map(|_| ());
        assert_eq!(result, outcome, "{name}");
    }
}
