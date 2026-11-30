//! Validation of JWT access tokens (RFC 9068 section 4, following RFC 8725).
//!
//! The order is fixed: shape and size, header, algorithm, type, key, signature, and only then
//! the claims. Nothing about keys comes from the token: "jwk", "jku", "x5u" and "x5c" are
//! ignored, and the algorithm must be on the fixed list and fit the key. Every failure is one
//! TokenError with a fixed text, so no part of a token ever reaches a log or a response.

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Number;

use super::base64url;
use super::jwk::{Alg, Jwk};

/// Larger tokens are refused before anything is decoded.
pub const MAX_TOKEN_BYTES: usize = 8192;
/// Base64url length of a 2 KiB header; real headers are below 200 bytes.
const MAX_HEADER_B64: usize = 2048 * 4 / 3 + 4;
/// Clock difference tolerated between this server and the authorization server.
pub const LEEWAY_SECONDS: i64 = 60;
/// More audiences than a token for a resource server has.
const MAX_AUDIENCES: usize = 32;
/// NumericDate values beyond this (the year 2286) are not a date.
const MAX_NUMERIC_DATE: f64 = 1e13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    Algorithm,
    Type,
    UnknownKey,
    Signature,
    Issuer,
    Audience,
    Expired,
    NotYetValid,
    InsufficientScope,
}

impl TokenError {
    /// The text of error_description and of the response body.
    pub fn description(&self) -> &'static str {
        match self {
            Self::Malformed => "the access token is malformed",
            Self::Algorithm => "the access token algorithm is not accepted",
            Self::Type => "the access token type is not accepted",
            Self::UnknownKey => "no key of the authorization server matches the access token",
            Self::Signature => "the access token signature is not valid",
            Self::Issuer => "the access token was not issued by the expected authorization server",
            Self::Audience => "the access token was not issued for this resource",
            Self::Expired => "the access token has expired",
            Self::NotYetValid => "the access token is not valid yet",
            Self::InsufficientScope => "the access token lacks a required scope",
        }
    }
}

/// The JOSE header members that matter. Unknown members are ignored, among them "jwk", "jku",
/// "x5u" and "x5c", which would let the token choose its own key. Derived Deserialize rejects a
/// member that appears twice, so a second "alg" cannot hide behind the first.
#[derive(Deserialize)]
struct Header {
    alg: String,
    typ: Option<String>,
    kid: Option<String>,
    #[serde(default)]
    crit: Present,
}

/// True when the member is there at all: as an Option, "crit": null would read as absent.
#[derive(Default)]
struct Present(bool);

impl<'de> Deserialize<'de> for Present {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer)?;
        Ok(Self(true))
    }
}

/// A token whose shape, header, algorithm and type passed; the signature is not checked yet.
#[derive(Debug)]
pub struct Unverified<'a> {
    pub alg: Alg,
    pub kid: Option<String>,
    signing_input: &'a [u8],
    signature: Vec<u8>,
    payload_b64: &'a str,
}

/// Derived Deserialize also accepts a JSON array for a struct (fields by position), so the
/// header and the payload must be checked to be objects first.
fn is_json_object(bytes: &[u8]) -> bool {
    bytes.iter().find(|b| !b" \t\n\r".contains(b)) == Some(&b'{')
}

fn decode_object<T: for<'de> Deserialize<'de>>(b64: &str) -> Result<T, TokenError> {
    let bytes = base64url::decode(b64).ok_or(TokenError::Malformed)?;
    if !is_json_object(&bytes) {
        return Err(TokenError::Malformed);
    }
    serde_json::from_slice(&bytes).map_err(|_| TokenError::Malformed)
}

/// Steps before the key: size, compact JWS shape, header, algorithm and type.
pub fn parse(token: &str) -> Result<Unverified<'_>, TokenError> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        return Err(TokenError::Malformed);
    }
    if !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') {
        return Err(TokenError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::Malformed);
    };
    // an empty signature is how unsecured JWTs ("alg": "none") look
    if header_b64.is_empty() || payload_b64.is_empty() || signature_b64.is_empty() || header_b64.len() > MAX_HEADER_B64 {
        return Err(TokenError::Malformed);
    }
    let header: Header = decode_object(header_b64)?;
    // RFC 7515 section 4.1.11: extensions this server does not know must not be ignored
    if header.crit.0 {
        return Err(TokenError::Malformed);
    }
    let alg = Alg::from_name(&header.alg).ok_or(TokenError::Algorithm)?;
    // RFC 9068 asks for "at+jwt"; Keycloak, Entra ID and Okta send "JWT". An ID token (also
    // "JWT") is refused later by the audience, which is the client and not this resource.
    if let Some(typ) = &header.typ {
        let accepted = ["JWT", "at+jwt", "application/at+jwt"];
        if !accepted.iter().any(|a| a.eq_ignore_ascii_case(typ)) {
            return Err(TokenError::Type);
        }
    }
    let signature = base64url::decode(signature_b64).ok_or(TokenError::Malformed)?;
    let signing_input = &token.as_bytes()[..header_b64.len() + 1 + payload_b64.len()];
    Ok(Unverified { alg, kid: header.kid, signing_input, signature, payload_b64 })
}

/// Ok when one of the keys that may sign this token verifies the signature. UnknownKey when no
/// key may sign it, which is the case to fetch the keys again for.
pub fn verify_signature(token: &Unverified, keys: &[Jwk]) -> Result<(), TokenError> {
    let mut candidates = keys
        .iter()
        .filter(|key| key.usable_for(token.alg))
        // with a kid, only the key of that id; a key set entry without kid does not match one
        .filter(|key| token.kid.is_none() || key.kid == token.kid)
        .peekable();
    if candidates.peek().is_none() {
        return Err(TokenError::UnknownKey);
    }
    // every candidate is tried: without a kid, any of them may be the signer
    if candidates.any(|key| key.verify(token.alg, token.signing_input, &token.signature)) {
        Ok(())
    } else {
        Err(TokenError::Signature)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(one) => vec![one],
            Self::Many(many) => many,
        }
    }
}

/// The claims this server checks (RFC 9068 section 2.2). Others are ignored; a claim of the
/// wrong type or one that appears twice makes the token malformed.
#[derive(Deserialize)]
struct Payload {
    iss: Option<String>,
    aud: Option<OneOrMany>,
    exp: Option<Number>,
    nbf: Option<Number>,
    sub: Option<String>,
    client_id: Option<String>,
    azp: Option<String>,
    /// RFC 9068 / RFC 8693: space-separated
    scope: Option<String>,
    /// Entra ID (space-separated string) and Okta (array)
    scp: Option<OneOrMany>,
}

/// What an accepted token tells about the caller, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub sub: Option<String>,
    pub client_id: Option<String>,
}

/// What a token must carry to be accepted.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Compared exactly with "iss", no normalisation (RFC 9068 section 4, step 3).
    pub issuer: String,
    /// "aud" must contain at least one of them.
    pub audiences: Vec<String>,
    /// All of them are required; exact matches, no hierarchy.
    pub scopes: Vec<String>,
}

/// An integer or a finite number of seconds since the epoch (RFC 7519 section 2).
fn numeric_date(value: &Number) -> Result<f64, TokenError> {
    let date = value.as_f64().ok_or(TokenError::Malformed)?;
    if !date.is_finite() || !(0.0..=MAX_NUMERIC_DATE).contains(&date) {
        return Err(TokenError::Malformed);
    }
    Ok(date)
}

/// The claims of a token whose signature was verified, at `now` (seconds since the epoch).
pub fn check_claims(token: &Unverified, policy: &Policy, now: i64) -> Result<Claims, TokenError> {
    let payload: Payload = decode_object(token.payload_b64)?;
    if payload.iss.as_deref() != Some(policy.issuer.as_str()) {
        return Err(TokenError::Issuer);
    }
    // all dates are below 1e13 and exact as f64, and so is a clock below that
    let now = now as f64;
    let leeway = LEEWAY_SECONDS as f64;
    let exp = numeric_date(payload.exp.as_ref().ok_or(TokenError::Malformed)?)?;
    let nbf = payload.nbf.as_ref().map(numeric_date).transpose()?;
    if now > exp + leeway {
        return Err(TokenError::Expired);
    }
    if nbf.is_some_and(|nbf| nbf > now + leeway) {
        return Err(TokenError::NotYetValid);
    }
    let audiences = payload.aud.map(OneOrMany::into_vec).unwrap_or_default();
    if audiences.len() > MAX_AUDIENCES {
        return Err(TokenError::Malformed);
    }
    if !audiences.iter().any(|aud| policy.audiences.contains(aud)) {
        return Err(TokenError::Audience);
    }
    let scp = payload.scp.map(OneOrMany::into_vec).unwrap_or_default();
    let granted: Vec<&str> = payload
        .scope
        .iter()
        .flat_map(|s| s.split(' '))
        .chain(scp.iter().flat_map(|s| s.split(' ')))
        .filter(|s| !s.is_empty())
        .collect();
    if !policy.scopes.iter().all(|required| granted.contains(&required.as_str())) {
        return Err(TokenError::InsufficientScope);
    }
    Ok(Claims { sub: payload.sub, client_id: payload.client_id.or(payload.azp) })
}

/// All steps against a fixed set of keys; the server refreshes its keys on UnknownKey first.
#[cfg(test)]
pub fn validate(token: &str, keys: &[Jwk], policy: &Policy, now: i64) -> Result<Claims, TokenError> {
    let token = parse(token)?;
    verify_signature(&token, keys)?;
    check_claims(&token, policy, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::base64url::encode;
    use crate::oauth::jwk::parse_jwks;
    use crate::oauth::testkeys::{self, NOW, Signer, claims, header, sign, sign_raw, with_kid};
    use serde_json::{Value, json};

    struct Fixture {
        keys: testkeys::Keys,
        jwks: Vec<Jwk>,
    }

    fn fixture() -> Fixture {
        let keys = testkeys::keys();
        let jwks = parse_jwks(testkeys::jwks_json(&keys).to_string().as_bytes()).unwrap().0;
        Fixture { keys, jwks }
    }

    impl Fixture {
        fn check(&self, token: &str) -> Result<Claims, TokenError> {
            validate(token, &self.jwks, &testkeys::policy(), NOW)
        }

        fn rs256(&self, payload: &Value) -> String {
            sign(&header("RS256", "rsa-1"), payload, &self.keys.rsa)
        }

        fn with(&self, key: &str, value: Value) -> Result<Claims, TokenError> {
            let mut c = claims();
            c[key] = value;
            self.check(&self.rs256(&c))
        }

        fn without(&self, key: &str) -> Result<Claims, TokenError> {
            let mut c = claims();
            c.as_object_mut().unwrap().remove(key);
            self.check(&self.rs256(&c))
        }
    }

    #[test]
    fn accepts_every_algorithm() {
        let f = fixture();
        for (alg, kid, signer) in [
            ("RS256", "rsa-1", &f.keys.rsa),
            ("RS384", "rsa-1", &f.keys.rsa),
            ("RS512", "rsa-1", &f.keys.rsa),
            ("PS256", "rsa-1", &f.keys.rsa),
            ("PS384", "rsa-1", &f.keys.rsa),
            ("PS512", "rsa-1", &f.keys.rsa),
            ("ES256", "p256-1", &f.keys.p256),
            ("ES384", "p384-1", &f.keys.p384),
            ("EdDSA", "ed25519-1", &f.keys.ed25519),
        ] {
            let claims = f.check(&sign(&header(alg, kid), &claims(), signer));
            assert_eq!(
                claims,
                Ok(Claims { sub: Some("test-user".into()), client_id: Some("test-client".into()) }),
                "{alg}"
            );
        }
    }

    #[test]
    fn rejects_algorithms_off_the_list() {
        let f = fixture();
        for alg in ["none", "None", "HS256", "HS384", "HS512", "ES512", "rs256", "RS256 ", "RSA-OAEP", "Ed25519", ""] {
            assert_eq!(f.check(&sign(&header(alg, "rsa-1"), &claims(), &f.keys.rsa)), Err(TokenError::Algorithm), "{alg:?}");
        }
        // HS256 with the public RSA modulus as the HMAC secret, the classic key confusion
        let n = testkeys::keys().rsa.public_jwk()["n"].as_str().unwrap().to_string();
        let input = format!("{}.{}", encode(br#"{"alg":"HS256","kid":"rsa-1"}"#), encode(claims().to_string().as_bytes()));
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, n.as_bytes());
        let tag = ring::hmac::sign(&key, input.as_bytes());
        assert_eq!(f.check(&format!("{input}.{}", encode(tag.as_ref()))), Err(TokenError::Algorithm));
        // an unsecured token
        let none = format!("{}.{}.", encode(br#"{"alg":"none"}"#), encode(claims().to_string().as_bytes()));
        assert_eq!(f.check(&none), Err(TokenError::Malformed));
        // alg must be a string
        assert_eq!(f.check(&sign_raw(r#"{"alg":256}"#, &claims().to_string(), &f.keys.rsa)), Err(TokenError::Malformed));
        assert_eq!(f.check(&sign_raw(r#"{"kid":"rsa-1"}"#, &claims().to_string(), &f.keys.rsa)), Err(TokenError::Malformed));
    }

    #[test]
    fn algorithm_must_fit_the_key() {
        let f = fixture();
        // an RSA signature under the kid of the EC key
        assert_eq!(f.check(&sign(&header("RS256", "p256-1"), &claims(), &f.keys.rsa)), Err(TokenError::UnknownKey));
        // an EC signature under the kid of the RSA key
        assert_eq!(f.check(&sign(&header("ES256", "rsa-1"), &claims(), &f.keys.p256)), Err(TokenError::UnknownKey));
        // the key's own alg restricts it
        let jwks = parse_jwks(json!({"keys": [with_kid(&f.keys.rsa, "rsa-1", Some("PS256"))]}).to_string().as_bytes()).unwrap().0;
        let token = sign(&header("RS256", "rsa-1"), &claims(), &f.keys.rsa);
        assert_eq!(validate(&token, &jwks, &testkeys::policy(), NOW), Err(TokenError::UnknownKey));
    }

    #[test]
    fn rejects_crit() {
        let f = fixture();
        for crit in [json!(["exp"]), json!([]), json!(null)] {
            let mut h = header("RS256", "rsa-1");
            h["crit"] = crit.clone();
            assert_eq!(f.check(&sign(&h, &claims(), &f.keys.rsa)), Err(TokenError::Malformed), "{crit}");
        }
    }

    #[test]
    fn keys_from_the_token_are_ignored() {
        let f = fixture();
        let attacker = Signer::generate_p256();
        for (member, value) in [
            ("jwk", attacker.public_jwk()),
            ("jku", json!("https://attacker.test/jwks.json")),
            ("x5u", json!("https://attacker.test/cert.pem")),
            ("x5c", json!(["MIIBszCCAVmgAwIBAgIUQ"])),
        ] {
            let h = json!({"alg": "ES256", "typ": "at+jwt", member: value});
            // no kid: every ES256 key of the key set is tried, none of them is the attacker's
            assert_eq!(f.check(&sign(&h, &claims(), &attacker)), Err(TokenError::Signature), "{member}");
        }
    }

    #[test]
    fn rejects_tampering() {
        let f = fixture();
        let token = f.rs256(&claims());
        let parts: Vec<&str> = token.split('.').collect();
        let other_header = encode(br#"{"alg":"RS256","kid":"rsa-1","typ":"JWT"}"#);
        let mut c = claims();
        c["scope"] = json!("irulescan:scan admin");
        let other_payload = encode(c.to_string().as_bytes());
        assert_eq!(f.check(&format!("{other_header}.{}.{}", parts[1], parts[2])), Err(TokenError::Signature));
        assert_eq!(f.check(&format!("{}.{other_payload}.{}", parts[0], parts[2])), Err(TokenError::Signature));
        let mut sig = crate::oauth::base64url::decode(parts[2]).unwrap();
        sig[10] ^= 0x40;
        assert_eq!(f.check(&format!("{}.{}.{}", parts[0], parts[1], encode(&sig))), Err(TokenError::Signature));
        sig.pop();
        assert_eq!(f.check(&format!("{}.{}.{}", parts[0], parts[1], encode(&sig))), Err(TokenError::Signature));
        // a signature of another token
        let other = f.rs256(&c);
        let other_sig = other.rsplit('.').next().unwrap();
        assert_eq!(f.check(&format!("{}.{}.{other_sig}", parts[0], parts[1])), Err(TokenError::Signature));
        // an EC signature of the wrong length
        let es = sign(&header("ES256", "p256-1"), &claims(), &f.keys.p256);
        let (input, es_sig) = es.rsplit_once('.').unwrap();
        let mut es_sig = crate::oauth::base64url::decode(es_sig).unwrap();
        es_sig.push(0);
        assert_eq!(f.check(&format!("{input}.{}", encode(&es_sig))), Err(TokenError::Signature));
    }

    #[test]
    fn rejects_malformed_tokens() {
        let f = fixture();
        let token = f.rs256(&claims());
        let parts: Vec<&str> = token.split('.').collect();
        let (h, p, s) = (parts[0], parts[1], parts[2]);
        for bad in [
            String::new(),
            format!("{h}.{p}"),
            format!("{h}.{p}.{s}.{s}"),
            format!("{h}.{p}.{s}."),
            format!(".{p}.{s}"),
            format!("{h}..{s}"),
            format!("{h}.{p}.{s}="),
            format!("{h}.{p}.{s} "),
            format!(" {h}.{p}.{s}"),
            format!("{h}.{p}+.{s}"),
            format!("{h}.{p}.{}", s.replace('-', "+")),
            // 341 characters: one character too many for 255 bytes, too few for 256
            format!("{h}.{p}.{}", &s[..s.len() - 1]),
            format!("Bearer {token}"),
            format!("{h}.{p}.{}", "A".repeat(MAX_TOKEN_BYTES)),
            format!("{}.{p}.{s}", encode(b"not json")),
            format!("{}.{p}.{s}", "A".repeat(MAX_HEADER_B64 + 4)),
        ] {
            assert_eq!(f.check(&bad), Err(TokenError::Malformed), "{bad:?}");
        }
        // the header and the payload as arrays, which derived Deserialize would accept
        let array_header = sign_raw(r#"["RS256","at+jwt","rsa-1",null]"#, &claims().to_string(), &f.keys.rsa);
        assert_eq!(f.check(&array_header), Err(TokenError::Malformed));
        let array_payload = sign_raw(
            &header("RS256", "rsa-1").to_string(),
            r#"["https://issuer.test",["irulescan-test"],4102444800,null,"s","c",null,"irulescan:scan",null]"#,
            &f.keys.rsa,
        );
        assert_eq!(f.check(&array_payload), Err(TokenError::Malformed));
        let not_json = sign_raw(&header("RS256", "rsa-1").to_string(), "not json", &f.keys.rsa);
        assert_eq!(f.check(&not_json), Err(TokenError::Malformed));
        // JSON text after the object
        let trailing = sign_raw(&header("RS256", "rsa-1").to_string(), &(claims().to_string() + "{}"), &f.keys.rsa);
        assert_eq!(f.check(&trailing), Err(TokenError::Malformed));
    }

    #[test]
    fn size_limit() {
        let f = fixture();
        let mut c = claims();
        c["pad"] = json!("");
        let base = f.rs256(&c).len();
        // base64 grows by 4/3: the padding that makes the token exactly the limit, and one more
        let fill = (MAX_TOKEN_BYTES - base) * 3 / 4;
        c["pad"] = json!("x".repeat(fill));
        let token = f.rs256(&c);
        assert!(token.len() <= MAX_TOKEN_BYTES && token.len() > MAX_TOKEN_BYTES - 4, "{}", token.len());
        assert!(f.check(&token).is_ok());
        c["pad"] = json!("x".repeat(fill + 3));
        let token = f.rs256(&c);
        assert!(token.len() > MAX_TOKEN_BYTES);
        assert_eq!(f.check(&token), Err(TokenError::Malformed));
    }

    #[test]
    fn rejects_duplicate_members() {
        let f = fixture();
        let dup_alg = sign_raw(r#"{"alg":"RS256","kid":"rsa-1","alg":"HS256"}"#, &claims().to_string(), &f.keys.rsa);
        assert_eq!(f.check(&dup_alg), Err(TokenError::Malformed));
        let payload = claims().to_string();
        let dup_exp = format!("{},\"exp\":1000000000}}", payload.trim_end_matches('}'));
        let token = sign_raw(&header("RS256", "rsa-1").to_string(), &dup_exp, &f.keys.rsa);
        assert_eq!(f.check(&token), Err(TokenError::Malformed));
        let dup_aud = format!("{},\"aud\":\"someone\"}}", payload.trim_end_matches('}'));
        let token = sign_raw(&header("RS256", "rsa-1").to_string(), &dup_aud, &f.keys.rsa);
        assert_eq!(f.check(&token), Err(TokenError::Malformed));
    }

    #[test]
    fn key_selection() {
        let f = fixture();
        assert_eq!(f.check(&sign(&header("RS256", "rsa-2"), &claims(), &f.keys.rsa)), Err(TokenError::UnknownKey));
        assert_eq!(f.check(&sign(&json!({"alg": "RS256"}), &claims(), &f.keys.rsa)), Ok(testkeys_claims()));
        // without kid, two keys of the same type: the one that signed verifies
        let (first, second) = (Signer::generate_p256(), Signer::generate_p256());
        let jwks = parse_jwks(json!({"keys": [first.public_jwk(), second.public_jwk()]}).to_string().as_bytes()).unwrap().0;
        for signer in [&first, &second] {
            let token = sign(&json!({"alg": "ES256"}), &claims(), signer);
            assert!(validate(&token, &jwks, &testkeys::policy(), NOW).is_ok());
        }
        let third = Signer::generate_p256();
        let token = sign(&json!({"alg": "ES256"}), &claims(), &third);
        assert_eq!(validate(&token, &jwks, &testkeys::policy(), NOW), Err(TokenError::Signature));
        // a kid that the key set entries do not carry
        let token = sign(&json!({"alg": "ES256", "kid": "k"}), &claims(), &first);
        assert_eq!(validate(&token, &jwks, &testkeys::policy(), NOW), Err(TokenError::UnknownKey));
        // no key of the type at all
        assert_eq!(validate(&f.rs256(&claims()), &jwks, &testkeys::policy(), NOW), Err(TokenError::UnknownKey));
    }

    fn testkeys_claims() -> Claims {
        Claims { sub: Some("test-user".into()), client_id: Some("test-client".into()) }
    }

    #[test]
    fn type_rule() {
        let f = fixture();
        for (typ, ok) in [
            (Some("at+jwt"), true),
            (Some("AT+JWT"), true),
            (Some("application/at+jwt"), true),
            (Some("JWT"), true),
            (Some("jwt"), true),
            (None, true),
            (Some("id_token"), false),
            (Some("JOSE"), false),
            (Some("application/jwt"), false),
            (Some(""), false),
        ] {
            let mut h = json!({"alg": "RS256", "kid": "rsa-1"});
            if let Some(typ) = typ {
                h["typ"] = json!(typ);
            }
            let result = f.check(&sign(&h, &claims(), &f.keys.rsa));
            assert_eq!(result.is_ok(), ok, "{typ:?}: {result:?}");
            if !ok {
                assert_eq!(result, Err(TokenError::Type));
            }
        }
    }

    #[test]
    fn issuer() {
        let f = fixture();
        assert_eq!(f.with("iss", json!("https://issuer.test/")), Err(TokenError::Issuer));
        assert_eq!(f.with("iss", json!("HTTPS://issuer.test")), Err(TokenError::Issuer));
        assert_eq!(f.with("iss", json!("")), Err(TokenError::Issuer));
        assert_eq!(f.without("iss"), Err(TokenError::Issuer));
        assert_eq!(f.with("iss", json!(["https://issuer.test"])), Err(TokenError::Malformed));
    }

    #[test]
    fn audience() {
        let f = fixture();
        assert!(f.with("aud", json!("irulescan-test")).is_ok());
        assert!(f.with("aud", json!(["other", "irulescan-test"])).is_ok());
        assert_eq!(f.with("aud", json!(["other"])), Err(TokenError::Audience));
        assert_eq!(f.with("aud", json!([])), Err(TokenError::Audience));
        assert_eq!(f.with("aud", json!("irulescan-test/")), Err(TokenError::Audience));
        assert_eq!(f.without("aud"), Err(TokenError::Audience));
        assert_eq!(f.with("aud", json!(5)), Err(TokenError::Malformed));
        assert_eq!(f.with("aud", json!([5])), Err(TokenError::Malformed));
        let many: Vec<String> = (0..=MAX_AUDIENCES).map(|i| format!("a{i}")).collect();
        assert_eq!(f.with("aud", json!(many)), Err(TokenError::Malformed));
    }

    #[test]
    fn expiry() {
        let f = fixture();
        assert!(f.with("exp", json!(NOW - LEEWAY_SECONDS)).is_ok());
        assert_eq!(f.with("exp", json!(NOW - LEEWAY_SECONDS - 1)), Err(TokenError::Expired));
        assert!(f.with("exp", json!(NOW as f64 - 59.5)).is_ok());
        assert_eq!(f.with("exp", json!(NOW as f64 - 60.5)), Err(TokenError::Expired));
        assert_eq!(f.without("exp"), Err(TokenError::Malformed));
        assert_eq!(f.with("exp", json!(null)), Err(TokenError::Malformed));
        assert_eq!(f.with("exp", json!("4102444800")), Err(TokenError::Malformed));
        assert_eq!(f.with("exp", json!(-1)), Err(TokenError::Malformed));
        assert_eq!(f.with("exp", json!(1e14)), Err(TokenError::Malformed));
        assert_eq!(f.with("exp", json!(u64::MAX)), Err(TokenError::Malformed));
        assert_eq!(f.with("exp", json!(i64::MIN)), Err(TokenError::Malformed));
        // a number JSON cannot hold as f64
        let raw = format!("{},\"exp\":1e400}}", {
            let mut c = claims();
            c.as_object_mut().unwrap().remove("exp");
            c.to_string().trim_end_matches('}').to_string()
        });
        assert_eq!(f.check(&sign_raw(&header("RS256", "rsa-1").to_string(), &raw, &f.keys.rsa)), Err(TokenError::Malformed));
    }

    #[test]
    fn not_before() {
        let f = fixture();
        assert!(f.with("nbf", json!(NOW + LEEWAY_SECONDS)).is_ok());
        assert_eq!(f.with("nbf", json!(NOW + LEEWAY_SECONDS + 1)), Err(TokenError::NotYetValid));
        assert!(f.with("nbf", json!(0)).is_ok());
        assert_eq!(f.with("nbf", json!("0")), Err(TokenError::Malformed));
        // iat is not checked
        assert!(f.with("iat", json!(NOW + 3600)).is_ok());
    }

    #[test]
    fn scopes() {
        let f = fixture();
        let scoped = |scope: Option<Value>, scp: Option<Value>| {
            let mut c = claims();
            let o = c.as_object_mut().unwrap();
            o.remove("scope");
            if let Some(scope) = scope {
                o.insert("scope".into(), scope);
            }
            if let Some(scp) = scp {
                o.insert("scp".into(), scp);
            }
            f.check(&f.rs256(&c))
        };
        assert!(scoped(Some(json!("irulescan:scan")), None).is_ok());
        assert!(scoped(Some(json!("a  irulescan:scan b")), None).is_ok());
        assert!(scoped(None, Some(json!("other irulescan:scan"))).is_ok());
        assert!(scoped(None, Some(json!(["other", "irulescan:scan"]))).is_ok());
        assert!(scoped(Some(json!("other")), Some(json!(["irulescan:scan"]))).is_ok());
        assert_eq!(scoped(None, None), Err(TokenError::InsufficientScope));
        assert_eq!(scoped(Some(json!("")), None), Err(TokenError::InsufficientScope));
        assert_eq!(scoped(Some(json!("irulescan:scanx irulescan")), None), Err(TokenError::InsufficientScope));
        assert_eq!(scoped(Some(json!("IRULESCAN:SCAN")), None), Err(TokenError::InsufficientScope));
        assert_eq!(scoped(Some(json!("irulescan")), None), Err(TokenError::InsufficientScope));
        assert_eq!(scoped(Some(json!(["irulescan:scan"])), None), Err(TokenError::Malformed));
        // every required scope must be there
        let mut policy = testkeys::policy();
        policy.scopes.push("second".into());
        let token = f.rs256(&claims());
        assert_eq!(validate(&token, &f.jwks, &policy, NOW), Err(TokenError::InsufficientScope));
        policy.scopes.clear();
        let mut c = claims();
        c.as_object_mut().unwrap().remove("scope");
        assert!(validate(&f.rs256(&c), &f.jwks, &policy, NOW).is_ok());
    }

    #[test]
    fn claims_for_the_log() {
        let f = fixture();
        let mut c = claims();
        c.as_object_mut().unwrap().remove("client_id");
        c["azp"] = json!("entra-app");
        assert_eq!(f.check(&f.rs256(&c)).unwrap().client_id.as_deref(), Some("entra-app"));
        assert_eq!(f.with("sub", json!(5)), Err(TokenError::Malformed));
        assert_eq!(f.without("sub").unwrap().sub, None);
    }

    #[test]
    fn descriptions_are_fixed_and_distinct() {
        use TokenError::*;
        let all = [Malformed, Algorithm, Type, UnknownKey, Signature, Issuer, Audience, Expired, NotYetValid, InsufficientScope];
        let texts: std::collections::HashSet<&str> = all.iter().map(TokenError::description).collect();
        assert_eq!(texts.len(), all.len());
        // they go into a quoted-string of WWW-Authenticate
        assert!(texts.iter().all(|t| t.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')));
    }
}
