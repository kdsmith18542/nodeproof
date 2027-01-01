//! Hybrid Ed25519 + ML-DSA-65 signing for NodeProof runs.
//!
//! A signed run is an [`Envelope`]. Its `signed` object holds the suite ID, the
//! FIPS 204 context string, the key fingerprint, the signing time and the whole
//! run. Both signatures cover the same bytes: the RFC 8785 (JCS) canonical
//! encoding of `signed`, so every field of the run is covered, unknown ones
//! included. `signed_sha256` is the SHA-256 of those bytes and serves as the
//! receipt ID; it never depends on signature bytes.
//!
//! Verification is AND-composed and fails closed:
//! - both signatures must be present and valid over identical bytes; a missing
//!   half is [`Status::Unverifiable`], never an Ed25519-only pass;
//! - Ed25519 uses `verify_strict` and rejects weak (small-order) keys;
//! - an ML-DSA signature must re-encode to exactly the bytes given, so only the
//!   canonical encoding of a signature verifies;
//! - the key must match a fingerprint the verifier already trusts;
//! - unknown suites, formats or contexts are never accepted;
//! - repeated object keys and integers that JSON readers may round are
//!   rejected, so every reader sees the values that were signed.
//!
//! The signer verifies every envelope it makes before returning it, and ML-DSA
//! signing is hedged (randomized, FIPS 204 default).

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, KeyExport as _, Keypair as _, MlDsa65, common::getrandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
pub use zeroize::Zeroizing;

mod strict_json;

/// Hybrid suite: Ed25519 (RFC 8032, strict verification) AND ML-DSA-65
/// (FIPS 204, pure mode, hedged signing).
pub const SUITE_HYBRID_V1: &str = "nodeproof/ed25519+ml-dsa-65/v1";
/// FIPS 204 context string for NodeProof run reports. Any other use must have
/// its own context and its own keys.
pub const CONTEXT_RUN_REPORT_V1: &str = "nodeproof/run-report/v1";
pub const ENVELOPE_FORMAT: &str = "nodeproof-signed-envelope/v1";
pub const PUBLIC_KEY_FORMAT: &str = "nodeproof-public-key/v1";
pub const SECRET_KEY_FORMAT: &str = "nodeproof-signing-key/v1";

pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// A suite the verifier accepts, with the period in which signatures made
/// with it are accepted (RFC 3339, `signed_at`). Retiring a suite or adding
/// one is a change to this table, not to the envelope format.
#[derive(Debug, Clone, Copy)]
pub struct AcceptedSuite {
    pub id: &'static str,
    pub not_before: &'static str,
    pub not_after: Option<&'static str>,
}

pub const ACCEPTED_SUITES: &[AcceptedSuite] = &[AcceptedSuite {
    id: SUITE_HYBRID_V1,
    not_before: "2026-12-01T00:00:00Z",
    not_after: None,
}];

/// A hybrid signing key: one Ed25519 key and one ML-DSA-65 key, used only
/// together and only for NodeProof run reports.
pub struct SigningKey {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: Box<ml_dsa::SigningKey<MlDsa65>>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("fingerprint", &self.public_key().fingerprint)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretKeyFile {
    format: String,
    suite: String,
    /// 32-byte Ed25519 secret seed, base64.
    ed25519_seed: String,
    /// 32-byte ML-DSA-65 key generation seed (xi), base64.
    ml_dsa_65_seed: String,
    /// Fingerprint of the matching public key, checked on load.
    fingerprint: String,
}

impl Drop for SecretKeyFile {
    fn drop(&mut self) {
        self.ed25519_seed.zeroize();
        self.ml_dsa_65_seed.zeroize();
    }
}

impl SigningKey {
    /// Generate a new key pair from the operating system's random source.
    pub fn generate() -> Result<Self> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut ml_seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *ed_seed).map_err(|err| anyhow!("system RNG failed: {err}"))?;
        getrandom::fill(&mut *ml_seed).map_err(|err| anyhow!("system RNG failed: {err}"))?;
        Ok(Self::from_seeds(&ed_seed, &ml_seed))
    }

    /// Build a key from its two 32-byte seeds.
    pub fn from_seeds(ed25519_seed: &[u8; 32], ml_dsa_seed: &[u8; 32]) -> Self {
        let ml_seed = ml_dsa::Seed::from(*ml_dsa_seed);
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519_seed),
            ml_dsa: Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed)),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        let ed = self.ed25519.verifying_key().to_bytes();
        let ml = self.ml_dsa.verifying_key().encode();
        PublicKey::from_parts(&ed, ml.as_slice())
    }

    /// Serialize the secret key file (seeds in base64). Store it with
    /// owner-only permissions.
    pub fn to_secret_json(&self) -> Zeroizing<String> {
        let file = SecretKeyFile {
            format: SECRET_KEY_FORMAT.to_string(),
            suite: SUITE_HYBRID_V1.to_string(),
            ed25519_seed: B64.encode(Zeroizing::new(self.ed25519.to_bytes())),
            ml_dsa_65_seed: B64.encode(self.ml_dsa.to_seed().as_slice()),
            fingerprint: self.public_key().fingerprint,
        };
        Zeroizing::new(serde_json::to_string_pretty(&file).expect("secret key file serializes"))
    }

    pub fn from_secret_json(text: &str) -> Result<Self> {
        let file: SecretKeyFile =
            serde_json::from_str(text).context("signing key file is not valid")?;
        if file.format != SECRET_KEY_FORMAT {
            bail!(
                "signing key file has format `{}`, expected `{SECRET_KEY_FORMAT}`",
                file.format
            );
        }
        if file.suite != SUITE_HYBRID_V1 {
            bail!(
                "signing key file is for suite `{}`, expected `{SUITE_HYBRID_V1}`",
                file.suite
            );
        }
        let ed = Zeroizing::new(decode_fixed::<32>(&file.ed25519_seed, "ed25519_seed")?);
        let ml = Zeroizing::new(decode_fixed::<32>(&file.ml_dsa_65_seed, "ml_dsa_65_seed")?);
        let key = Self::from_seeds(&ed, &ml);
        if key.public_key().fingerprint != file.fingerprint {
            bail!("signing key file fingerprint does not match its seeds");
        }
        Ok(key)
    }

    /// Sign `payload` (a JSON object, normally a whole run) and return the
    /// envelope. The envelope is verified before it is returned.
    pub fn sign(&self, payload_type: &str, payload: Value, signed_at: &str) -> Result<Envelope> {
        let public_key = self.public_key();
        let signed = json!({
            "suite": SUITE_HYBRID_V1,
            "context": CONTEXT_RUN_REPORT_V1,
            "key_fingerprint": public_key.fingerprint,
            "signed_at": signed_at,
            "payload_type": payload_type,
            "payload": payload,
        });
        let bytes = canonical_bytes(&signed)?;
        let ed_sig = self.ed25519.sign(&bytes);
        let ml_sig = self
            .ml_dsa
            .expanded_key()
            .sign_randomized(
                &bytes,
                CONTEXT_RUN_REPORT_V1.as_bytes(),
                &mut getrandom::SysRng,
            )
            .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?;
        let envelope = Envelope {
            format: ENVELOPE_FORMAT.to_string(),
            signed,
            signed_sha256: sha256_hex(&bytes),
            public_key: Some(public_key.clone()),
            signatures: Signatures {
                ed25519: Some(B64.encode(ed_sig.to_bytes())),
                ml_dsa_65: Some(B64.encode(ml_sig.encode().as_slice())),
            },
        };
        // Check what a recipient will read: the serialized text, not the value
        // in memory.
        let check = verify(&Envelope::from_json(&envelope.to_json())?, &public_key);
        if check.status != Status::Valid {
            bail!("verify-after-sign failed: {}", check.reasons.join("; "));
        }
        Ok(envelope)
    }
}

/// The public half of a [`SigningKey`]. `fingerprint` is
/// `SHA-256(ed25519_pk ‖ ml_dsa_65_pk)` in lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub format: String,
    pub suite: String,
    pub ed25519: String,
    pub ml_dsa_65: String,
    pub fingerprint: String,
}

impl PublicKey {
    fn from_parts(ed25519: &[u8], ml_dsa_65: &[u8]) -> Self {
        Self {
            format: PUBLIC_KEY_FORMAT.to_string(),
            suite: SUITE_HYBRID_V1.to_string(),
            ed25519: B64.encode(ed25519),
            ml_dsa_65: B64.encode(ml_dsa_65),
            fingerprint: key_fingerprint(ed25519, ml_dsa_65),
        }
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let key: Self = serde_json::from_str(text).context("public key file is not valid")?;
        key.validate()?;
        Ok(key)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("public key serializes")
    }

    /// Check format, suite, lengths, that the Ed25519 key is a valid point
    /// that is not of small order, and that the fingerprint matches.
    pub fn validate(&self) -> Result<()> {
        self.decode().map(|_| ())
    }

    fn decode(&self) -> Result<(ed25519_dalek::VerifyingKey, ml_dsa::VerifyingKey<MlDsa65>)> {
        if self.format != PUBLIC_KEY_FORMAT {
            bail!(
                "public key has format `{}`, expected `{PUBLIC_KEY_FORMAT}`",
                self.format
            );
        }
        if self.suite != SUITE_HYBRID_V1 {
            bail!("public key is for suite `{}`", self.suite);
        }
        let ed = decode_fixed::<ED25519_PUBLIC_KEY_LEN>(&self.ed25519, "ed25519 public key")?;
        let ml = decode_exact(
            &self.ml_dsa_65,
            ML_DSA_65_PUBLIC_KEY_LEN,
            "ML-DSA-65 public key",
        )?;
        if key_fingerprint(&ed, &ml) != self.fingerprint {
            bail!("public key fingerprint does not match its keys");
        }
        let ed_key = ed25519_dalek::VerifyingKey::from_bytes(&ed)
            .map_err(|_| anyhow!("ed25519 public key is not a valid curve point"))?;
        if ed_key.is_weak() {
            bail!("ed25519 public key has small order and is rejected");
        }
        let ml_key = decode_ml_dsa_key(&ml)?;
        Ok((ed_key, ml_key))
    }
}

/// Both signatures; a missing field is kept as `None` so the verifier can
/// report it instead of failing to parse.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signatures {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65: Option<String>,
}

/// A signed payload. Only `signed` is covered by the signatures; the other
/// fields are checked against it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub format: String,
    #[serde(deserialize_with = "strict_json::value")]
    pub signed: Value,
    /// SHA-256 of the canonical bytes of `signed`: the receipt ID.
    pub signed_sha256: String,
    /// Copy of the signer's public key, for convenience only. Trust comes
    /// from the key the verifier is given, never from this copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PublicKey>,
    pub signatures: Signatures,
}

impl Envelope {
    pub fn from_json(text: &str) -> Result<Self> {
        serde_json::from_str(text)
            .context("signed envelope is not valid JSON in the expected shape")
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("envelope serializes")
    }

    pub fn payload(&self) -> Option<&Value> {
        self.signed.get("payload")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    /// Both signatures are present and valid, by the trusted key.
    Valid,
    /// Something was checked and failed: tampering, a wrong key, a bad or
    /// non-canonical signature.
    Invalid,
    /// It could not be checked: unknown format or suite, or missing material.
    /// Never treated as valid.
    Unverifiable,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verification {
    pub status: Status,
    pub reasons: Vec<String>,
    pub signed_sha256: Option<String>,
    pub key_fingerprint: Option<String>,
    pub signed_at: Option<String>,
    pub ed25519_valid: bool,
    pub ml_dsa_65_valid: bool,
}

impl Verification {
    /// A result for material that could not be checked at all.
    pub fn unverifiable(reason: impl Into<String>) -> Self {
        Self {
            status: Status::Unverifiable,
            reasons: vec![reason.into()],
            signed_sha256: None,
            key_fingerprint: None,
            signed_at: None,
            ed25519_valid: false,
            ml_dsa_65_valid: false,
        }
    }
}

/// Verify an envelope against a public key the caller already trusts.
pub fn verify(envelope: &Envelope, trusted: &PublicKey) -> Verification {
    let mut out = Verification {
        status: Status::Valid,
        reasons: Vec::new(),
        signed_sha256: None,
        key_fingerprint: None,
        signed_at: None,
        ed25519_valid: false,
        ml_dsa_65_valid: false,
    };
    let unverifiable = |mut out: Verification, reason: String| {
        out.status = Status::Unverifiable;
        out.reasons.push(reason);
        out
    };
    let invalid = |mut out: Verification, reason: String| {
        out.status = Status::Invalid;
        out.reasons.push(reason);
        out
    };

    if envelope.format != ENVELOPE_FORMAT {
        return unverifiable(
            out,
            format!("unknown envelope format `{}`", envelope.format),
        );
    }
    let Some(signed) = envelope.signed.as_object() else {
        return unverifiable(out, "`signed` is not a JSON object".to_string());
    };
    let field = |name: &str| signed.get(name).and_then(Value::as_str);
    let Some(suite_id) = field("suite") else {
        return unverifiable(out, "no suite named".to_string());
    };
    let Some(suite) = ACCEPTED_SUITES.iter().find(|s| s.id == suite_id) else {
        return unverifiable(out, format!("suite `{suite_id}` is not accepted"));
    };
    out.key_fingerprint = field("key_fingerprint").map(str::to_string);
    out.signed_at = field("signed_at").map(str::to_string);

    let (Some(ed_b64), Some(ml_b64)) =
        (&envelope.signatures.ed25519, &envelope.signatures.ml_dsa_65)
    else {
        let missing = match (&envelope.signatures.ed25519, &envelope.signatures.ml_dsa_65) {
            (None, None) => "both signatures are missing",
            (None, _) => "the Ed25519 signature is missing",
            _ => "the ML-DSA-65 signature is missing",
        };
        return unverifiable(out, format!("{missing}; both are required"));
    };
    if ed_b64.is_empty() || ml_b64.is_empty() {
        return unverifiable(out, "a signature is empty; both are required".to_string());
    }

    let (ed_key, ml_key) = match trusted.decode() {
        Ok(keys) => keys,
        Err(err) => return unverifiable(out, format!("trusted public key rejected: {err}")),
    };
    if field("context") != Some(CONTEXT_RUN_REPORT_V1) {
        return invalid(
            out,
            "context string is not a NodeProof run report".to_string(),
        );
    }
    if out.key_fingerprint.as_deref() != Some(trusted.fingerprint.as_str()) {
        return invalid(
            out,
            "signed by a different key than the one trusted (fingerprint mismatch)".to_string(),
        );
    }
    if let Some(embedded) = &envelope.public_key
        && embedded != trusted
    {
        return invalid(
            out,
            "embedded public key differs from the trusted key".to_string(),
        );
    }
    match out.signed_at.as_deref().map(within_suite_period(suite)) {
        Some(Ok(())) => {}
        Some(Err(reason)) => return invalid(out, reason),
        None => return invalid(out, "no signed_at time".to_string()),
    }

    let bytes = match canonical_bytes(&envelope.signed) {
        Ok(bytes) => bytes,
        Err(err) => return unverifiable(out, format!("cannot canonicalize `signed`: {err}")),
    };
    let digest = sha256_hex(&bytes);
    out.signed_sha256 = Some(digest.clone());
    if envelope.signed_sha256 != digest {
        out.status = Status::Invalid;
        out.reasons
            .push("signed_sha256 does not match the signed content".to_string());
    }

    match decode_exact(ed_b64, ED25519_SIGNATURE_LEN, "Ed25519 signature") {
        Ok(sig) => {
            let sig = ed25519_dalek::Signature::from_slice(&sig).expect("length checked");
            out.ed25519_valid = ed_key.verify_strict(&bytes, &sig).is_ok();
        }
        Err(err) => out.reasons.push(err.to_string()),
    }
    match decode_exact(ml_b64, ML_DSA_65_SIGNATURE_LEN, "ML-DSA-65 signature") {
        Ok(sig) => {
            out.ml_dsa_65_valid =
                ml_dsa_65_verify(&ml_key, &bytes, CONTEXT_RUN_REPORT_V1.as_bytes(), &sig);
        }
        Err(err) => out.reasons.push(err.to_string()),
    }
    if !out.ed25519_valid {
        out.reasons
            .push("Ed25519 signature is not valid".to_string());
    }
    if !out.ml_dsa_65_valid {
        out.reasons
            .push("ML-DSA-65 signature is not valid".to_string());
    }
    if !(out.ed25519_valid && out.ml_dsa_65_valid) {
        out.status = Status::Invalid;
    }
    out
}

fn within_suite_period(suite: &AcceptedSuite) -> impl Fn(&str) -> Result<(), String> + '_ {
    move |at: &str| {
        let parse = |t: &str| {
            humantime::parse_rfc3339(t).map_err(|_| format!("`{t}` is not an RFC 3339 UTC time"))
        };
        let at_time = parse(at)?;
        let start = parse(suite.not_before)?;
        let end = suite.not_after.map(parse).transpose()?;
        if at_time < start || end.is_some_and(|end| at_time > end) {
            return Err(format!(
                "signed_at {at} is outside the period suite `{}` is accepted",
                suite.id
            ));
        }
        Ok(())
    }
}

/// RFC 8785 (JCS) canonical bytes of a JSON value. JCS writes numbers as IEEE
/// 754 doubles, so integers beyond 2^53 - 1, which could collide, are refused.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>> {
    strict_json::check_integers(value)?;
    serde_json_canonicalizer::to_vec(value).context("JSON canonicalization failed")
}

/// `SHA-256(ed25519_pk ‖ ml_dsa_65_pk)` in lowercase hex.
pub fn key_fingerprint(ed25519: &[u8], ml_dsa_65: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ed25519);
    hasher.update(ml_dsa_65);
    format!("{:x}", hasher.finalize())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Decode an ML-DSA-65 public key. Any 1952-byte string decodes in FIPS 204,
/// so this checks length and that the key re-encodes to the same bytes.
pub fn decode_ml_dsa_key(bytes: &[u8]) -> Result<ml_dsa::VerifyingKey<MlDsa65>> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
        .map_err(|_| anyhow!("ML-DSA-65 public key must be {ML_DSA_65_PUBLIC_KEY_LEN} bytes"))?;
    let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    if key.to_bytes().as_slice() != bytes {
        bail!("ML-DSA-65 public key is not canonically encoded");
    }
    Ok(key)
}

/// FIPS 204 ML-DSA.Verify with a context string, accepting only the canonical
/// encoding of the signature (it must decode and re-encode to the same bytes).
pub fn ml_dsa_65_verify(
    key: &ml_dsa::VerifyingKey<MlDsa65>,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(sig) = ml_dsa::Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    if sig.encode().as_slice() != signature {
        return false;
    }
    key.verify_with_context(message, context, &sig)
}

fn decode_b64(text: &str, what: &str) -> Result<Vec<u8>> {
    B64.decode(text)
        .map_err(|_| anyhow!("{what} is not valid base64"))
}

fn decode_exact(text: &str, len: usize, what: &str) -> Result<Vec<u8>> {
    let bytes = decode_b64(text, what)?;
    if bytes.len() != len {
        bail!("{what} must be {len} bytes, got {}", bytes.len());
    }
    if B64.encode(&bytes) != text {
        bail!("{what} is not canonical base64");
    }
    Ok(bytes)
}

fn decode_fixed<const N: usize>(text: &str, what: &str) -> Result<[u8; N]> {
    let bytes = decode_exact(text, N, what)?;
    Ok(bytes.try_into().expect("length checked"))
}
