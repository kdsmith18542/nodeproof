//! Hybrid Ed25519 + ML-DSA-65 signing of runs at the end of `check node`, the
//! `keys generate` command and `report verify` (PIVOT_PLAN.md item 0).

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nodeproof_core::{Config, NodeCheckRun};
use nodeproof_sign::{
    Envelope, PublicKey, SigningKey, Status, Verification, canonical_bytes, sha256_hex,
};
use serde_json::json;

/// Payload type of a signed `check node` run.
pub const RUN_PAYLOAD_TYPE: &str = "nodeproof.run";
pub const SECRET_KEY_FILE: &str = "nodeproof-signing.key";
pub const PUBLIC_KEY_FILE: &str = "nodeproof-signing.pub.json";

/// Writes a new hybrid key pair into `dir`, refusing to replace existing files.
pub fn generate_keys(dir: &Path) -> Result<(PathBuf, PathBuf, String)> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("cannot create key directory {}", dir.display()))?;
    let key = SigningKey::generate()?;
    let public = key.public_key();
    let secret_path = dir.join(SECRET_KEY_FILE);
    let public_path = dir.join(PUBLIC_KEY_FILE);
    for path in [&secret_path, &public_path] {
        if path.exists() {
            anyhow::bail!(
                "{} already exists; move it away first, since replacing a key breaks verification of runs it signed",
                path.display()
            );
        }
    }
    write_new(&secret_path, key.to_secret_json().as_bytes(), true)?;
    write_new(&public_path, public.to_json().as_bytes(), false)?;
    Ok((secret_path, public_path, public.fingerprint))
}

fn write_new(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    Ok(())
}

/// Loads a signing key file, warning when others can read it.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read signing key {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.permissions().mode() & 0o077 != 0
        {
            eprintln!(
                "warning: signing key {} can be read by other users; run `chmod 600` on it",
                path.display()
            );
        }
    }
    SigningKey::from_secret_json(&text)
        .with_context(|| format!("invalid signing key file {}", path.display()))
}

pub fn signed_dir(config: &Config) -> PathBuf {
    config.nodeproof.data_dir.join("signed")
}

pub fn signed_path(config: &Config, run_id: &str) -> PathBuf {
    signed_dir(config).join(format!("{run_id}.json"))
}

/// Signs the finished run and stores the envelope beside the run store.
pub fn sign_and_store_run(
    config: &Config,
    key: &SigningKey,
    run: &NodeCheckRun,
    signed_at: &str,
) -> Result<(PathBuf, Envelope)> {
    let payload = serde_json::to_value(run)?;
    let envelope = key.sign(RUN_PAYLOAD_TYPE, payload, signed_at)?;
    std::fs::create_dir_all(signed_dir(config))?;
    let path = signed_path(config, &run.id);
    write_new(&path, envelope.to_json().as_bytes(), false)?;
    Ok((path, envelope))
}

/// A stored signed run, checked only for internal consistency (its receipt ID
/// matches its bytes). Authenticity needs `report verify` with a trusted key.
pub fn load_signed_run(
    config: &Config,
    run_id: &str,
) -> Result<Option<(PathBuf, Envelope, NodeCheckRun)>> {
    let path = signed_path(config, run_id);
    if !path.exists() {
        return Ok(None);
    }
    let envelope = Envelope::from_json(&std::fs::read_to_string(&path)?)
        .with_context(|| format!("unreadable signed run {}", path.display()))?;
    let actual = sha256_hex(&canonical_bytes(&envelope.signed)?);
    if actual != envelope.signed_sha256 {
        anyhow::bail!(
            "signed run {} does not match its own receipt ID; it was edited after signing. Check it with `nodeproof report verify`",
            path.display()
        );
    }
    let payload = envelope.payload().cloned().unwrap_or_default();
    let run: NodeCheckRun = serde_json::from_value(payload).with_context(|| {
        format!(
            "signed run {} does not hold a NodeProof run",
            path.display()
        )
    })?;
    Ok(Some((path, envelope, run)))
}

pub struct VerifyOutcome {
    pub verification: Verification,
    pub run: Option<NodeCheckRun>,
}

/// Verifies an envelope file against a trusted public key file. Problems
/// reading either file make the result UNVERIFIABLE, never VALID.
pub fn verify_files(
    envelope: &Path,
    public_key: &Path,
    expect_nonce: Option<&str>,
) -> VerifyOutcome {
    let unverifiable = |reason: String| VerifyOutcome {
        verification: Verification::unverifiable(reason),
        run: None,
    };
    let trusted = match std::fs::read_to_string(public_key)
        .map_err(anyhow::Error::from)
        .and_then(|text| PublicKey::from_json(&text))
    {
        Ok(key) => key,
        Err(err) => {
            return unverifiable(format!(
                "trusted public key {}: {err:#}",
                public_key.display()
            ));
        }
    };
    let env = match std::fs::read_to_string(envelope)
        .map_err(anyhow::Error::from)
        .and_then(|text| Envelope::from_json(&text))
    {
        Ok(env) => env,
        Err(err) => return unverifiable(format!("signed run {}: {err:#}", envelope.display())),
    };
    let mut verification = nodeproof_sign::verify(&env, &trusted);
    if verification.status != Status::Valid {
        return VerifyOutcome {
            verification,
            run: None,
        };
    }
    if env.signed.get("payload_type").and_then(|v| v.as_str()) != Some(RUN_PAYLOAD_TYPE) {
        verification.status = Status::Unverifiable;
        verification
            .reasons
            .push(format!("payload is not a {RUN_PAYLOAD_TYPE}"));
        return VerifyOutcome {
            verification,
            run: None,
        };
    }
    let run: NodeCheckRun = match serde_json::from_value(env.payload().cloned().unwrap_or_default())
    {
        Ok(run) => run,
        Err(err) => {
            verification.status = Status::Unverifiable;
            verification
                .reasons
                .push(format!("signed payload is not a readable run: {err}"));
            return VerifyOutcome {
                verification,
                run: None,
            };
        }
    };
    if let Some(expected) = expect_nonce
        && run.nonce.as_deref() != Some(expected)
    {
        verification.status = Status::Invalid;
        verification.reasons.push(format!(
            "nonce mismatch: expected {expected}, run has {}",
            run.nonce.as_deref().unwrap_or("none")
        ));
        return VerifyOutcome {
            verification,
            run: None,
        };
    }
    VerifyOutcome {
        verification,
        run: Some(run),
    }
}

pub fn status_exit_code(status: Status) -> i32 {
    match status {
        Status::Valid => 0,
        Status::Invalid => 3,
        Status::Unverifiable => 4,
    }
}

pub fn verify_json(outcome: &VerifyOutcome) -> serde_json::Value {
    let v = &outcome.verification;
    json!({
        "status": v.status,
        "reasons": v.reasons,
        "receipt_id": v.signed_sha256,
        "key_fingerprint": v.key_fingerprint,
        "signed_at": v.signed_at,
        "ed25519_valid": v.ed25519_valid,
        "ml_dsa_65_valid": v.ml_dsa_65_valid,
        "run": outcome.run.as_ref().map(|run| json!({
            "id": run.id,
            "node_id": run.node.id,
            "profile": run.profile,
            "verdict": run.verdict,
            "score": run.score,
            "nonce": run.nonce,
        })),
    })
}
