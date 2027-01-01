//! Hybrid Ed25519 + ML-DSA-65 signing of runs at the end of `check node`, the
//! `keys generate` command and `report verify`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nodeproof_core::{Config, NodeCheckRun};
use nodeproof_sign::{Envelope, PublicKey, SigningKey, Status, Verification, Zeroizing};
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
    if let Err(err) = write_new(&public_path, public.to_json().as_bytes(), false) {
        let _ = std::fs::remove_file(&secret_path);
        return Err(err);
    }
    Ok((secret_path, public_path, public.fingerprint))
}

/// Creates `path`, which must not exist. A secret file is restricted to its
/// owner before anything is written to it. Nothing is left behind on failure.
fn write_new(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    let written = (|| -> Result<()> {
        #[cfg(windows)]
        if secret {
            restrict_to_owner(path)?;
        }
        #[cfg(not(any(unix, windows)))]
        if secret {
            anyhow::bail!("private key files are not supported on this platform");
        }
        file.write_all(bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    written.with_context(|| format!("cannot write {}", path.display()))
}

/// Gives the file's owner full control (`S-1-3-4`, OWNER RIGHTS) and removes
/// every other access entry, both explicit (`/reset`) and inherited.
#[cfg(windows)]
fn restrict_to_owner(path: &Path) -> Result<()> {
    let steps: [&[&str]; 2] = [&["/reset"], &["/inheritance:r", "/grant:r", "*S-1-3-4:F"]];
    for args in steps {
        let output = icacls()
            .arg(path)
            .args(args)
            .output()
            .context("cannot run icacls to restrict the key file")?;
        if !output.status.success() {
            anyhow::bail!(
                "icacls could not restrict the key file: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }
    Ok(())
}

#[cfg(windows)]
fn icacls() -> std::process::Command {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    std::process::Command::new(Path::new(&root).join("System32").join("icacls.exe"))
}

/// Loads a signing key file. On Unix, a key that other users can access is
/// refused.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("cannot read signing key {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "signing key {} is accessible to other users (mode {mode:03o}); run `chmod 600` on it",
                path.display()
            );
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)
        .with_context(|| format!("cannot read signing key {}", path.display()))?;
    SigningKey::from_secret_json(&text)
        .with_context(|| format!("invalid signing key file {}", path.display()))
}

/// Signs a throwaway document, so that a bad key, clock or output directory
/// stops a check before its diagnostics run instead of after.
pub fn preflight(config: &Config, key: &SigningKey, now: &str) -> Result<()> {
    key.sign("nodeproof.preflight", json!({}), now)
        .context("cannot sign with this key now")?;
    let dir = signed_dir(config);
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))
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

/// A stored signed run whose signatures match its contents and the public key
/// inside it. Whose key that is can only be settled by `report verify` with a
/// key the reader already trusts.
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
    let check = match &envelope.public_key {
        Some(key) => nodeproof_sign::verify(&envelope, key),
        None => Verification::unverifiable("it holds no public key"),
    };
    if check.status != Status::Valid {
        anyhow::bail!(
            "signed run {} does not verify: {}",
            path.display(),
            check.reasons.join("; ")
        );
    }
    let payload = envelope.payload().cloned().unwrap_or_default();
    let run: NodeCheckRun = serde_json::from_value(payload).with_context(|| {
        format!(
            "signed run {} does not hold a NodeProof run",
            path.display()
        )
    })?;
    if run.id != run_id {
        anyhow::bail!("signed run {} is for run {}", path.display(), run.id);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use nodeproof_core::{new_run, now_timestamp, scan_local_node};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("nodeproof-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Runs on every platform, with no vendor tools involved.
    #[test]
    fn keys_sign_and_verify_through_files() {
        let dir = TempDir::new("sign-files");
        let mut config = Config::default();
        config.nodeproof.data_dir = dir.0.join("data");

        let (secret, public, fingerprint) = generate_keys(&dir.0.join("keys")).unwrap();
        assert!(
            generate_keys(&dir.0.join("keys")).is_err(),
            "never replaced"
        );
        let key = load_signing_key(&secret).unwrap();
        assert_eq!(key.public_key().fingerprint, fingerprint);

        let run = new_run(scan_local_node(&config).node, "nvidia-inference".into());
        let now = now_timestamp();
        preflight(&config, &key, &now).unwrap();
        let (path, _) = sign_and_store_run(&config, &key, &run, &now).unwrap();
        let ok = verify_files(&path, &public, None);
        assert_eq!(
            ok.verification.status,
            Status::Valid,
            "{:?}",
            ok.verification.reasons
        );
        assert_eq!(ok.run.unwrap().id, run.id);
        assert!(load_signed_run(&config, &run.id).unwrap().is_some());

        // An edit with a recomputed receipt ID still fails, here and in reports.
        let mut envelope = Envelope::from_json(&std::fs::read_to_string(&path).unwrap()).unwrap();
        envelope.signed["payload"]["verdict"] = json!("ready");
        envelope.signed_sha256 =
            nodeproof_sign::sha256_hex(&nodeproof_sign::canonical_bytes(&envelope.signed).unwrap());
        std::fs::write(&path, envelope.to_json()).unwrap();
        let bad = verify_files(&path, &public, None);
        assert_eq!(bad.verification.status, Status::Invalid);
        assert!(bad.run.is_none());
        assert!(load_signed_run(&config, &run.id).is_err());
    }

    #[test]
    fn other_signed_documents_are_not_runs() {
        let dir = TempDir::new("sign-other");
        let (secret, public, _) = generate_keys(&dir.0).unwrap();
        let key = load_signing_key(&secret).unwrap();
        let envelope = key
            .sign("nodeproof.preflight", json!({}), &now_timestamp())
            .unwrap();
        let path = dir.0.join("other.json");
        std::fs::write(&path, envelope.to_json()).unwrap();
        let outcome = verify_files(&path, &public, None);
        assert_eq!(outcome.verification.status, Status::Unverifiable);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_other_users_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("sign-mode");
        let (secret, _, _) = generate_keys(&dir.0).unwrap();
        let mode = std::fs::metadata(&secret).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        for mode in [0o640, 0o604] {
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = load_signing_key(&secret).unwrap_err();
            assert!(err.to_string().contains("chmod 600"), "{err}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_the_owner_can_access_a_new_key() {
        let dir = TempDir::new("sign-acl");
        let (secret, _, _) = generate_keys(&dir.0).unwrap();
        let saved = dir.0.join("acl.txt");
        let status = icacls()
            .arg(&secret)
            .arg("/save")
            .arg(&saved)
            .status()
            .unwrap();
        assert!(status.success());
        let units: Vec<u16> = std::fs::read(&saved)
            .unwrap()
            .as_chunks()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let acl = String::from_utf16_lossy(&units);
        assert!(acl.contains("(A;;FA;;;OW)"), "{acl}");
        assert_eq!(acl.matches("(A;").count(), 1, "{acl}");
    }
}
