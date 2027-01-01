//! Hybrid signing tests: both signatures required, tampering, wrong keys,
//! degenerate keys, missing material, ambiguous JSON and receipt IDs.

use nodeproof_sign::{
    Envelope, PublicKey, SigningKey, Status, canonical_bytes, sha256_hex, verify,
};
use serde_json::{Value, json};

const SIGNED_AT: &str = "2026-12-13T01:00:00Z";

fn key(n: u8) -> SigningKey {
    SigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
}

fn sample_run() -> Value {
    json!({
        "id": "run-1",
        "node": {"id": "node-abc", "hostname": "gpu-01"},
        "verdict": "ready",
        "score": 97,
        "score_breakdown": [{"category": "Thermal stability", "weighted_points": 17.647058823529413}],
        "evidence": [{"source": "nvidia.inventory", "summary": "available=true"}],
        "nonce": "deadbeefcafef00d",
    })
}

fn signed(k: &SigningKey) -> Envelope {
    k.sign("nodeproof.run", sample_run(), SIGNED_AT)
        .expect("signs")
}

#[test]
fn a_signed_run_verifies_from_text_alone() {
    let k = key(1);
    let env_text = signed(&k).to_json();
    let pub_text = k.public_key().to_json();

    // Machine B: only the envelope and the public key file, no shared secret.
    let env = Envelope::from_json(&env_text).unwrap();
    let trusted = PublicKey::from_json(&pub_text).unwrap();
    let result = verify(&env, &trusted);
    assert_eq!(result.status, Status::Valid, "{:?}", result.reasons);
    assert!(result.ed25519_valid && result.ml_dsa_65_valid);
}

#[test]
fn receipt_id_is_the_hash_of_canonical_bytes_not_of_signatures() {
    let k = key(1);
    let a = signed(&k);
    let b = signed(&k);
    // Hedged ML-DSA: two signatures over the same bytes differ...
    assert_ne!(a.signatures.ml_dsa_65, b.signatures.ml_dsa_65);
    // ...but the receipt ID does not.
    assert_eq!(a.signed_sha256, b.signed_sha256);
    assert_eq!(
        a.signed_sha256,
        sha256_hex(&canonical_bytes(&a.signed).unwrap())
    );
    assert_eq!(verify(&b, &k.public_key()).status, Status::Valid);
}

#[test]
fn key_order_and_whitespace_do_not_matter() {
    let k = key(1);
    let env = signed(&k);
    // Rewrite `signed` with the payload's keys in reverse order and compact form.
    let mut text = String::from("{");
    let payload = env.signed["payload"].as_object().unwrap();
    let keys: Vec<_> = payload.keys().rev().collect();
    for (i, key) in keys.iter().enumerate() {
        if i > 0 {
            text.push(',');
        }
        text.push_str(&format!("{}:{}", json!(key), payload[*key]));
    }
    text.push('}');
    let mut reordered = env.clone();
    reordered.signed["payload"] = serde_json::from_str(&text).unwrap();
    assert_eq!(verify(&reordered, &k.public_key()).status, Status::Valid);
}

#[test]
fn any_change_to_the_run_is_caught() {
    let k = key(1);
    let trusted = k.public_key();
    type Edit = fn(&mut Value);
    let edits: [Edit; 6] = [
        |p| p["verdict"] = json!("failed"),
        |p| p["score"] = json!(98),
        |p| p["nonce"] = json!("0000000000000000"),
        |p| p["evidence"][0]["summary"] = json!("available=false"),
        |p| p["score_breakdown"][0]["weighted_points"] = json!(17.64705882352941),
        |p| p["unexpected"] = json!(true),
    ];
    for edit in edits {
        let mut env = signed(&k);
        edit(&mut env.signed["payload"]);
        let result = verify(&env, &trusted);
        assert_eq!(
            result.status,
            Status::Invalid,
            "{:?}",
            env.signed["payload"]
        );
        assert!(!result.ed25519_valid && !result.ml_dsa_65_valid);
    }
}

#[test]
fn every_signed_field_outside_the_run_is_covered() {
    let k = key(1);
    for (field, value) in [
        ("signed_at", "2026-12-14T01:00:00Z"),
        ("payload_type", "nodeproof.other"),
    ] {
        let mut env = signed(&k);
        env.signed[field] = json!(value);
        env.signed_sha256 = sha256_hex(&canonical_bytes(&env.signed).unwrap());
        let result = verify(&env, &k.public_key());
        assert_eq!(result.status, Status::Invalid, "{field}");
        assert!(!result.ed25519_valid && !result.ml_dsa_65_valid);
    }
}

#[test]
fn repeated_keys_are_rejected() {
    let text = signed(&key(1)).to_json();
    for (from, to) in [
        // At the top of the run, nested in it, and beside it.
        (r#""score": 97"#, r#""score": 12, "score": 97"#),
        (
            r#""hostname": "gpu-01""#,
            r#""hostname": "other", "hostname": "gpu-01""#,
        ),
        (
            r#""payload_type": "#,
            r#""payload_type": "x", "payload_type": "#,
        ),
    ] {
        assert!(text.contains(from), "{from}");
        let err = Envelope::from_json(&text.replacen(from, to, 1)).unwrap_err();
        assert!(format!("{err:#}").contains("repeated key"), "{err:#}");
    }
}

#[test]
fn integers_that_would_collide_are_refused() {
    let k = key(1);
    let max = (1u64 << 53) - 1;
    assert!(
        k.sign("nodeproof.run", json!({"n": max}), SIGNED_AT)
            .is_ok()
    );
    for n in [json!(max + 1), json!(max + 2), json!(-(max as i64) - 1)] {
        assert!(
            k.sign("nodeproof.run", json!({ "n": n }), SIGNED_AT)
                .is_err()
        );
    }
}

#[test]
fn fractional_numbers_survive_a_text_round_trip() {
    let k = key(1);
    let values: Vec<f64> = (1..=100u32)
        .flat_map(|weight| {
            (1..=100u32).map(move |total| f64::from(weight) * 97.0 / f64::from(total))
        })
        .collect();
    let env = k
        .sign("nodeproof.run", json!({ "values": values }), SIGNED_AT)
        .unwrap();
    let back = Envelope::from_json(&env.to_json()).unwrap();
    assert_eq!(back.signed, env.signed);
    assert_eq!(verify(&back, &k.public_key()).status, Status::Valid);
}

/// A signed run kept in the repository must verify on every platform and with
/// every later version.
#[test]
fn stored_signed_run_still_verifies() {
    let env = Envelope::from_json(include_str!("../testdata/signed-run-v1/run.json")).unwrap();
    let trusted =
        PublicKey::from_json(include_str!("../testdata/signed-run-v1/signer.pub.json")).unwrap();
    assert_eq!(trusted, key(1).public_key());
    let result = verify(&env, &trusted);
    assert_eq!(result.status, Status::Valid, "{:?}", result.reasons);
    assert_eq!(result.signed_sha256, signed(&key(1)).signed_sha256.into());
}

#[test]
fn a_recomputed_receipt_hash_does_not_rescue_a_tampered_run() {
    let k = key(1);
    let mut env = signed(&k);
    env.signed["payload"]["verdict"] = json!("ready-for-sale");
    env.signed_sha256 = sha256_hex(&canonical_bytes(&env.signed).unwrap());
    assert_eq!(verify(&env, &k.public_key()).status, Status::Invalid);
}

#[test]
fn stripping_either_signature_never_verifies() {
    let k = key(1);
    let trusted = k.public_key();

    let mut no_ml = signed(&k);
    no_ml.signatures.ml_dsa_65 = None;
    let result = verify(&no_ml, &trusted);
    assert_eq!(result.status, Status::Unverifiable);
    assert!(result.reasons[0].contains("ML-DSA-65"));

    let mut no_ed = signed(&k);
    no_ed.signatures.ed25519 = None;
    assert_eq!(verify(&no_ed, &trusted).status, Status::Unverifiable);

    let mut neither = signed(&k);
    neither.signatures.ed25519 = None;
    neither.signatures.ml_dsa_65 = None;
    assert_eq!(verify(&neither, &trusted).status, Status::Unverifiable);

    let mut empty = signed(&k);
    empty.signatures.ml_dsa_65 = Some(String::new());
    assert_eq!(verify(&empty, &trusted).status, Status::Unverifiable);

    // Removing the field from the JSON text behaves the same way.
    let mut value: Value = serde_json::from_str(&signed(&k).to_json()).unwrap();
    value["signatures"]
        .as_object_mut()
        .unwrap()
        .remove("ml_dsa_65");
    let env = Envelope::from_json(&value.to_string()).unwrap();
    assert_eq!(verify(&env, &trusted).status, Status::Unverifiable);
}

#[test]
fn one_valid_half_with_a_wrong_other_half_is_invalid() {
    let k = key(1);
    let trusted = k.public_key();
    let other = k
        .sign("nodeproof.run", json!({"id": "run-2"}), SIGNED_AT)
        .unwrap();

    let mut bad_ml = signed(&k);
    bad_ml.signatures.ml_dsa_65 = other.signatures.ml_dsa_65.clone();
    let result = verify(&bad_ml, &trusted);
    assert_eq!(result.status, Status::Invalid);
    assert!(result.ed25519_valid && !result.ml_dsa_65_valid);

    let mut bad_ed = signed(&k);
    bad_ed.signatures.ed25519 = other.signatures.ed25519.clone();
    let result = verify(&bad_ed, &trusted);
    assert_eq!(result.status, Status::Invalid);
    assert!(!result.ed25519_valid && result.ml_dsa_65_valid);
}

#[test]
fn a_different_key_is_rejected_even_if_it_signed_correctly() {
    let real = key(1);
    let attacker = key(2);
    // The attacker signs their own envelope with a matching embedded key.
    let forged = attacker
        .sign("nodeproof.run", sample_run(), SIGNED_AT)
        .unwrap();
    assert_eq!(
        verify(&forged, &attacker.public_key()).status,
        Status::Valid
    );
    assert_eq!(verify(&forged, &real.public_key()).status, Status::Invalid);

    // Swapping only the embedded copy of the key is also caught.
    let mut swapped = signed(&real);
    swapped.public_key = Some(attacker.public_key());
    assert_eq!(verify(&swapped, &real.public_key()).status, Status::Invalid);
}

#[test]
fn unknown_suite_format_or_context_is_not_accepted() {
    let k = key(1);
    let trusted = k.public_key();

    let mut suite = signed(&k);
    suite.signed["suite"] = json!("nodeproof/ed25519-only/v1");
    assert_eq!(verify(&suite, &trusted).status, Status::Unverifiable);

    let mut format = signed(&k);
    format.format = "nodeproof-signed-envelope/v0".to_string();
    assert_eq!(verify(&format, &trusted).status, Status::Unverifiable);

    let mut context = signed(&k);
    context.signed["context"] = json!("nodeproof/other-document/v1");
    assert_eq!(verify(&context, &trusted).status, Status::Invalid);
}

#[test]
fn signatures_before_the_suite_period_are_rejected() {
    let k = key(1);
    let early = k
        .sign("nodeproof.run", sample_run(), "2020-01-01T00:00:00Z")
        .expect_err("signer refuses a time its own verifier rejects");
    assert!(early.to_string().contains("outside the period"));
}

#[test]
fn small_order_ed25519_keys_are_rejected() {
    let k = key(1);
    let mut weak = k.public_key();
    // The identity point (0, 1) encodes as 0x01 followed by zeros: order 1.
    let mut point = [0u8; 32];
    point[0] = 1;
    let ml = base64_decode(&weak.ml_dsa_65);
    weak.ed25519 = base64_encode(&point);
    weak.fingerprint = nodeproof_sign::key_fingerprint(&point, &ml);

    let err = PublicKey::from_json(&weak.to_json()).unwrap_err();
    assert!(err.to_string().contains("small order"), "{err}");
    assert_eq!(verify(&signed(&k), &weak).status, Status::Unverifiable);
}

#[test]
fn public_key_files_are_checked() {
    let k = key(1);
    let mut wrong_fp = k.public_key();
    wrong_fp.fingerprint = "00".repeat(32);
    assert!(PublicKey::from_json(&wrong_fp.to_json()).is_err());

    let mut short = k.public_key();
    short.ml_dsa_65 = base64_encode(&[7u8; 1000]);
    assert!(PublicKey::from_json(&short.to_json()).is_err());

    let mut extra: Value = serde_json::from_str(&k.public_key().to_json()).unwrap();
    extra["rsa"] = json!("AAAA");
    assert!(PublicKey::from_json(&extra.to_string()).is_err());
}

#[test]
fn malformed_or_non_canonical_signatures_are_invalid() {
    let k = key(1);
    let trusted = k.public_key();

    // Flip one bit in the ML-DSA hint section (the last bytes).
    let mut env = signed(&k);
    let mut ml = base64_decode(env.signatures.ml_dsa_65.as_ref().unwrap());
    let last = ml.len() - 1;
    ml[last] ^= 0x01;
    env.signatures.ml_dsa_65 = Some(base64_encode(&ml));
    assert_eq!(verify(&env, &trusted).status, Status::Invalid);

    // Truncated signature.
    let mut env = signed(&k);
    let ml = base64_decode(env.signatures.ml_dsa_65.as_ref().unwrap());
    env.signatures.ml_dsa_65 = Some(base64_encode(&ml[..ml.len() - 1]));
    assert_eq!(verify(&env, &trusted).status, Status::Invalid);

    // Non-canonical base64 for the same Ed25519 bytes (non-zero padding bits).
    let mut env = signed(&k);
    let ed = env.signatures.ed25519.clone().unwrap();
    let (body, pad) = ed.split_at(ed.len() - 3);
    let last = body.chars().last().unwrap();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let idx = alphabet.find(last).unwrap();
    let tweaked = alphabet.chars().nth(idx ^ 1).unwrap();
    env.signatures.ed25519 = Some(format!("{}{}{}", &body[..body.len() - 1], tweaked, pad));
    assert_ne!(verify(&env, &trusted).status, Status::Valid);
}

#[test]
fn signing_key_files_round_trip_and_are_checked() {
    let k = SigningKey::generate().unwrap();
    let text = k.to_secret_json();
    let back = SigningKey::from_secret_json(&text).unwrap();
    assert_eq!(back.public_key(), k.public_key());

    let mut tampered: Value = serde_json::from_str(&text).unwrap();
    tampered["fingerprint"] = json!("00".repeat(32));
    assert!(SigningKey::from_secret_json(&tampered.to_string()).is_err());

    // A secret key's Debug output names only its fingerprint.
    let debug = format!("{k:?}");
    assert!(!debug.contains(tampered["ed25519_seed"].as_str().unwrap()));
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
