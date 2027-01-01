//! Project Wycheproof ML-DSA-65 verification vectors (C2SP/wycheproof,
//! testvectors_v1/mldsa_65_verify_test.json, Apache-2.0), run through the same
//! verify path NodeProof uses, including the canonical re-encoding check. The
//! set includes the "repeated hint" case behind CVE-2026-24850.

use nodeproof_sign::{decode_ml_dsa_key, ml_dsa_65_verify};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn ml_dsa_65_wycheproof_vectors() {
    let data: Value = serde_json::from_str(include_str!(
        "../testdata/wycheproof/mldsa_65_verify_test.json"
    ))
    .unwrap();
    let mut checked = 0;
    let mut hint_cases = 0;
    for group in data["testGroups"].as_array().unwrap() {
        let key = decode_ml_dsa_key(&unhex(group["publicKey"].as_str().unwrap()));
        for test in group["tests"].as_array().unwrap() {
            let expected = test["result"].as_str().unwrap();
            let got = match &key {
                Ok(key) => ml_dsa_65_verify(
                    key,
                    &unhex(test["msg"].as_str().unwrap()),
                    &unhex(test["ctx"].as_str().unwrap_or("")),
                    &unhex(test["sig"].as_str().unwrap()),
                ),
                Err(_) => false,
            };
            let flags = test["flags"].to_string();
            if flags.contains("InvalidHintsEncoding") {
                hint_cases += 1;
            }
            match expected {
                "valid" => assert!(got, "tcId {} should verify ({flags})", test["tcId"]),
                "invalid" => assert!(!got, "tcId {} should fail ({flags})", test["tcId"]),
                other => panic!("tcId {} has result {other}", test["tcId"]),
            }
            checked += 1;
        }
    }
    assert_eq!(checked, data["numberOfTests"].as_u64().unwrap() as usize);
    assert!(hint_cases > 0, "hint-encoding cases are present");
}
