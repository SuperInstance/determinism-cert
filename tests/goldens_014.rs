//! Default-feature issue bytes stay identical to a real 0.1.4 run.
//! Goldens were captured from published determinism-cert 0.1.4 `dcert issue`
//! before any 0.2.0 behaviour change. See PRE-REGISTRATION.md kill K5.

use determinism_cert::cert;
use determinism_cert::envelope;
use determinism_cert::json::parse_json;
use determinism_cert::sha256::sha256_hex;

const CASES: &[(&str, &str)] = &[
    (
        "body-ulp-k0-nvfp4-m8.json",
        "464947e6c5567bb7ebdb4aebbdf7ec4b3b7c0a84a6ffd94c9642d4c0359552b2",
    ),
    (
        "body-thermal-bitwise.json",
        "5667990c3daaef7163040f9e99d8fb0b33f22f769626aa8d8694278d26915400",
    ),
    (
        "body-gpu-vs-exact-bitwise-FAIL.json",
        "9595eb31c0fda0024e3da63cce4dca872bc63451df8970fa723ce0202a0ef107",
    ),
    (
        "body-xhw-cross-device-PASS.json",
        "b7c187a6d74ac33b452a0dac04ed8c8353ffe862b77b73486f50504117ac84da",
    ),
    (
        "body-xhw-conflict.json",
        "344f9bf3bdccf24e71d5869ce14ee076c5696dec7351cde4f78b90a81f85eeaf",
    ),
];

#[test]
fn default_feature_goldens_match_014() {
    let mut pass = 0usize;
    for (name, want) in CASES {
        let text = std::fs::read_to_string(format!("tests/data/{name}")).expect(name);
        let body = parse_json(&text).expect(name);
        let (env, _) = cert::issue(&body).expect(name);
        let rendered = envelope::render_envelope_file(&env);
        let got = sha256_hex(rendered.as_bytes());
        if got == *want {
            pass += 1;
        } else {
            eprintln!("golden mismatch {name}: got {got} want {want}");
        }
    }
    println!("default_goldens {pass}/{}", CASES.len());
    assert_eq!(pass, CASES.len());
}
