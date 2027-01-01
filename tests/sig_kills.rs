//! Pre-registered signature kills K2, K3, K6. Feature `sig` required.

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::ed25519;
use determinism_cert::envelope;
use determinism_cert::json::{parse_json, Json};
use determinism_cert::sha256;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sk1() -> [u8; 32] {
    let v = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

fn pk1() -> [u8; 32] {
    ed25519::public_key(&sk1())
}

fn pk2() -> [u8; 32] {
    let v = unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

fn signed_thermal() -> Json {
    let text = std::fs::read_to_string("tests/data/body-thermal-bitwise.json").unwrap();
    let body = parse_json(&text).unwrap();
    let (env, _) = cert::issue(&body).unwrap();
    envelope::sign_envelope(&env, &sk1()).unwrap()
}

fn replace_sig(env: &Json, sig: &[u8]) -> Json {
    let mut fields = env.as_obj().unwrap().to_vec();
    for (k, v) in fields.iter_mut() {
        if k == "signatures" {
            let keyid = pk1().iter().map(|b| format!("{b:02x}")).collect::<String>();
            *v = Json::Arr(vec![Json::Obj(vec![
                ("keyid".into(), Json::Str(keyid)),
                ("sig".into(), Json::Str(base64::encode(sig))),
            ])]);
        }
    }
    Json::Obj(fields)
}

#[test]
fn default_authenticate_without_key_stays_untrusted() {
    let env = signed_thermal();
    assert_eq!(envelope::authenticate(&env), "untrusted");
    let rep = cert::verify(&env);
    assert!(rep.ok, "{:?}", rep.errors);
    assert_eq!(rep.authenticity, "untrusted");
}

#[test]
fn trusted_key_verifies_good_signature() {
    let env = signed_thermal();
    let rep = cert::verify_with_key(&env, &pk1());
    assert!(rep.ok, "{:?}", rep.errors);
    assert_eq!(rep.authenticity, "verified");
}

#[test]
fn forged_signatures_fail_verify() {
    let env = signed_thermal();
    let good = {
        let sigs = env.get("signatures").unwrap().as_array().unwrap();
        base64::decode(sigs[0].get("sig").unwrap().as_str().unwrap()).unwrap()
    };
    let mut planted = 0usize;
    let mut rejected = 0usize;

    // 1. bit-flipped valid signature
    planted += 1;
    let mut flipped = good.clone();
    flipped[0] ^= 1;
    let e1 = replace_sig(&env, &flipped);
    let r1 = cert::verify_with_key(&e1, &pk1());
    if !r1.ok && r1.authenticity != "verified" {
        rejected += 1;
    }

    // 2. 64 zero bytes
    planted += 1;
    let e2 = replace_sig(&env, &[0u8; 64]);
    let r2 = cert::verify_with_key(&e2, &pk1());
    if !r2.ok && r2.authenticity != "verified" {
        rejected += 1;
    }

    // 3. valid TEST 1 signature verified against TEST 2 public key
    planted += 1;
    let r3 = cert::verify_with_key(&env, &pk2());
    if !r3.ok && r3.authenticity != "verified" {
        rejected += 1;
    }

    println!("forged_rejected {rejected}/{planted}");
    assert_eq!(planted, 3);
    assert_eq!(rejected, 3);
}

#[test]
fn tampered_payload_under_valid_signature_fails() {
    let env = signed_thermal();
    let payload = env.get("payload").unwrap().as_str().unwrap();
    let mut body = base64::decode(payload).unwrap();
    body[0] ^= 1;
    let mut fields = env.as_obj().unwrap().to_vec();
    for (k, v) in fields.iter_mut() {
        if k == "payload" {
            *v = Json::Str(base64::encode(&body));
        }
    }
    let tampered = Json::Obj(fields);
    let rep = cert::verify_with_key(&tampered, &pk1());
    println!(
        "tampered_payload_rejected {}/1 ok={} auth={}",
        if !rep.ok { 1 } else { 0 },
        rep.ok,
        rep.authenticity
    );
    assert!(!rep.ok);
    assert_ne!(rep.authenticity, "verified");
}

#[test]
fn differential_against_cryptography() {
    let sk = sk1();
    let pk = pk1();
    let mut agree = 0usize;
    let n = 64usize;
    for i in 0..n {
        let digest = sha256::sha256(
            {
                let mut v = b"determinism-cert-dcsig-diff".to_vec();
                v.push(i as u8);
                v
            }
            .as_slice(),
        );
        let mlen = i % 33;
        let msg = &digest[..mlen];
        let our_sig = ed25519::sign(&sk, msg);
        assert!(ed25519::verify(&pk, msg, &our_sig));

        let msg_hex = msg.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let py = std::process::Command::new("python3")
            .arg("-c")
            .arg(
                r#"
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
sk = bytes.fromhex(sys.argv[1])
msg = bytes.fromhex(sys.argv[2]) if sys.argv[2] else b""
ours = bytes.fromhex(sys.argv[3])
priv = Ed25519PrivateKey.from_private_bytes(sk)
pk = priv.public_key()
their = priv.sign(msg)
pk.verify(ours, msg)
print(their.hex())
"#,
            )
            .arg(hex32(&sk))
            .arg(&msg_hex)
            .arg(hex64(&our_sig))
            .output()
            .expect("python3 cryptography");
        if !py.status.success() {
            eprintln!(
                "differential fail i={i}: {}",
                String::from_utf8_lossy(&py.stderr)
            );
            continue;
        }
        let their = String::from_utf8_lossy(&py.stdout).trim().to_string();
        if their == hex64(&our_sig) {
            agree += 1;
        } else {
            eprintln!("differential mismatch i={i}");
        }
    }
    println!("differential_agreement {agree}/{n}");
    assert_eq!(agree, n);
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hex64(b: &[u8; 64]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
