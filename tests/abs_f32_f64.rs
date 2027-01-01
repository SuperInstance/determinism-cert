//! Frozen f32/f64 abs fixtures from PRE-REGISTRATION.md kill K4.
//! An abs claim outside the exact bound must FAIL as a certifiable result.

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::json::{parse_json, Json};
use determinism_cert::sha256::sha256_hex;

fn body(dtype: &str, a: &[u8], b: &[u8], bound: &str) -> Json {
    Json::Obj(vec![
        (
            "claim".into(),
            Json::Obj(vec![
                ("class".into(), Json::Str("abs".into())),
                ("bound".into(), Json::Str(bound.into())),
            ]),
        ),
        ("fixture_kind".into(), Json::Str("synthetic".into())),
        (
            "artefact".into(),
            Json::Obj(vec![
                ("name".into(), Json::Str("abs-ulp-pair".into())),
                ("dtype".into(), Json::Str(dtype.into())),
                ("count".into(), Json::Int(1)),
                ("by_construction".into(), Json::Bool(false)),
            ]),
        ),
        (
            "devices".into(),
            Json::Arr(vec![
                Json::Obj(vec![
                    ("id".into(), Json::Str("dev-a".into())),
                    ("platform".into(), Json::Str("fixture".into())),
                    ("output_sha256".into(), Json::Str(sha256_hex(a))),
                    ("values_b64".into(), Json::Str(base64::encode(a))),
                ]),
                Json::Obj(vec![
                    ("id".into(), Json::Str("dev-b".into())),
                    ("platform".into(), Json::Str("fixture".into())),
                    ("output_sha256".into(), Json::Str(sha256_hex(b))),
                    ("values_b64".into(), Json::Str(base64::encode(b))),
                ]),
            ]),
        ),
    ])
}

fn issue_verify(b: &Json) -> cert::VerifyReport {
    let (env, _) = cert::issue(b).expect("issue");
    cert::verify(&env)
}

#[test]
fn f32_abs_outside_bound_is_certifiable_fail() {
    let a = 0x3f800000u32.to_le_bytes();
    let b = 0x3f800001u32.to_le_bytes();
    let rep = issue_verify(&body("f32", &a, &b, "0.0000001"));
    println!(
        "f32_outside ok={} decision={:?} errors={:?}",
        rep.ok, rep.decision, rep.errors
    );
    assert!(
        rep.ok,
        "FAIL must be a certifiable result: {:?}",
        rep.errors
    );
    assert_eq!(rep.decision.as_deref(), Some("FAIL"));
    let d = rep.derived.unwrap();
    let reasons = d.get("reasons").and_then(|r| r.as_array()).unwrap();
    assert_eq!(
        reasons[0].get("code").and_then(|c| c.as_str()),
        Some("DC120")
    );
    assert_eq!(
        d.get("observed")
            .unwrap()
            .get("max_abs")
            .and_then(|v| v.as_str()),
        Some("1/8388608")
    );
}

#[test]
fn f32_abs_inside_bound_passes() {
    let a = 0x3f800000u32.to_le_bytes();
    let b = 0x3f800001u32.to_le_bytes();
    let rep = issue_verify(&body("f32", &a, &b, "0.000001"));
    assert!(rep.ok, "{:?}", rep.errors);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
}

#[test]
fn f64_abs_outside_bound_is_certifiable_fail() {
    let a = 0x3ff0000000000000u64.to_le_bytes();
    let b = 0x3ff0000000000001u64.to_le_bytes();
    let rep = issue_verify(&body("f64", &a, &b, "0.0000000000000002"));
    println!(
        "f64_outside ok={} decision={:?} errors={:?}",
        rep.ok, rep.decision, rep.errors
    );
    assert!(
        rep.ok,
        "FAIL must be a certifiable result: {:?}",
        rep.errors
    );
    assert_eq!(rep.decision.as_deref(), Some("FAIL"));
    let d = rep.derived.unwrap();
    let reasons = d.get("reasons").and_then(|r| r.as_array()).unwrap();
    assert_eq!(
        reasons[0].get("code").and_then(|c| c.as_str()),
        Some("DC120")
    );
}

#[test]
fn f64_abs_inside_bound_passes() {
    let a = 0x3ff0000000000000u64.to_le_bytes();
    let b = 0x3ff0000000000001u64.to_le_bytes();
    let rep = issue_verify(&body("f64", &a, &b, "0.0000000000000003"));
    assert!(rep.ok, "{:?}", rep.errors);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
}

#[test]
fn abs_outside_bound_kill_denominator() {
    let mut fail_ok = 0usize;
    let a32 = 0x3f800000u32.to_le_bytes();
    let b32 = 0x3f800001u32.to_le_bytes();
    let r32 = issue_verify(&body("f32", &a32, &b32, "0.0000001"));
    if r32.ok && r32.decision.as_deref() == Some("FAIL") {
        fail_ok += 1;
    }
    let a64 = 0x3ff0000000000000u64.to_le_bytes();
    let b64 = 0x3ff0000000000001u64.to_le_bytes();
    let r64 = issue_verify(&body("f64", &a64, &b64, "0.0000000000000002"));
    if r64.ok && r64.decision.as_deref() == Some("FAIL") {
        fail_ok += 1;
    }
    println!("abs_outside_bound_fail {fail_ok}/2");
    assert_eq!(fail_ok, 2);
}

#[test]
fn f32_ulp_path_still_uses_mantissa_order_keys() {
    // 0.1.4 ulp order key for f32 is the signed mantissa field, not a
    // total-order bit key. Two values one mantissa step apart report max_ulp 1.
    let a = 0x3f800000u32.to_le_bytes();
    let b = 0x3f800001u32.to_le_bytes();
    let mut fields = body("f32", &a, &b, "0").as_obj().unwrap().to_vec();
    for (k, v) in fields.iter_mut() {
        if k == "claim" {
            *v = parse_json(r#"{"class":"ulp","bound":"1"}"#).unwrap();
        }
    }
    let rep = issue_verify(&Json::Obj(fields));
    assert!(rep.ok, "{:?}", rep.errors);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
    assert_eq!(
        rep.derived
            .unwrap()
            .get("observed")
            .unwrap()
            .get("max_ulp")
            .and_then(|v| v.as_str()),
        Some("1")
    );
}

#[test]
fn check_no_floats_still_refuses_claim_floats() {
    let bad = parse_json(r#"{"claim": {"class": "abs", "bound": 0.1}}"#).unwrap();
    let err = determinism_cert::json::check_exact(&bad, "$").unwrap_err();
    assert!(err.starts_with("E030"), "{err}");
}
