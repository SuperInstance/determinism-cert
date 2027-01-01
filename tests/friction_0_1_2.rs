//! Cert-lane 2026-12-30 regressions for 0.1.2: provenance float boundary
//! (friction #3) and the unified exit-code mapping + --version (#6, #7).
//! Equivalent small fixtures only — no cert-lane directory dependency.

use std::path::PathBuf;
use std::process::Command;

use determinism_cert::cert;
use determinism_cert::json::{check_exact, check_exact_doc, parse_json, Json};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_dcert"))
}

fn data(name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .expect(name)
}

fn body(name: &str) -> Json {
    parse_json(&data(name)).expect(name)
}

fn without(body: &Json, keys: &[&str]) -> Vec<(String, Json)> {
    body.as_obj()
        .unwrap()
        .iter()
        .filter(|(k, _)| !keys.contains(&k.as_str()))
        .cloned()
        .collect()
}

// ---------------------------------------------------------------- friction #3

#[test]
fn provenance_and_annotations_may_contain_floats_claim_may_not() {
    let mut fields = without(
        &body("body-thermal-bitwise.json"),
        &["provenance", "annotations"],
    );
    fields.push((
        "provenance".into(),
        parse_json(r#"{"timings_s": {"thor": 0.199, "unoq": 0.215}, "note": "lane replay"}"#)
            .unwrap(),
    ));
    fields.push((
        "annotations".into(),
        parse_json(r#"{"floats": [1.5, 2.25], "wide_int": 9007199254740993}"#).unwrap(),
    ));
    let (env, payload) = cert::issue(&Json::Obj(fields)).expect("provenance floats must issue");
    let rep = cert::verify(&env);
    assert!(rep.ok, "verify: {:?}", rep.errors);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
    // canonical payload carries the float verbatim (byte-stable rendering)
    let text = String::from_utf8(payload).unwrap();
    assert!(text.contains("0.199"), "payload: {text}");
    assert!(text.contains("9007199254740993"));
}

#[test]
fn claim_verdict_devices_numbers_stay_float_free() {
    // artefact.count as a float -> still E030 with the precise path.
    let mut fields: Vec<(String, Json)> = Vec::new();
    for (k, v) in body("body-thermal-bitwise.json").as_obj().unwrap() {
        if k == "artefact" {
            let mut art: Vec<(String, Json)> = Vec::new();
            for (ak, av) in v.as_obj().unwrap() {
                art.push((
                    ak.clone(),
                    if ak == "count" {
                        Json::Float(1.5)
                    } else {
                        av.clone()
                    },
                ));
            }
            fields.push((k.clone(), Json::Obj(art)));
        } else {
            fields.push((k.clone(), v.clone()));
        }
    }
    let err =
        cert::issue(&Json::Obj(fields)).expect_err("float in artefact.count must stay banned");
    assert!(
        err.starts_with("E030 float at $.predicate.artefact.count"),
        "{err}"
    );

    // claim numbers too: bound as a float.
    let mut fields: Vec<(String, Json)> = Vec::new();
    for (k, v) in body("body-ulp-k0-nvfp4-m8.json").as_obj().unwrap() {
        if k == "claim" {
            fields.push((
                k.clone(),
                parse_json(r#"{"class": "ulp", "bound": 0.5}"#).unwrap(),
            ));
        } else {
            fields.push((k.clone(), v.clone()));
        }
    }
    let err = cert::issue(&Json::Obj(fields)).expect_err("float in claim.bound must stay banned");
    assert!(err.contains("E030"), "{err}");

    // E031 cap still applies outside free-form keys, and the strict variant
    // (check_exact) still refuses floats inside provenance. The exemption is
    // keyed on the field NAME — a bare object with no provenance parent is
    // still strict.
    let holder = parse_json(r#"{"provenance": {"timings_s": {"thor": 0.199}}}"#).unwrap();
    assert!(check_exact_doc(&holder, "$").is_ok());
    assert!(check_exact(&holder, "$").unwrap_err().starts_with("E030"));
    let bare = parse_json(r#"{"timings_s": {"thor": 0.199}}"#).unwrap();
    assert!(check_exact_doc(&bare, "$.x")
        .unwrap_err()
        .starts_with("E030 float at $.x.timings_s.thor"));
    let deep = parse_json(r#"{"claim": {"meta": {"provenance": {"t": 1.25}}}}"#).unwrap();
    assert!(
        check_exact_doc(&deep, "$").is_ok(),
        "provenance at any depth is free-form"
    );
    let wide = parse_json(r#"{"artefact": {"count": 9007199254740993}}"#).unwrap();
    assert!(check_exact_doc(&wide, "$").unwrap_err().starts_with("E031"));
}

// ------------------------------------------------------------ frictions #6/#7

#[test]
fn cli_version_and_help_exit_zero() {
    let out = bin().arg("--version").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "--version must exit 0");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("dcert") && s.contains(env!("CARGO_PKG_VERSION")),
        "{s}"
    );
    let out = bin().arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("USAGE"));
}

#[test]
fn cli_issue_accepts_provenance_float_end_to_end() {
    let mut fields = without(&body("body-thermal-bitwise.json"), &["provenance"]);
    fields.push((
        "provenance".into(),
        parse_json(r#"{"timings_s": {"thor": 0.199}}"#).unwrap(),
    ));
    let dir = std::env::temp_dir().join(format!("dcert-float-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bp = dir.join("body.json");
    let cp = dir.join("cert.json");
    std::fs::write(&bp, Json::Obj(fields).canonical()).unwrap();
    let out = bin()
        .args(["issue", bp.to_str().unwrap(), "-o", cp.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = bin()
        .args(["verify", cp.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(v.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&v.stdout).contains("decision=PASS"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn cli_merge_semantic_failures_both_exit_one() {
    let dir = std::env::temp_dir().join(format!("dcert-merge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let issue = |name: &str, out: &str| {
        let bp = dir.join(name);
        std::fs::write(&bp, data(name)).unwrap();
        let cp = dir.join(out);
        let r = bin()
            .args(["issue", bp.to_str().unwrap(), "-o", cp.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            r.status.success(),
            "issue {name}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        cp
    };
    let pass = issue("body-xhw-cross-device-PASS.json", "pass.json");
    let conflict = issue("body-xhw-conflict.json", "conflict.json");
    let other = issue("body-thermal-bitwise.json", "other.json");

    // E700 digest conflict -> exit 1 (unchanged).
    let o = dir.join("m1.json");
    let r = bin()
        .args([
            "merge",
            pass.to_str().unwrap(),
            conflict.to_str().unwrap(),
            "-o",
            o.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1), "E700 must exit 1");
    assert!(String::from_utf8_lossy(&r.stderr).contains("CONFLICT: E700"));

    // M060 disagreeing artefact -> exit 1 NOW TOO (0.1.1 exited 2).
    let o2 = dir.join("m2.json");
    let r = bin()
        .args([
            "merge",
            pass.to_str().unwrap(),
            other.to_str().unwrap(),
            "-o",
            o2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        r.status.code(),
        Some(1),
        "M060 must exit 1 (unified mapping)"
    );
    let se = String::from_utf8_lossy(&r.stderr);
    assert!(se.contains("CONFLICT: M060"), "{se}");
    assert!(!o2.exists(), "no output file on conflict");
    std::fs::remove_dir_all(&dir).ok();
}
