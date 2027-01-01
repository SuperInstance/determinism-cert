//! Real fleet measurements, transcribed from the Thor artifacts, asserted
//! against exact re-derived verdicts.

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::json::{parse_json, Json};

fn body(name: &str) -> Json {
    let text = std::fs::read_to_string(format!("tests/data/{name}")).expect(name);
    parse_json(&text).expect(name)
}

fn issue_verify(name: &str) -> (Json, Json) {
    let (env, payload) = cert::issue(&body(name)).expect(name);
    let rep = cert::verify(&env);
    assert!(rep.ok, "{name}: verify errors {:?}", rep.errors);
    (
        env,
        parse_json(&String::from_utf8(payload).unwrap()).unwrap(),
    )
}

fn s(j: Option<&Json>) -> String {
    j.and_then(|v| v.as_str()).unwrap_or("?").to_string()
}

#[test]
fn k0_ulp_nvfp4_m8_passes_bit_identity_across_records() {
    let (env, _st) = issue_verify("body-ulp-k0-nvfp4-m8.json");
    let rep = cert::verify(&env);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
    assert_eq!(rep.authenticity, "unsigned");
    let d = rep.derived.unwrap();
    let obs = d.get("observed").unwrap();
    assert_eq!(obs.get("identical"), Some(&Json::Bool(true)));
    assert_eq!(s(obs.get("max_ulp")), "0");
    assert_eq!(obs.get("worst_index"), Some(&Json::Null));
    assert_eq!(s(d.get("strength")), "uncontrolled");
    assert_eq!(
        d.get("reasons").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(0)
    );
}

#[test]
fn thermal_sweep_bitwise_pass_zero_flips() {
    let (env, st) = issue_verify("body-thermal-bitwise.json");
    let rep = cert::verify(&env);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
    let pred = st.get("predicate").unwrap();
    // subjects: device name + the single real hash across 1144 runs
    let subj = pred.get("subject").cloned().unwrap_or(Json::Null);
    let _ = subj;
    let d = rep.derived.unwrap();
    assert_eq!(s(d.get("decision")), "PASS");
    let obs = d.get("observed").unwrap();
    assert_eq!(obs.get("identical"), Some(&Json::Bool(true)));
    let ids: Vec<String> = d
        .get("devices")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|x| s(Some(x)))
        .collect();
    assert_eq!(ids, vec!["cold-tj45.062", "peak-tj73.25"]);
    let devs = pred.get("devices").and_then(|v| v.as_array()).unwrap();
    assert_eq!(
        devs[0].get("output_sha256").and_then(|v| v.as_str()),
        Some("ac19e812b6b035542e87c98920a0519cad09efadb9330bf5e6a6ae8b453d31d1")
    );
}

#[test]
fn gpu_vs_exact_witness_is_not_bit_identical() {
    // The fleet's NON_DETERMINISTIC-at-bitwise counterexample: cuBLASLt GPU
    // output vs bit-exact CPU recomputation diverge in 1/4096 elements.
    let (env, _) = issue_verify("body-gpu-vs-exact-bitwise-FAIL.json");
    let rep = cert::verify(&env);
    assert_eq!(rep.decision.as_deref(), Some("FAIL"));
    let d = rep.derived.unwrap();
    let reasons = d.get("reasons").and_then(|r| r.as_array()).unwrap();
    assert_eq!(reasons.len(), 1);
    assert_eq!(
        reasons[0].canonical(),
        "{\"code\":\"DC100\",\"distinct_digests\":2}"
    );
    assert_eq!(
        d.get("observed").unwrap().get("identical"),
        Some(&Json::Bool(false))
    );
    // A certificate of a failure is still a valid certificate.
    assert!(rep.ok);
}

#[test]
fn xhw_cross_device_exact_fp16_passes() {
    let (env, st) = issue_verify("body-xhw-cross-device-PASS.json");
    let rep = cert::verify(&env);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
    let subj = st.get("subject").and_then(|v| v.as_array()).unwrap();
    for name in [
        "thor-cpu/D_exact_qproj_L0_M8",
        "unoq-board-1/D_exact_qproj_L0_M8",
    ] {
        assert!(
            subj.iter()
                .any(|x| x.get("name").and_then(|v| v.as_str()) == Some(name)),
            "missing {name}"
        );
    }
    let dig = subj[0]
        .get("digest")
        .unwrap()
        .get("sha256")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(dig.starts_with("296de0d0"), "digest prefix changed: {dig}");
}

#[test]
fn merge_xhw_pair_and_conflict() {
    let (a, _) = cert::issue(&body("body-xhw-cross-device-PASS.json")).unwrap();
    // Reissue the same subject from the same records: merge must dedup by id.
    let (b, _) = cert::issue(&body("body-xhw-cross-device-PASS.json")).unwrap();
    let (m, _) = cert::merge(&a, &b).expect("same-subject merge must succeed");
    let rep = cert::verify(&m);
    assert!(rep.ok, "merged verify: {:?}", rep.errors);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
    let d = rep.derived.unwrap();
    assert_eq!(
        d.get("devices").and_then(|v| v.as_array()).unwrap().len(),
        2
    );

    // Conflicting digests for the same device id: CONFLICT, no merge.
    let (c, _) = cert::issue(&body("body-xhw-conflict.json")).unwrap();
    let err = cert::merge(&a, &c).expect_err("conflicting digests must refuse");
    assert!(err.starts_with("E700 merge conflict"), "unexpected: {err}");
}

#[test]
fn witness_element_ulp_boundaries_exact() {
    // Real witness pair (m=1, n=99): -0.1148681640625 vs -0.11480712890625,
    // 1 FP16 ULP apart. k=0 fails, k=1 passes; the abs distance is exact.
    let (g, e) = (0xaf5au16, 0xaf59u16); // -0.1148681640625 / -0.11480712890625 (verified bit patterns)
    let gv = g.to_le_bytes().to_vec();
    let ev = e.to_le_bytes().to_vec();
    let gh = sha_hex(&gv);
    let eh = sha_hex(&ev);
    let mk = |cls: &str, bound: &str| {
        Json::Obj(vec![
            (
                "claim".into(),
                Json::Obj(vec![
                    ("class".into(), Json::Str(cls.into())),
                    ("bound".into(), Json::Str(bound.into())),
                ]),
            ),
            ("fixture_kind".into(), Json::Str("measured".into())),
            (
                "artefact".into(),
                Json::Obj(vec![
                    ("name".into(), Json::Str("witness_m1_n99".into())),
                    ("dtype".into(), Json::Str("f16".into())),
                    ("count".into(), Json::Int(1)),
                    ("by_construction".into(), Json::Bool(false)),
                ]),
            ),
            (
                "devices".into(),
                Json::Arr(vec![
                    Json::Obj(vec![
                        ("id".into(), Json::Str("thor-gpu".into())),
                        (
                            "platform".into(),
                            Json::Str("cuBLASLt NVFP4 FP16 out".into()),
                        ),
                        ("output_sha256".into(), Json::Str(gh.clone())),
                        ("values_b64".into(), Json::Str(base64::encode(&gv))),
                    ]),
                    Json::Obj(vec![
                        ("id".into(), Json::Str("thor-cpu-exact".into())),
                        ("platform".into(), Json::Str("exact FP16 arithmetic".into())),
                        ("output_sha256".into(), Json::Str(eh.clone())),
                        ("values_b64".into(), Json::Str(base64::encode(&ev))),
                    ]),
                ]),
            ),
        ])
    };
    let (env0, _) = cert::issue(&mk("ulp", "0")).unwrap();
    let rep = cert::verify(&env0);
    assert_eq!(rep.decision.as_deref(), Some("FAIL"));
    let d = rep.derived.unwrap();
    assert_eq!(
        d.get("reasons").unwrap().as_array().unwrap()[0].canonical(),
        "{\"bound\":\"0\",\"code\":\"DC110\",\"index\":0,\"max_ulp\":\"1\"}"
    );
    let (env1, _) = cert::issue(&mk("ulp", "1")).unwrap();
    let rep = cert::verify(&env1);
    assert_eq!(rep.decision.as_deref(), Some("PASS"));
    let obs = rep.derived.unwrap();
    assert_eq!(s(obs.get("observed").unwrap().get("max_ulp")), "1");
    assert_eq!(
        obs.get("observed").unwrap().get("worst_index"),
        Some(&Json::Int(0))
    );
    // abs: the FP16 spacing at this exponent is exactly 2^-14 = 1/16384
    let (env2, _) = cert::issue(&mk("abs", "0.00006103515625")).unwrap();
    let r2 = cert::verify(&env2);
    assert_eq!(r2.decision.as_deref(), Some("PASS"));
    assert_eq!(
        s(r2.derived.unwrap().get("observed").unwrap().get("max_abs")),
        "1/16384"
    );
    let (env3, _) = cert::issue(&mk("abs", "0.0000610351")).unwrap();
    let r3 = cert::verify(&env3);
    assert_eq!(r3.decision.as_deref(), Some("FAIL"));
    assert_eq!(
        r3.derived
            .unwrap()
            .get("reasons")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("max_abs")
            .unwrap()
            .as_str(),
        Some("1/16384")
    );
}

fn sha_hex(b: &[u8]) -> String {
    determinism_cert::sha256::sha256_hex(b)
}

#[test]
fn tampered_verdict_and_values_are_caught() {
    let (env, payload) = cert::issue(&body("body-thermal-bitwise.json")).unwrap();
    // V020: stored verdict edited after issue (thermal really derives PASS).
    // Build a tampered statement by rewriting the verdict field.
    let tampered = tamper_verdict(&payload);
    let tampered_env = Json::Obj(vec![
        (
            "payloadType".into(),
            Json::Str("application/vnd.in-toto+json".into()),
        ),
        ("payload".into(), Json::Str(base64::encode(&tampered))),
        ("signatures".into(), Json::Arr(vec![])),
    ]);
    let rep = cert::verify(&tampered_env);
    assert!(!rep.ok);
    assert!(
        rep.errors.iter().any(|e| e.starts_with("V020")),
        "{:?}",
        rep.errors
    );
    // E064: embedded values no longer hash to output_sha256 (ulp fixture).
    let (env2, payload2) = cert::issue(&body("body-ulp-k0-nvfp4-m8.json")).unwrap();
    let flipped = flip_last_byte(&payload2);
    let env2t = Json::Obj(vec![
        (
            "payloadType".into(),
            Json::Str("application/vnd.in-toto+json".into()),
        ),
        ("payload".into(), Json::Str(base64::encode(&flipped))),
        ("signatures".into(), Json::Arr(vec![])),
    ]);
    let rep2 = cert::verify(&env2t);
    assert!(!rep2.ok);
    let _ = env;
    let _ = env2;
}

fn tamper_verdict(payload: &[u8]) -> Vec<u8> {
    let text = String::from_utf8(payload.to_vec()).unwrap();
    let mut st = parse_json(&text).unwrap();
    let Json::Obj(top) = &mut st else {
        return st.canonical().into_bytes();
    };
    let Some((_, Json::Obj(pred))) = top.iter_mut().find(|(k, _)| k == "predicate") else {
        return st.canonical().into_bytes();
    };
    let Some((_, v)) = pred.iter_mut().find(|(k, _)| k == "verdict") else {
        return st.canonical().into_bytes();
    };
    let Json::Obj(vs) = v else {
        return st.canonical().into_bytes();
    };
    if let Some((_, d)) = vs.iter_mut().find(|(k, _)| k == "decision") {
        *d = Json::Str("FAIL".into()); // truth is PASS for this fixture
    }
    st.canonical().into_bytes()
}

fn flip_last_byte(payload: &[u8]) -> Vec<u8> {
    // Break one embedded value: locate the first base64 char of a
    // values_b64 field and mutate it (still valid base64, hash mismatch).
    let text = String::from_utf8(payload.to_vec()).unwrap();
    let at = text.find("values_b64").expect("values_b64 present");
    let start = at + 12; // values_b64 (10) + ':' + '"
    let mut v: Vec<u8> = payload.to_vec();
    let c = v[start + 10];
    v[start + 10] = if c == b'A' { b'B' } else { b'A' };
    v
}
