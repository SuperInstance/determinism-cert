//! The `determinism-cert/2` predicate: claim classes, verdict derivation,
//! issue, verify, merge — the Rust counterpart of the Python sibling's
//! `core.py` (same schema tag, same predicate type, same decision rules,
//! same stable error codes).
//!
//! The verifier **re-derives** the verdict from the per-device values inside
//! the certificate; the stored verdict is checked (V020), never trusted.

use crate::base64;
use crate::envelope;
use crate::exact::{self, DType};
use crate::json::{check_exact_doc, parse_json, Json};
use crate::sha256::sha256_hex;

pub const SCHEMA: &str = "determinism-cert/2";

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_dev_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

enum Class {
    Bitwise,
    Ulp(i64),
    Abs { bp: u128, bk: u32 },
}

fn jstr(s: &str) -> Json {
    Json::Str(s.to_string())
}

fn need_str<'a>(d: &'a Json, key: &str, where_: &str) -> Result<&'a str, String> {
    d.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("E060 {where_}.{key} is required and must be str"))
}

fn parse_claim(pred: &Json) -> Result<Class, String> {
    let c = pred
        .get("claim")
        .and_then(|v| v.as_obj())
        .ok_or("E060 claim is required and must be dict")?;
    let _ = c;
    let cls = pred
        .get("claim")
        .and_then(|v| v.get("class"))
        .and_then(|v| v.as_str())
        .ok_or("E060 claim.class must be one of [\"bitwise\", \"ulp\", \"abs\"]")?;
    let bound = pred
        .get("claim")
        .and_then(|v| v.get("bound"))
        .cloned()
        .unwrap_or(Json::Null);
    match cls {
        "bitwise" => {
            if bound != Json::Null {
                return Err("E060 a bitwise claim has bound null".into());
            }
            Ok(Class::Bitwise)
        }
        "ulp" => {
            let b = bound
                .as_str()
                .ok_or("E060 a ulp claim needs a bound written as a decimal integer string")?;
            let ok_shape =
                b.bytes().all(|ch| ch.is_ascii_digit()) && (b == "0" || b.as_bytes()[0] != b'0');
            if !ok_shape {
                return Err(
                    "E060 a ulp claim needs a bound written as a decimal integer string".into(),
                );
            }
            let v: i64 = b.parse().map_err(|_| {
                "E060 a ulp claim needs a bound written as a decimal integer string"
            })?;
            Ok(Class::Ulp(v))
        }
        "abs" => {
            let s = bound
                .as_str()
                .ok_or("E041 an abs claim needs a bound >= 0 as a decimal string")?;
            let (bp, bk) = parse_decimal(s)?;
            if s.starts_with('-') && bp != 0 {
                return Err("E060 an abs claim needs a bound >= 0".into());
            }
            Ok(Class::Abs { bp, bk })
        }
        _ => Err("E060 claim.class must be one of [\"bitwise\", \"ulp\", \"abs\"]".into()),
    }
}

/// Plain decimal string -> (unscaled integer, fraction digits). 0.1.0 caps
/// total digits so exact comparisons stay inside u128 (documented).
fn parse_decimal(s: &str) -> Result<(u128, u32), String> {
    let bad = || format!("E041 bound must be a decimal string, got {s:?}");
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() {
        return Err(bad());
    }
    let mut parts = body.splitn(2, '.');
    let ip = parts.next().unwrap();
    let fp = parts.next().unwrap_or("");
    let ok_int = !ip.is_empty()
        && ip.bytes().all(|b| b.is_ascii_digit())
        && (ip.len() == 1 || ip.as_bytes()[0] != b'0');
    let ok_frac = fp.bytes().all(|b| b.is_ascii_digit());
    if !ok_int || (!fp.is_empty() && !ok_frac) || (ip.len() + fp.len()) > 18 {
        return Err(bad());
    }
    let digits: String = format!("{ip}{fp}");
    let v: u128 = digits.parse().map_err(|_| bad())?;
    Ok((v, fp.len() as u32))
}

fn fmt_bound_abs(bp: u128, bk: u32) -> String {
    // Reduce bp/10^bk, render "p/q" (Python fmt_fraction shape).
    let mut num = bp;
    let mut den: u128 = exact::pow10(bk);
    let mut g = gcd(num.max(1), den);
    if num == 0 {
        return "0/1".into();
    }
    while g > 1 && num % g == 0 && den % g == 0 {
        num /= g;
        den /= g;
        g = gcd(num.max(1), den);
    }
    format!("{num}/{den}")
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

struct DevOut {
    id: String,
    sha: String,
    raw: Option<Vec<u8>>,
}

fn outputs(
    block: &Json,
    where_: &str,
    need_values: bool,
    dtype: DType,
    count: usize,
) -> Result<Vec<DevOut>, String> {
    let devs = block
        .get("devices")
        .and_then(|v| v.as_array())
        .ok_or(format!(
            "E060 {where_}.devices must list at least two devices"
        ))?;
    if devs.len() < 2 {
        return Err(format!(
            "E060 {where_}.devices must list at least two devices"
        ));
    }
    let mut ids: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for d in devs {
        let did = need_str(d, "id", &format!("{where_}.device"))?;
        if !is_dev_id(did) || ids.iter().any(|x| x == did) {
            return Err(format!(
                "E060 {where_}: device ids must be unique and match [A-Za-z0-9._-]{{1,64}}"
            ));
        }
        let dg = need_str(d, "output_sha256", &format!("{where_}.device {did}"))?;
        if !is_hex64(dg) {
            return Err(format!(
                "E060 {where_}.device {did}: output_sha256 must be 64 lowercase hex"
            ));
        }
        let mut raw: Option<Vec<u8>> = None;
        if let Some(b64v) = d.get("values_b64") {
            if b64v != &Json::Null {
                let b64 = b64v.as_str().ok_or("E060 values_b64 must be a string")?;
                let data = base64::decode(b64)
                    .map_err(|_| format!("E060 {where_}.device {did}: values_b64 is not base64"))?;
                if sha256_hex(&data) != dg {
                    return Err(format!(
                        "E064 {where_}.device {did}: values_b64 does not hash to output_sha256"
                    ));
                }
                if data.len() != count * exact::itemsize(dtype) {
                    return Err(format!(
                        "E065 {where_}.device {did}: {} bytes, expected count x itemsize",
                        data.len()
                    ));
                }
                raw = Some(data);
            }
        }
        if need_values && raw.is_none() {
            return Err(format!(
                "E066 {where_}.device {did}: ulp and abs claims need values_b64"
            ));
        }
        ids.push(did.to_string());
        out.push(DevOut {
            id: did.to_string(),
            sha: dg.to_string(),
            raw,
        });
    }
    Ok(out)
}

fn judge(cls: &Class, dtype: DType, devs: &[DevOut]) -> Result<(bool, Json, Option<Json>), String> {
    let mut distinct: Vec<&str> = Vec::new();
    for d in devs {
        if !distinct.contains(&d.sha.as_str()) {
            distinct.push(&d.sha);
        }
    }
    let identical = distinct.len() == 1;
    match cls {
        Class::Bitwise => {
            let observed = Json::Obj(vec![
                ("identical".into(), Json::Bool(identical)),
                ("max_ulp".into(), Json::Null),
                ("max_abs".into(), Json::Null),
                ("worst_index".into(), Json::Null),
            ]);
            let reason = (!identical).then(|| {
                Json::Obj(vec![
                    ("code".into(), jstr("DC100")),
                    ("distinct_digests".into(), Json::Int(distinct.len() as i128)),
                ])
            });
            Ok((identical, observed, reason))
        }
        Class::Ulp(bound) => {
            if dtype == DType::Bytes {
                return Err("E067 ulp and abs claims need a numeric dtype".into());
            }
            let refs: Vec<&[u8]> = devs.iter().map(|d| d.raw.as_deref().unwrap()).collect();
            let (d, idx) = exact::diameter(dtype, "ulp", &refs)?;
            let shown = if d == exact::INF {
                "inf".to_string()
            } else {
                d.to_string()
            };
            let ok = d != exact::INF && d <= *bound as i128;
            let observed = Json::Obj(vec![
                ("identical".into(), Json::Bool(identical)),
                ("max_ulp".into(), jstr(&shown)),
                ("max_abs".into(), Json::Null),
                (
                    "worst_index".into(),
                    match idx {
                        Some(i) => Json::Int(i as i128),
                        None => Json::Null,
                    },
                ),
            ]);
            let reason = (!ok).then(|| {
                Json::Obj(vec![
                    ("code".into(), jstr("DC110")),
                    ("max_ulp".into(), jstr(&shown)),
                    ("bound".into(), jstr(&bound.to_string())),
                    (
                        "index".into(),
                        match idx {
                            Some(i) => Json::Int(i as i128),
                            None => Json::Null,
                        },
                    ),
                ])
            });
            Ok((ok, observed, reason))
        }
        Class::Abs { bp, bk } => {
            if dtype == DType::Bytes {
                return Err("E067 ulp and abs claims need a numeric dtype".into());
            }
            let refs: Vec<&[u8]> = devs.iter().map(|d| d.raw.as_deref().unwrap()).collect();
            let (shown, idx, ok) = if dtype == DType::F32 || dtype == DType::F64 {
                exact::abs_f32_f64(dtype, &refs, *bp, *bk)?
            } else {
                let (d, idx) = exact::diameter(dtype, "abs", &refs)?;
                let scale = exact::abs_scale(dtype).ok_or(format!(
                    "E070 abs re-derivation is not defined for {}",
                    dtype_name(dtype)
                ))?;
                let shown = if d == exact::INF {
                    "inf".to_string()
                } else {
                    exact::fmt_scaled(d, scale)
                };
                let ok = d != exact::INF && exact::range_le_decimal(d, scale, *bp, *bk);
                (shown, idx, ok)
            };
            let observed = Json::Obj(vec![
                ("identical".into(), Json::Bool(identical)),
                ("max_ulp".into(), Json::Null),
                ("max_abs".into(), jstr(&shown)),
                (
                    "worst_index".into(),
                    match idx {
                        Some(i) => Json::Int(i as i128),
                        None => Json::Null,
                    },
                ),
            ]);
            let bound_shown = fmt_bound_abs(*bp, *bk);
            let reason = (!ok).then(|| {
                Json::Obj(vec![
                    ("code".into(), jstr("DC120")),
                    ("max_abs".into(), jstr(&shown)),
                    ("bound".into(), jstr(&bound_shown)),
                    (
                        "index".into(),
                        match idx {
                            Some(i) => Json::Int(i as i128),
                            None => Json::Null,
                        },
                    ),
                ])
            });
            Ok((ok, observed, reason))
        }
    }
}

pub fn dtype_name(dt: DType) -> &'static str {
    match dt {
        DType::F16 => "f16",
        DType::F32 => "f32",
        DType::F64 => "f64",
        DType::I8 => "i8",
        DType::I16 => "i16",
        DType::I32 => "i32",
        DType::I64 => "i64",
        DType::U8 => "u8",
        DType::U16 => "u16",
        DType::U32 => "u32",
        DType::U64 => "u64",
        DType::Bytes => "bytes",
    }
}

/// Mirror of Python `validate_and_derive`: returns the full verdict object.
pub fn validate_and_derive(pred: &Json) -> Result<Json, String> {
    if pred.get("schema").and_then(|v| v.as_str()) != Some(SCHEMA) {
        return Err(format!("E060 predicate.schema must be {SCHEMA:?}"));
    }
    let cls = parse_claim(pred)?;
    let art = pred
        .get("artefact")
        .and_then(|v| v.as_obj())
        .ok_or("E060 artefact is required and must be dict")?;
    let _ = art;
    let artj = pred
        .get("artefact")
        .ok_or("E060 artefact is required and must be dict")?;
    need_str(artj, "name", "artefact")?;
    let dtype_s = need_str(artj, "dtype", "artefact")?;
    let dtype = exact::dtype_of(dtype_s).ok_or("E060 artefact.dtype must be a known dtype")?;
    let count = artj
        .get("count")
        .and_then(|v| v.as_i128())
        .ok_or("E060 artefact.count is required and must be int")?;
    if count < 0 {
        return Err("E060 artefact.count must be >= 0".into());
    }
    let by_construction = artj
        .get("by_construction")
        .and_then(|v| v.as_bool())
        .ok_or("E060 artefact.by_construction is required and must be bool")?;
    let kind = pred
        .get("fixture_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if kind != "measured" && kind != "synthetic" {
        return Err("E060 fixture_kind must be 'measured' or 'synthetic'".into());
    }
    if let Some(p) = pred.get("provenance") {
        if p.as_obj().is_none() {
            return Err("E060 provenance must be an object".into());
        }
    }
    if let Some(devs) = pred.get("devices").and_then(|v| v.as_array()) {
        for d in devs {
            if d.as_obj().is_some() && d.get("platform").and_then(|v| v.as_str()).is_none() {
                return Err("E060 every device needs a platform string".into());
            }
        }
    }
    let need_values = !matches!(cls, Class::Bitwise);
    let devs = outputs(pred, "predicate", need_values, dtype, count as usize)?;
    let mut total: usize = devs
        .iter()
        .filter_map(|d| d.raw.as_ref())
        .map(|r| r.len())
        .sum();
    let (ok, observed, reason) = judge(&cls, dtype, &devs)?;
    let ids: Vec<Json> = devs.iter().map(|d| jstr(&d.id)).collect();

    let mut control_present = false;
    let mut discriminates = Json::Null;
    let mut cobs = Json::Null;
    let mut strength = "uncontrolled";
    if let Some(c) = pred.get("control") {
        if c.as_obj().is_none() {
            return Err("E060 control is required and must be dict".into());
        }
        need_str(c, "name", "control")?;
        need_str(c, "recipe", "control")?;
        let cdt_s = need_str(c, "dtype", "control")?;
        let cdt = exact::dtype_of(cdt_s).ok_or("E060 control.dtype is not a known dtype")?;
        let ccount = c
            .get("count")
            .and_then(|v| v.as_i128())
            .ok_or("E060 control.count is required and must be int")?;
        let cdevs = outputs(c, "control", need_values, cdt, ccount as usize)?;
        let mut ca: Vec<&String> = cdevs.iter().map(|d| &d.id).collect();
        let mut cb: Vec<&String> = devs.iter().map(|d| &d.id).collect();
        ca.sort();
        cb.sort();
        if ca != cb {
            return Err("E061 the control must be run on exactly the certificate's devices".into());
        }
        total += cdevs
            .iter()
            .filter_map(|d| d.raw.as_ref())
            .map(|r| r.len())
            .sum::<usize>();
        let (cok, cob, _) = judge(&cls, cdt, &cdevs)?;
        control_present = true;
        discriminates = Json::Bool(!cok);
        cobs = cob;
        strength = if !cok {
            "controlled"
        } else {
            "control-failed-to-discriminate"
        };
    }
    if total > exact::MAX_EMBED_BYTES {
        return Err("E063 embedded values exceed 16 MiB".into());
    }
    Ok(Json::Obj(vec![
        ("decision".into(), jstr(if ok { "PASS" } else { "FAIL" })),
        ("observed".into(), observed),
        (
            "reasons".into(),
            Json::Arr(match reason {
                Some(r) => vec![r],
                None => Vec::new(),
            }),
        ),
        (
            "control".into(),
            Json::Obj(vec![
                ("present".into(), Json::Bool(control_present)),
                ("discriminates".into(), discriminates),
                ("observed".into(), cobs),
            ]),
        ),
        ("strength".into(), jstr(strength)),
        ("by_construction".into(), Json::Bool(by_construction)),
        ("devices".into(), Json::Arr(ids)),
    ]))
}

pub fn subjects_for(pred: &Json) -> Vec<(String, String)> {
    let name = pred
        .get("artefact")
        .and_then(|a| a.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    pred.get("devices")
        .and_then(|v| v.as_array())
        .map(|devs| {
            devs.iter()
                .map(|d| {
                    (
                        format!(
                            "{}/{}",
                            d.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                            name
                        ),
                        d.get("output_sha256")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Mirror of Python `issue`: takes a predicate body (without schema or
/// verdict), returns (envelope Json, canonical payload bytes).
pub fn issue(body: &Json) -> Result<(Json, Vec<u8>), String> {
    let mut fields: Vec<(String, Json)> = body
        .as_obj()
        .ok_or("E010 body is not a JSON object")?
        .iter()
        .filter(|(k, _)| k != "schema" && k != "verdict")
        .cloned()
        .collect();
    fields.push(("schema".into(), jstr(SCHEMA)));
    let mut pred = Json::Obj(fields);
    check_exact_doc(&pred, "$.predicate")?;
    let derived = validate_and_derive(&pred)?;
    if let Json::Obj(fs) = &mut pred {
        fs.push(("verdict".into(), derived));
    }
    let subj = subjects_for(&pred);
    if subj.is_empty() {
        return Err("E060 artefact.name is required".into());
    }
    let st = envelope::make_statement(subj, pred);
    envelope::validate_statement(&st)?;
    let (env, body_bytes) = envelope::seal(&st);
    Ok((env, body_bytes))
}

pub struct VerifyReport {
    pub ok: bool,
    pub authenticity: &'static str,
    pub decision: Option<String>,
    pub derived: Option<Json>,
    pub errors: Vec<String>,
}

/// Mirror of Python `verify` (content checks; signatures reported, not
/// cryptographically checked unless [`verify_with_key`] is used).
pub fn verify(env: &Json) -> VerifyReport {
    verify_inner(env, envelope::authenticate(env))
}

/// Verify content and, with the `sig` feature, DSSE signatures under `pk`.
#[cfg(feature = "sig")]
pub fn verify_with_key(env: &Json, pk: &[u8; 32]) -> VerifyReport {
    verify_inner(env, envelope::authenticate_with_key(env, pk))
}

fn verify_inner(env: &Json, auth: &'static str) -> VerifyReport {
    let (st, _body) = match envelope::open_envelope(env) {
        Ok(v) => v,
        Err(e) => {
            return VerifyReport {
                ok: false,
                authenticity: "none",
                decision: None,
                derived: None,
                errors: vec![e],
            }
        }
    };
    let mut errors: Vec<String> = Vec::new();
    if auth == "invalid" {
        errors.push("V010 a signature claiming a trusted keyid does not verify".into());
    }
    let pred = st.get("predicate").cloned().unwrap_or(Json::Null);
    let derived = match validate_and_derive(&pred) {
        Ok(d) => d,
        Err(e) => {
            errors.push(e);
            return VerifyReport {
                ok: false,
                authenticity: auth,
                decision: None,
                derived: None,
                errors,
            };
        }
    };
    // subjects must match the device outputs
    let want: Vec<(String, String)> = subjects_for(&pred);
    let mut want: Vec<String> = want
        .into_iter()
        .map(|(n, s)| format!("{n}\u{0}{s}"))
        .collect();
    want.sort();
    let mut have: Vec<String> = st
        .get("subject")
        .and_then(|v| v.as_array())
        .map(|ss| {
            ss.iter()
                .map(|s| {
                    format!(
                        "{}\u{0}{}",
                        s.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                        s.get("digest")
                            .and_then(|d| d.get("sha256"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    have.sort();
    if have != want {
        errors.push("E062 statement subjects do not match the device outputs".into());
    }
    match pred.get("verdict") {
        Some(v) if v.canonical() == derived.canonical() => {}
        _ => errors.push("V020 stored verdict differs from the re-derived verdict".into()),
    }
    let decision = derived
        .get("decision")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    VerifyReport {
        ok: errors.is_empty(),
        authenticity: auth,
        decision,
        derived: Some(derived),
        errors,
    }
}

/// Combine two certificates for the same subject into one with the union of
/// device records, then re-derive. Conflicting digests for the same device
/// id -> `E700 merge conflict` (CLI exits 1). Mirror of Python-free logic:
/// the fleet's cross-device witness flow.
pub fn merge(a: &Json, b: &Json) -> Result<(Json, Vec<u8>), String> {
    let (sa, _) = envelope::open_envelope(a)?;
    let (sb, _) = envelope::open_envelope(b)?;
    let pa = sa.get("predicate").cloned().unwrap_or(Json::Null);
    let pb = sb.get("predicate").cloned().unwrap_or(Json::Null);
    for key in ["claim", "artefact", "fixture_kind"] {
        if pa.get(key).map(|v| v.canonical()) != pb.get(key).map(|v| v.canonical()) {
            return Err(format!(
                "M060 merge refused: the certificates disagree on {key}"
            ));
        }
    }
    let merged = merge_devices(
        &pa.get("devices")
            .and_then(|v| v.as_array())
            .map(|v| v.to_vec())
            .unwrap_or_default(),
        &pb.get("devices")
            .and_then(|v| v.as_array())
            .map(|v| v.to_vec())
            .unwrap_or_default(),
    )?;
    let (ca, cb) = (pa.get("control"), pb.get("control"));
    let control =
        match (ca, cb) {
            (None, None) => None,
            (Some(x), Some(y)) if x != &Json::Null && y != &Json::Null => {
                let xm = merge_devices(
                    &x.get("devices")
                        .and_then(|v| v.as_array())
                        .map(|v| v.to_vec())
                        .unwrap_or_default(),
                    &y.get("devices")
                        .and_then(|v| v.as_array())
                        .map(|v| v.to_vec())
                        .unwrap_or_default(),
                )?;
                let mut nx: Vec<(String, Json)> = x
                    .as_obj()
                    .ok_or("M061 merge refused: control is not an object")?
                    .iter()
                    .filter(|(k, _)| k != "devices")
                    .cloned()
                    .collect();
                nx.push(("devices".into(), Json::Arr(xm)));
                Some(Json::Obj(nx))
            }
            _ => return Err(
                "M061 merge refused: one certificate has a control block and the other does not"
                    .into(),
            ),
        };
    let prov = match (pa.get("provenance"), pb.get("provenance")) {
        (None, None) => None,
        (l, r) => Some(Json::Obj(vec![
            ("left".into(), l.cloned().unwrap_or(Json::Obj(Vec::new()))),
            ("right".into(), r.cloned().unwrap_or(Json::Obj(Vec::new()))),
        ])),
    };
    let mut fields: Vec<(String, Json)> = vec![
        ("claim".into(), pa.get("claim").cloned().unwrap()),
        ("artefact".into(), pa.get("artefact").cloned().unwrap()),
        (
            "fixture_kind".into(),
            pa.get("fixture_kind").cloned().unwrap(),
        ),
        ("devices".into(), Json::Arr(merged)),
    ];
    if let Some(p) = prov {
        fields.push(("provenance".into(), p));
    }
    if let Some(c) = control {
        fields.push(("control".into(), c));
    }
    issue(&Json::Obj(fields))
}

/// Union device records across two certificates. Same id appearing in both
/// must report the same output_sha256 (else E700 conflict); the richer
/// record (the one carrying values_b64) wins.
fn merge_devices(da: &[Json], db: &[Json]) -> Result<Vec<Json>, String> {
    let mut merged: Vec<Json> = da.to_vec();
    for d in db {
        let id = d.get("id").and_then(|v| v.as_str()).unwrap_or("");
        match merged
            .iter()
            .position(|m| m.get("id").and_then(|v| v.as_str()) == Some(id))
        {
            Some(i) => {
                if merged[i].get("output_sha256").and_then(|v| v.as_str())
                    != d.get("output_sha256").and_then(|v| v.as_str())
                {
                    return Err(format!("E700 merge conflict: device {id} reports different digests in the two certificates"));
                }
                if merged[i].get("values_b64").is_none() && d.get("values_b64").is_some() {
                    merged[i] = d.clone();
                }
            }
            None => merged.push(d.clone()),
        }
    }
    Ok(merged)
}

/// Human-readable claim summary (Python `claim_text` counterpart).
pub fn claim_text(pred: &Json) -> String {
    let c = pred.get("claim");
    let a = pred.get("artefact");
    let v = pred.get("verdict");
    let cls = c
        .and_then(|x| x.get("class"))
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let what = match cls {
        "bitwise" => "bit-identical".to_string(),
        "ulp" => format!(
            "within {} ULP",
            c.and_then(|x| x.get("bound"))
                .and_then(|s| s.as_str())
                .unwrap_or("?")
        ),
        _ => format!(
            "within absolute error {}",
            c.and_then(|x| x.get("bound"))
                .and_then(|s| s.as_str())
                .unwrap_or("?")
        ),
    };
    let devs = v
        .and_then(|x| x.get("devices"))
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let name = a
        .and_then(|x| x.get("name"))
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let dtype = a
        .and_then(|x| x.get("dtype"))
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let count = a
        .and_then(|x| x.get("count"))
        .and_then(|s| s.as_i128())
        .unwrap_or(0);
    let decision = v
        .and_then(|x| x.get("decision"))
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let kind = pred
        .get("fixture_kind")
        .and_then(|s| s.as_str())
        .unwrap_or("?");
    let mut lines = vec![format!(
        "{name} ({dtype} x {count}) on {devs}: {what}: {decision} [{kind}]"
    )];
    if v.and_then(|x| x.get("by_construction"))
        .and_then(|s| s.as_bool())
        == Some(true)
    {
        lines.push("Agreement is expected by construction: a demonstration, not a finding.".into());
    }
    lines.push(
        match v.and_then(|x| x.get("strength")).and_then(|s| s.as_str()).unwrap_or("uncontrolled") {
            "controlled" => "A control known to diverge was caught at this claim on these devices.",
            "control-failed-to-discriminate" => "The control did NOT diverge at this claim: agreement may reflect a homogeneous environment.",
            _ => "No control: agreement may reflect a homogeneous environment.",
        }
        .into(),
    );
    lines.push(
        "Device identities are as reported by the issuer; nothing here proves which hardware ran."
            .into(),
    );
    lines.join("\n")
}

/// Parse a document from text (envelope file).
pub fn load_document(text: &str) -> Result<Json, String> {
    parse_json(text)
}
