//! cert-envelope v2 (Rust): in-toto Statement v1 inside a DSSE envelope.
//!
//! Mirrors the Python sibling's `_envelope.py` (LOCKED vendor file, cert-
//! envelope v2, shipped with `determinism-cert` on PyPI) rule-for-rule:
//! same payload/statement types, same error codes, same value discipline
//! (no floats; integers within 2^53-1; canonical issuing serialisation).
//! Signature *production and cryptographic checking* are out of scope for
//! this zero-dep crate (no Ed25519): envelopes issued here carry an empty
//! `signatures` list, which the format explicitly allows (Python reports
//! such documents as `unsigned`). A document that does carry signatures
//! verifies structurally and content-wise here, but authenticity is
//! reported as `untrusted` — use the Python sibling or DSSE tooling to
//! authenticate signatures.

use crate::base64;
use crate::json::{check_exact_doc, parse_json, Json};

pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://github.com/SuperInstance/determinism-cert/predicate/v2";

/// Build the Statement v1 object around a predicate.
pub fn make_statement(subjects: Vec<(String, String)>, predicate: Json) -> Json {
    let subj = subjects
        .into_iter()
        .map(|(name, sha)| {
            Json::Obj(vec![
                ("name".into(), Json::Str(name)),
                (
                    "digest".into(),
                    Json::Obj(vec![("sha256".into(), Json::Str(sha))]),
                ),
            ])
        })
        .collect();
    Json::Obj(vec![
        ("_type".into(), Json::Str(STATEMENT_TYPE.into())),
        ("subject".into(), Json::Arr(subj)),
        ("predicateType".into(), Json::Str(PREDICATE_TYPE.into())),
        ("predicate".into(), predicate),
    ])
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Mirror of Python `validate_statement`.
pub fn validate_statement(st: &Json) -> Result<(), String> {
    let fields = st.as_obj().ok_or("E010 statement is not a JSON object")?;
    if fields
        .iter()
        .find(|(k, _)| k == "_type")
        .and_then(|(_, v)| v.as_str())
        != Some(STATEMENT_TYPE)
    {
        return Err("E011 statement _type must be in-toto Statement v1".into());
    }
    if fields
        .iter()
        .find(|(k, _)| k == "predicateType")
        .and_then(|(_, v)| v.as_str())
        != Some(PREDICATE_TYPE)
    {
        return Err(format!("E012 predicateType must be {PREDICATE_TYPE}"));
    }
    let subj = st
        .get("subject")
        .and_then(|s| s.as_array())
        .ok_or("E013 subject must be a non-empty list")?;
    if subj.is_empty() {
        return Err("E013 subject must be a non-empty list".into());
    }
    let mut names: Vec<&str> = Vec::new();
    for s in subj {
        let dg = s
            .get("digest")
            .and_then(|d| d.get("sha256"))
            .and_then(|d| d.as_str())
            .ok_or("E013 every subject needs a digest object")?;
        if !is_hex64(dg) {
            return Err("E013 subject digest.sha256 must be 64 lowercase hex".into());
        }
        if let Some(n) = s.get("name") {
            let n = n
                .as_str()
                .ok_or("E013 subject names must be unique strings")?;
            if names.contains(&n) {
                return Err("E013 subject names must be unique strings".into());
            }
            names.push(n);
        }
    }
    let pred = st
        .get("predicate")
        .and_then(|p| p.as_obj())
        .ok_or("E014 predicate must be a JSON object")?;
    let _ = pred;
    check_exact_doc(st.get("predicate").unwrap(), "$.predicate").map_err(|e| e.to_string())?;
    Ok(())
}

/// Serialise the statement canonically and wrap it in a DSSE envelope
/// (unsigned; `signatures` is always empty in this crate's issues).
pub fn seal(statement: &Json) -> (Json, Vec<u8>) {
    let body = statement.canonical().into_bytes();
    let env = Json::Obj(vec![
        ("payloadType".into(), Json::Str(PAYLOAD_TYPE.into())),
        ("payload".into(), Json::Str(base64::encode(&body))),
        ("signatures".into(), Json::Arr(Vec::new())),
    ]);
    (env, body)
}

/// Decode a DSSE envelope; return (statement, payload bytes). No trust implied.
pub fn open_envelope(env: &Json) -> Result<(Json, Vec<u8>), String> {
    if env.get("payloadType").and_then(|v| v.as_str()) != Some(PAYLOAD_TYPE) {
        return Err(format!("E003 payloadType must be {PAYLOAD_TYPE}"));
    }
    if env.get("signatures").and_then(|v| v.as_array()).is_none() {
        return Err("E004 signatures must be a list (it may be empty)".into());
    }
    let payload = env
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or("E005 payload is not UTF-8 JSON")?;
    let body = base64::decode(payload)?;
    let text = std::str::from_utf8(&body).map_err(|_| "E005 payload is not UTF-8 JSON")?;
    let st = parse_json(text).map_err(|_| "E005 payload is not UTF-8 JSON")?;
    validate_statement(&st)?;
    Ok((st, body))
}

/// Authenticity assessment without crypto (see module docs): empty
/// signatures -> "unsigned"; present -> "untrusted" (cannot be cryptographically
/// checked by this crate) unless malformed -> "invalid".
pub fn authenticate(env: &Json) -> &'static str {
    let sigs = match env.get("signatures").and_then(|v| v.as_array()) {
        Some(s) => s,
        None => return "invalid",
    };
    if sigs.is_empty() {
        return "unsigned";
    }
    for s in sigs {
        if s.get("sig").and_then(|v| v.as_str()).is_none()
            || base64::decode(s.get("sig").unwrap().as_str().unwrap()).is_err()
        {
            return "invalid";
        }
    }
    "untrusted"
}

/// The envelope file rendering used by the Python CLI: sorted keys,
/// indent=1. (Only the base64 payload's decoded bytes carry the canonical
/// statement; this outer file form is for humans and diffs.)
pub fn render_envelope_file(env: &Json) -> String {
    let mut out = String::new();
    render(env, 0, &mut out);
    out.push('\n');
    out
}

fn pad(out: &mut String, lvl: usize) {
    for _ in 0..lvl {
        out.push(' ');
    }
}

fn render(v: &Json, lvl: usize, out: &mut String) {
    match v {
        Json::Obj(fields) => {
            let mut sorted: Vec<&(String, Json)> = fields.iter().collect();
            sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            if sorted.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (n, (k, val)) in sorted.iter().enumerate() {
                pad(out, lvl + 1);
                out.push_str(&Json::Str((*k).clone()).canonical());
                out.push_str(": ");
                render(val, lvl + 1, out);
                if n + 1 < sorted.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            pad(out, lvl);
            out.push('}');
        }
        Json::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (n, it) in items.iter().enumerate() {
                pad(out, lvl + 1);
                render(it, lvl + 1, out);
                if n + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            pad(out, lvl);
            out.push(']');
        }
        other => out.push_str(&other.canonical()),
    }
}
