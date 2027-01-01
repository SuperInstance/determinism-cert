//! Minimal JSON model, strict parser, and the canonical emitter.
//!
//! The value model and recursive-descent parser are adapted from the fleet
//! sibling `fleet-cert` (`src/schema.rs`, MIT, same fleet; itself
//! zero-dependency), with attribution per the fleet clean-room convention.
//! Added here: `canonical`, which reproduces the Python sibling's issuing
//! serialisation byte-for-byte — `json.dumps(obj, sort_keys=True,
//! separators=(",", ":"), ensure_ascii=True)`: sorted keys, no whitespace,
//! non-ASCII escaped as lowercase \\uXXXX (astral as surrogate pairs).
//! `check_exact` mirrors `_envelope.check_no_floats`: floats are refused
//! (E030) and integers beyond 2^53-1 (E031), because text forms of floats
//! differ between languages and would stop a second implementation
//! re-deriving a verdict.

use std::fmt::Write as _;
use std::string::String;
use std::vec::Vec;

/// A minimal JSON value model.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    /// JSON null.
    Null,
    /// true/false.
    Bool(bool),
    /// An integer literal (kept wide: sizes and counts).
    Int(i128),
    /// A non-integer number — always an error in this document family.
    Float(f64),
    /// A string.
    Str(String),
    /// An array.
    Arr(Vec<Json>),
    /// An object, in document order.
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get<'a>(&'a self, key: &str) -> Option<&'a Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Json::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Obj(fields) => Some(fields),
            _ => None,
        }
    }

    /// The canonical emission of this value (sorted keys, no whitespace).
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        write_canon(self, &mut out);
        out
    }
}

fn esc(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x7f => out.push(c),
            c if (c as u32) <= 0xffff => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let cp = c as u32 - 0x10000;
                let _ = write!(
                    out,
                    "\\u{:04x}\\u{:04x}",
                    0xd800 + (cp >> 10),
                    0xdc00 + (cp & 0x3ff)
                );
            }
        }
    }
    out.push('\"');
}

fn write_canon(v: &Json, out: &mut String) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(i) => {
            let _ = write!(out, "{i}");
        }
        Json::Float(f) => {
            // Unreachable in validated documents; kept for the type system.
            // Free-form subtrees (provenance/annotations) DO reach this path —
            // 0.1.3: at an exact shortest-form decimal midpoint Rust Display
            // rounds up (odd digit) while ryū / CPython repr take the EVEN
            // digit (jb0-conformance-differential.md §3.1, canonical-vectors
            // case 40). A true tie forces a fractional positional form, so
            // `{f}` always ends at the final significant digit here.
            let mut s = format!("{f}");
            if let Some(d) = half_even_tie_digit(f.abs()) {
                s.pop();
                s.push((b'0' + d) as char);
            }
            out.push_str(&s);
        }
        Json::Str(s) => esc(out, s),
        Json::Arr(items) => {
            out.push('[');
            for (n, it) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write_canon(it, out);
            }
            out.push(']');
        }
        Json::Obj(fields) => {
            let mut sorted: Vec<&(String, Json)> = fields.iter().collect();
            sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (n, (k, val)) in sorted.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                esc(out, k);
                out.push(':');
                write_canon(val, out);
            }
            out.push('}');
        }
    }
}

/// David Gay / ryū tie correction — the same fix as fleet-cell 0.2.1
/// (`fleet-cell/src/json.rs::tie_even_digit`) and fleet-evidence 0.1.2
/// (`fleet-evidence/src/tape.rs::half_even_tie_digit`), ported for this
/// crate's Display-based canonical writer. For a positive finite double whose
/// shortest round-trip form sits exactly at the decimal midpoint between the
/// two adjacent forms (e.g. the double nearest `574536394552473.2` is exactly
/// `574536394552473.25`), Rust std rounds the half up and Display ends in the
/// odd digit; ryū and CPython `repr` round half to even. Returns the
/// replacement final digit for a true tie, None otherwise. The midpoint test
/// is exact and bignum-free: with `ax = m * 2^e2`, `m` odd, the tie fires iff
/// `-(e2 + trailing_zeros(m)) == ndigits + 1 - decpt`; then exactly one
/// even-digit neighbor round-trips back to ax. Validated against CPython
/// `repr()` on 2.4M doubles (0 mismatches). Provenance/annotation floats are
/// the only documents reaching this (E030 still refuses floats in claim
/// data — unchanged, jb0-conformance-differential.md §2.1 VECTOR-SEMANTICS).
pub(crate) fn half_even_tie_digit(ax: f64) -> Option<u8> {
    if !ax.is_finite() || ax <= 0.0 {
        return None;
    }
    let e = format!("{:e}", ax); // shortest round-trip: "d[.ddd]eEX"
    let (mant, exps) = e.split_once('e')?;
    let exp: i32 = exps.parse().ok()?;
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0').to_string();
    if digits.is_empty() {
        return None;
    }
    let decpt = exp + 1;
    let last = *digits.as_bytes().last().unwrap();
    if !matches!(last, b'1' | b'3' | b'5' | b'7' | b'9') {
        return None; // even final significant digit: std already matches repr
    }
    let d = (last - b'0') as i32;
    let bits = ax.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let (m, e2) = if raw_exp == 0 {
        (bits & ((1u64 << 52) - 1), -1074i32)
    } else {
        (bits | (1u64 << 52), raw_exp - 1075)
    };
    if m == 0 {
        return None;
    }
    let den = -(e2 + m.trailing_zeros() as i32);
    if den != digits.len() as i32 + 1 - decpt {
        return None; // not a midpoint: the shortest form is unique
    }
    let mut hits = 0usize;
    let mut pick = 0u8;
    for nd in [d - 1, d + 1] {
        if !(0..=9).contains(&nd) {
            continue;
        }
        let mut cand = digits.clone();
        cand.pop();
        cand.push((b'0' + nd as u8) as char);
        if format!("{}e{}", cand, decpt - digits.len() as i32).parse::<f64>() == Ok(ax) {
            hits += 1;
            pick = nd as u8;
        }
    }
    if hits == 1 {
        Some(pick)
    } else {
        None
    } // ambiguous (never observed): keep std
}

/// Strict mirror of Python's `check_no_floats`: no floats anywhere, no
/// integer beyond 2^53-1. Kept as the strict variant; whole-predicate
/// validation uses [`check_exact_doc`] (0.1.2 free-form exemption).
pub fn check_exact(v: &Json, path: &str) -> Result<(), String> {
    check(v, path, false, false)
}

/// Object keys whose subtrees are operator metadata, not claim data.
pub fn is_freeform_key(k: &str) -> bool {
    k == "provenance" || k == "annotations"
}

/// Whole-predicate exactness check with the 0.1.2 boundary (cert-lane
/// friction #3): floats and wide integers stay BANNED (E030/E031) in every
/// field that participates in verdict re-derivation or canonical payload
/// bytes the verifier reads numerically — `claim`, `verdict`, `artefact`,
/// `devices`, `control` (including per-device values) — but are ALLOWED
/// inside the free-form subtrees rooted at a `provenance` or `annotations`
/// key, at any depth. Those subtrees are never read by the validator, so
/// their numeric rendering cannot change a re-derived verdict; the cert lane
/// needs real timing values there.
///
/// Cross-implementation caveat: CPython `repr` and this crate's canonical
/// emitter render ordinary floats byte-identically (~1e-6..1e15); for
/// certificates the Python sibling must validate, decimal strings remain the
/// interoperable form (Python's own `_envelope.check_no_floats` still refuses
/// ALL floats). This is an intentional Rust-side relaxation for metadata.
pub fn check_exact_doc(v: &Json, path: &str) -> Result<(), String> {
    check(v, path, false, true)
}

/// `free` marks the current subtree as operator metadata (inside a
/// provenance/annotations key); `exempt` enables the free-form exemption at
/// all — strict callers pass false and keep the 0.1.0 behaviour.
fn check(v: &Json, path: &str, free: bool, exempt: bool) -> Result<(), String> {
    match v {
        Json::Float(_) if !free => Err(format!(
            "E030 float at {path}; use an integer or a decimal string"
        )),
        Json::Int(i) if !free && i.abs() > (1i128 << 53) - 1 => Err(format!(
            "E031 integer at {path} exceeds 2^53-1; use a string"
        )),
        Json::Arr(items) => {
            for (n, it) in items.iter().enumerate() {
                check(it, &format!("{path}[{n}]"), free, exempt)?;
            }
            Ok(())
        }
        Json::Obj(fields) => {
            for (k, val) in fields {
                let child_free = free || (exempt && is_freeform_key(k));
                check(val, &format!("{path}.{k}"), child_free, exempt)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn skip_ws(text: &[u8], pos: &mut usize) {
    while *pos < text.len() && matches!(text[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(text: &[u8], pos: &mut usize) -> Result<Json, String> {
    skip_ws(text, pos);
    if *pos >= text.len() {
        return Err(String::from("unexpected end of JSON"));
    }
    match text[*pos] {
        b'{' => {
            *pos += 1;
            let mut fields = Vec::new();
            skip_ws(text, pos);
            if *pos < text.len() && text[*pos] == b'}' {
                *pos += 1;
                return Ok(Json::Obj(fields));
            }
            loop {
                skip_ws(text, pos);
                let key = match parse_value(text, pos)? {
                    Json::Str(s) => s,
                    _ => return Err(String::from("object key is not a string")),
                };
                skip_ws(text, pos);
                if *pos >= text.len() || text[*pos] != b':' {
                    return Err(String::from("expected ':'"));
                }
                *pos += 1;
                let value = parse_value(text, pos)?;
                fields.push((key, value));
                skip_ws(text, pos);
                if *pos >= text.len() {
                    return Err(String::from("unterminated object"));
                }
                match text[*pos] {
                    b',' => *pos += 1,
                    b'}' => {
                        *pos += 1;
                        return Ok(Json::Obj(fields));
                    }
                    _ => return Err(String::from("expected ',' or '}'")),
                }
            }
        }
        b'[' => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(text, pos);
            if *pos < text.len() && text[*pos] == b']' {
                *pos += 1;
                return Ok(Json::Arr(items));
            }
            loop {
                items.push(parse_value(text, pos)?);
                skip_ws(text, pos);
                if *pos >= text.len() {
                    return Err(String::from("unterminated array"));
                }
                match text[*pos] {
                    b',' => *pos += 1,
                    b']' => {
                        *pos += 1;
                        return Ok(Json::Arr(items));
                    }
                    _ => return Err(String::from("expected ',' or ']'")),
                }
            }
        }
        b'\"' => {
            *pos += 1;
            let mut s = String::new();
            loop {
                if *pos >= text.len() {
                    return Err(String::from("unterminated string"));
                }
                match text[*pos] {
                    b'\"' => {
                        *pos += 1;
                        return Ok(Json::Str(s));
                    }
                    b'\\' => {
                        *pos += 1;
                        if *pos >= text.len() {
                            return Err(String::from("bad escape"));
                        }
                        match text[*pos] {
                            b'\"' => s.push('\"'),
                            b'\\' => s.push('\\'),
                            b'/' => s.push('/'),
                            b'n' => s.push('\n'),
                            b'r' => s.push('\r'),
                            b't' => s.push('\t'),
                            b'b' => s.push('\u{8}'),
                            b'f' => s.push('\u{c}'),
                            b'u' => {
                                if *pos + 4 >= text.len() {
                                    return Err(String::from("bad \\u escape"));
                                }
                                let hex = core::str::from_utf8(&text[*pos + 1..*pos + 5])
                                    .map_err(|_| String::from("bad \\u escape"))?;
                                let code = u32::from_str_radix(hex, 16)
                                    .map_err(|_| String::from("bad \\u escape"))?;
                                if (0xd800..0xdc00).contains(&code) {
                                    if *pos + 11 >= text.len()
                                        || text[*pos + 5] != b'\\'
                                        || text[*pos + 6] != b'u'
                                    {
                                        return Err(String::from("unpaired surrogate"));
                                    }
                                    let hex2 = core::str::from_utf8(&text[*pos + 7..*pos + 11])
                                        .map_err(|_| String::from("bad \\u escape"))?;
                                    let lo = u32::from_str_radix(hex2, 16)
                                        .map_err(|_| String::from("bad \\u escape"))?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return Err(String::from("unpaired surrogate"));
                                    }
                                    let cp = 0x10000 + ((code - 0xd800) << 10) + (lo - 0xdc00);
                                    s.push(
                                        char::from_u32(cp)
                                            .ok_or_else(|| String::from("bad surrogate pair"))?,
                                    );
                                    *pos += 11;
                                } else if (0xdc00..0xe000).contains(&code) {
                                    return Err(String::from("unpaired surrogate"));
                                } else {
                                    s.push(
                                        char::from_u32(code)
                                            .ok_or_else(|| String::from("bad \\u code"))?,
                                    );
                                }
                                *pos += 4;
                            }
                            _ => return Err(String::from("bad escape")),
                        }
                        *pos += 1;
                    }
                    _ => {
                        let start = *pos;
                        *pos += 1;
                        while *pos < text.len() && (text[*pos] & 0xc0) == 0x80 {
                            *pos += 1;
                        }
                        let chunk = core::str::from_utf8(&text[start..*pos])
                            .map_err(|_| String::from("invalid UTF-8"))?;
                        s.push_str(chunk);
                    }
                }
            }
        }
        b't' | b'f' | b'n' => {
            let word = match text[*pos] {
                b't' => "true",
                b'f' => "false",
                _ => "null",
            };
            if text[*pos..].starts_with(word.as_bytes()) {
                *pos += word.len();
                Ok(match word {
                    "true" => Json::Bool(true),
                    "false" => Json::Bool(false),
                    _ => Json::Null,
                })
            } else {
                Err(String::from("bad literal"))
            }
        }
        b'-' | b'0'..=b'9' => {
            let start = *pos;
            if text[*pos] == b'-' {
                *pos += 1;
            }
            let mut float = false;
            while *pos < text.len() {
                match text[*pos] {
                    b'0'..=b'9' => *pos += 1,
                    b'.' | b'e' | b'E' | b'+' | b'-' => {
                        float = true;
                        *pos += 1;
                    }
                    _ => break,
                }
            }
            let raw = core::str::from_utf8(&text[start..*pos]).map_err(|e| e.to_string())?;
            if float {
                raw.parse::<f64>()
                    .map(Json::Float)
                    .map_err(|_| format!("bad number `{raw}`"))
            } else {
                raw.parse::<i128>()
                    .map(Json::Int)
                    .map_err(|_| format!("bad integer `{raw}`"))
            }
        }
        _ => Err(format!("unexpected byte `{}`", text[*pos] as char)),
    }
}

/// Parse a JSON document (the subset this crate emits and the fleet writes).
pub fn parse_json(text: &str) -> Result<Json, String> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let value = parse_value(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(String::from("trailing data after JSON value"));
    }
    Ok(value)
}
