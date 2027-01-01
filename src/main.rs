//! dcert — CLI for cert-envelope v2 determinism certificates.
//!
//! dcert issue BODY.json -o CERT.json [--tape PATH] [--from-results]
//! dcert verify CERT.json [...] [--require-signature] [--trusted-key HEX]
//! dcert merge A.json B.json -o OUT.json
//! dcert explain CERT.json
//!
//! BODY.json is the fleet results block: the `determinism-cert/2` predicate
//! without `schema`/`verdict` — `claim`, `artefact`, `fixture_kind`,
//! `provenance` (optional), `devices` (>= 2: id, platform, output_sha256,
//! optional values_b64), optional `control`. As a convenience, a device may
//! carry `values_file` instead of `output_sha256`/`values_b64`: the file is
//! read, SHA-256'd, and (for ulp/abs claims) embedded. Paths resolve
//! relative to the body file's directory.
#![forbid(unsafe_code)]
//!
//! Exit codes (unified in 0.1.2 — one mapping): 0 ok; 1 verification
//! failure or SEMANTIC merge failure (E700 digest conflict and M060/M061
//! merge refusals both exit 1 — previously only E700 did, which read as
//! usage/IO); 2 usage, I/O, or body-content validation at issue time
//! (E005/E010/E030/E060 ...); 3 content ok but no trusted signature (with
//! --require-signature; this crate never cryptographically checks, so any
//! present signature counts as untrusted here).

use std::process::ExitCode;

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::envelope;
use determinism_cert::json::{parse_json, Json};
use determinism_cert::sha256::sha256_hex;
use determinism_cert::tape::{Measurement, Tape};

fn read_text(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("E080 cannot read {path}: {e}"))
}

fn write_text(path: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("E080 cannot write {path}: {e}"))
}

fn expand_values_file(mut body: &mut Json, dir: &str) -> Result<(), String> {
    let fields = match &mut body {
        Json::Obj(f) => f,
        _ => return Err("E010 body is not a JSON object".into()),
    };
    let claim_cls = fields
        .iter()
        .find(|(k, _)| k == "claim")
        .and_then(|(_, v)| v.get("class"))
        .and_then(|c| c.as_str())
        .unwrap_or("bitwise")
        .to_string();
    let devs_json = match fields.iter_mut().find(|(k, _)| k == "devices") {
        Some((_, Json::Arr(devs))) => devs,
        _ => return Ok(()),
    };
    for dev in devs_json.iter_mut() {
        let vf = match dev.get("values_file").and_then(|v| v.as_str()) {
            Some(p) => p.to_string(),
            None => continue,
        };
        let full = if std::path::Path::new(&vf).is_absolute() {
            vf.clone()
        } else {
            format!("{dir}/{vf}")
        };
        let bytes = std::fs::read(&full).map_err(|e| format!("E080 cannot read {full}: {e}"))?;
        let digest = sha256_hex(&bytes);
        let have = dev
            .get("output_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if let Some(h) = &have {
            if h != &digest {
                return Err(format!(
                    "E064 {vf}: values_b64 does not hash to output_sha256 (file is {digest})"
                ));
            }
        }
        let mut nf: Vec<(String, Json)> = dev
            .as_obj()
            .unwrap()
            .iter()
            .filter(|(k, _)| k != "values_file")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        nf.push(("output_sha256".into(), Json::Str(digest)));
        if claim_cls != "bitwise" {
            nf.push(("values_b64".into(), Json::Str(base64::encode(&bytes))));
        }
        *dev = Json::Obj(nf);
    }
    Ok(())
}

fn cmd_issue(args: &[String]) -> i32 {
    let mut body_path: Option<&String> = None;
    let mut out: Option<&String> = None;
    let mut tape_path: Option<&String> = None;
    #[cfg(feature = "sig")]
    let mut sign_key: Option<&String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                out = args.get(i);
            }
            "--tape" => {
                i += 1;
                tape_path = args.get(i);
            }
            #[cfg(feature = "sig")]
            "--sign-key" => {
                i += 1;
                sign_key = args.get(i);
            }
            "--from-results" => {} // accepted alias; body follows as positional
            s if !s.starts_with('-') => body_path = Some(&args[i]),
            _ => {
                eprintln!("usage: dcert issue BODY.json -o CERT.json [--tape PATH]");
                return 2;
            }
        }
        i += 1;
    }
    let (Some(bp), Some(o)) = (body_path, out) else {
        eprintln!("usage: dcert issue BODY.json -o CERT.json [--tape PATH]");
        return 2;
    };
    let text = match read_text(bp) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let mut body = match parse_json(&text) {
        Ok(v) => v,
        Err(e) => return fail(format!("E005 {bp}: {e}")),
    };
    let dir = std::path::Path::new(bp)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| ".".into());
    if let Err(e) = expand_values_file(&mut body, &dir) {
        return fail(e);
    }
    let (env, payload) = match cert::issue(&body) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    #[cfg(feature = "sig")]
    let mut env = env;
    #[cfg(feature = "sig")]
    if let Some(sk_hex) = sign_key {
        let sk = match parse_hex32(sk_hex) {
            Ok(k) => k,
            Err(e) => return fail(e),
        };
        env = match envelope::sign_envelope(&env, &sk) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
    }
    if let Err(e) = write_text(o, &envelope::render_envelope_file(&env)) {
        return fail(e);
    }
    if let Some(tp) = tape_path {
        let mut tape = match std::path::Path::new(tp).exists() {
            true => Tape::open(tp),
            false => Tape::create(tp),
        };
        let tape = match tape.as_mut() {
            Ok(t) => t,
            Err(e) => return fail(format!("{e}")),
        };
        let subject = body
            .get("artefact")
            .and_then(|a| a.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("?")
            .to_string();
        let m = Measurement::new("determinism-cert", &subject, &sha256_hex(&payload));
        if let Err(e) = tape.record(&m) {
            return fail(format!("{e}"));
        }
    }
    eprintln!("issued {o}");
    0
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut files: Vec<String> = Vec::new();
    let mut require_sig = false;
    #[cfg(feature = "sig")]
    let mut trusted_key: Option<&String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--require-signature" => require_sig = true,
            #[cfg(feature = "sig")]
            "--trusted-key" => {
                i += 1;
                trusted_key = args.get(i);
            }
            s if !s.starts_with('-') => files.push(s.to_string()),
            _ => {
                eprintln!("usage: dcert verify CERT.json [...] [--require-signature]");
                return 2;
            }
        }
        i += 1;
    }
    if files.is_empty() {
        eprintln!("usage: dcert verify CERT.json [...] [--require-signature]");
        return 2;
    }
    #[cfg(feature = "sig")]
    let trusted = match trusted_key {
        Some(h) => match parse_hex32(h) {
            Ok(k) => Some(k),
            Err(e) => return fail(e),
        },
        None => None,
    };
    let (mut code, mut saw_fail, mut saw_nosig) = (0, false, false);
    for f in &files {
        let text = match read_text(f) {
            Ok(t) => t,
            Err(e) => return fail(e),
        };
        let doc = match parse_json(&text) {
            Ok(v) => v,
            Err(e) => return fail(format!("E005 {f}: {e}")),
        };
        let rep = {
            #[cfg(feature = "sig")]
            {
                if let Some(pk) = trusted {
                    cert::verify_with_key(&doc, &pk)
                } else {
                    cert::verify(&doc)
                }
            }
            #[cfg(not(feature = "sig"))]
            {
                cert::verify(&doc)
            }
        };
        println!(
            "{f}: {} authenticity={} decision={} strength={}",
            if rep.ok { "OK" } else { "INVALID" },
            rep.authenticity,
            rep.decision.clone().unwrap_or_else(|| "None".into()),
            rep.derived
                .as_ref()
                .and_then(|d| d.get("strength"))
                .and_then(|s| s.as_str())
                .unwrap_or("?")
        );
        for e in &rep.errors {
            println!("  error {e}");
        }
        if let Some(d) = &rep.derived {
            if let Some(rs) = d.get("reasons").and_then(|r| r.as_array()) {
                for reason in rs {
                    println!("  NO {}", reason.canonical());
                }
            }
        }
        if !rep.ok {
            saw_fail = true;
        } else if require_sig && rep.authenticity != "verified" {
            saw_nosig = true;
        }
    }
    if saw_fail {
        code = 1;
    } else if saw_nosig {
        code = 3;
    }
    code
}

fn cmd_merge(args: &[String]) -> i32 {
    let mut files: Vec<String> = Vec::new();
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                out = args.get(i).cloned();
            }
            s if !s.starts_with('-') => files.push(s.to_string()),
            _ => {
                eprintln!("usage: dcert merge A.json B.json -o OUT.json");
                return 2;
            }
        }
        i += 1;
    }
    let Some(o) = out else {
        eprintln!("usage: dcert merge A.json B.json -o OUT.json");
        return 2;
    };
    if files.len() != 2 {
        eprintln!("usage: dcert merge A.json B.json -o OUT.json");
        return 2;
    }
    let mut docs = Vec::new();
    for f in &files {
        match read_text(f).and_then(|t| parse_json(&t).map_err(|e| format!("E005 {f}: {e}"))) {
            Ok(d) => docs.push(d),
            Err(e) => return fail(e),
        }
    }
    let (env, _payload) = match cert::merge(&docs[0], &docs[1]) {
        Ok(v) => v,
        Err(e) => {
            // 0.1.2: all semantic merge failures — E700 digest conflict and
            // M060/M061 predicate/control refusals — exit 1 (README "Exit
            // codes"). rc=2 is usage/IO/content-validation only.
            if e.starts_with("E700") || e.starts_with("M06") {
                eprintln!("CONFLICT: {e}");
                return 1;
            }
            return fail(e);
        }
    };
    if let Err(e) = write_text(&o, &envelope::render_envelope_file(&env)) {
        return fail(e);
    }
    eprintln!("merged -> {o}");
    0
}

fn cmd_explain(args: &[String]) -> i32 {
    let Some(f) = args.first() else {
        eprintln!("usage: dcert explain CERT.json");
        return 2;
    };
    let text = match read_text(f) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let doc = match parse_json(&text) {
        Ok(v) => v,
        Err(e) => return fail(format!("E005 {f}: {e}")),
    };
    let (st, _) = match envelope::open_envelope(&doc) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    println!("{}", cert::claim_text(st.get("predicate").unwrap()));
    0
}

fn fail(e: impl std::fmt::Display) -> i32 {
    eprintln!("error: {e}");
    2
}

#[cfg(feature = "sig")]
fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("trusted/sign key must be 64 hex characters (32 bytes)".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| "trusted/sign key must be 64 hex characters (32 bytes)")?;
    }
    Ok(out)
}

const USAGE: &str = r#"dcert — determinism certificates (cert-envelope v2 / determinism-cert/2)

USAGE:
    dcert issue BODY.json -o CERT.json [--tape PATH] [--from-results] [--sign-key HEX]
    dcert verify CERT.json [...] [--require-signature] [--trusted-key HEX]
    dcert merge A.json B.json -o OUT.json
    dcert explain CERT.json
    dcert --version | --help

EXIT CODES: 0 ok; 1 verification failure or semantic merge failure
(E700 conflict, M060/M061 refusal); 2 usage, I/O, or body content
validation at issue; 3 unsigned under --require-signature.
--sign-key and --trusted-key require the optional cargo feature `sig`."#;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: dcert issue|verify|merge|explain ... [--version|-V]");
        return ExitCode::from(2);
    };
    let code = match cmd.as_str() {
        "issue" => cmd_issue(rest),
        "verify" => cmd_verify(rest),
        "merge" => cmd_merge(rest),
        "explain" => cmd_explain(rest),
        // 0.1.2: fleet convention (fleet-cell / fleet-evidence): prints
        // name semver, rc 0 (cert-lane friction #7).
        "--version" | "-V" => {
            println!("dcert {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "--help" | "-h" => {
            println!("{USAGE}");
            0
        }
        _ => {
            eprintln!("usage: dcert issue|verify|merge|explain ... [--version|-V]");
            2
        }
    };
    ExitCode::from(code as u8)
}
