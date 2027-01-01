//! Cross-verification against the REAL fleet Python witness kit.
//!
//! Mirrors fleet-evidence 0.1.1 tests/tape_interop.rs (board-lane-2026-12-30
//! IMPROVEMENTS #1): tapes written by this crate must verify with the fleet
//! `verify_tape.py`, and tapes written by `tape.py` (the live witness
//! fixtures) must verify with `Tape::verify`.
//!
//! The kit is located via `$FLEET_TAPE_KIT_DIR`, defaulting to
//! `~/fleet-handoff/data/unoq-witness/`; fixtures via `$FLEET_TAPE_FIXTURE_DIR`
//! (default `~/fleet-handoff/data/unoq-witness/tape`). Tests SKIP (print a
//! notice, pass) when python3, the kit, or a fixture is absent — on a fleet
//! box they run fully.

use determinism_cert::tape::{Measurement, Tape};
use std::path::{Path, PathBuf};

fn home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"))
}

fn kit_verify_script() -> Option<PathBuf> {
    let bases: Vec<PathBuf> = match std::env::var("FLEET_TAPE_KIT_DIR") {
        Ok(d) => vec![PathBuf::from(d)],
        Err(_) => vec![home().join("fleet-handoff/data/unoq-witness")],
    };
    bases
        .into_iter()
        .map(|b| b.join("verify_tape.py"))
        .find(|p| p.exists())
}

fn fixture(name: &str) -> Option<PathBuf> {
    let dir = match std::env::var("FLEET_TAPE_FIXTURE_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => home().join("fleet-handoff/data/unoq-witness/tape"),
    };
    let p = dir.join(name);
    p.exists().then_some(p)
}

fn python3() -> bool {
    std::process::Command::new("python3")
        .arg("-c")
        .arg("pass")
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn tmp(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("dc-interop-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_file(&p);
    p
}

/// determinism-cert WRITES, the real verify_tape.py VERIFIES.
#[test]
fn dcert_tape_verifies_with_real_verify_tape_py() {
    let Some(script) = kit_verify_script() else {
        eprintln!("SKIP: fleet tape kit (verify_tape.py) not present on this machine");
        return;
    };
    if !python3() {
        eprintln!("SKIP: python3 not available");
        return;
    }
    let path = tmp("dc-to-py.jsonl");
    {
        let mut tape = Tape::create(&path).unwrap();
        tape.record(&Measurement::new("determinism-cert", "interop", "a3f5"))
            .unwrap();
        let mut m = Measurement::new("determinism-cert", "interop", "b7c1");
        m.note = "{\"claim\":\"bitwise\",\"unicode\":\"café\"}".to_string();
        tape.record(&m).unwrap();
        tape.record(&Measurement::new("verdict", "interop", "PASS"))
            .unwrap();
    }
    let out = std::process::Command::new("python3")
        .arg(&script)
        .arg(&path)
        .arg("--json")
        .output()
        .expect("verify_tape.py runs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success() && stdout.contains("\"verified\": true"),
        "verify_tape.py rejected a determinism-cert tape:\n{stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("\"records\": 3"), "{stdout}");
    std::fs::remove_file(&path).unwrap();
}

/// tape.py WRITES (fresh, via the kit's own module), determinism-cert VERIFIES.
#[test]
fn tape_py_tape_verifies_with_dcert() {
    let Some(script) = kit_verify_script() else {
        eprintln!("SKIP: fleet tape kit not present on this machine");
        return;
    };
    if !python3() {
        eprintln!("SKIP: python3 not available");
        return;
    }
    let kit_dir = script.parent().unwrap();
    let path = tmp("py-to-dc.jsonl");
    let code = format!(
        "import sys\nsys.path.insert(0, r'{}')\nimport tape\n\
         tape.append_record(r'{}', {{'kind': 'gemm', 'ms': 12.5, 'nested': {{'b': 1, 'a': [1, 2.5, True, None]}}}})\n\
         tape.append_record(r'{}', {{'kind': 'check', 'note': 'café flag', 'flag': False}})\n",
        kit_dir.to_str().unwrap(),
        path.to_str().unwrap(),
        path.to_str().unwrap()
    );
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&code)
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "tape.py generation failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Tape::verify(&path).unwrap(),
        2,
        "Tape::verify must accept a tape.py tape"
    );
    // The crate can also EXTEND it seamlessly (open -> append -> both verifiers agree).
    {
        let mut t = Tape::open(&path).unwrap();
        assert_eq!(t.next_seq(), 2);
        t.record(&Measurement::new("determinism-cert", "mixed", "3.0"))
            .unwrap();
    }
    assert_eq!(Tape::verify(&path).unwrap(), 3);
    let out = std::process::Command::new("python3")
        .arg(&script)
        .arg(&path)
        .arg("--json")
        .output()
        .expect("verify_tape.py runs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success() && stdout.contains("\"verified\": true"),
        "mixed tape rejected:\n{stdout}"
    );
    std::fs::remove_file(&path).unwrap();
}

/// The REAL witnessed xhw tape fixture (source read-only; copied to a temp
/// path) must verify under the crate's re-walk.
#[test]
fn xhw_fixture_verifies() {
    let Some(src) = fixture("xhw-tape.jsonl") else {
        eprintln!("SKIP: xhw-tape.jsonl fixture not present on this machine");
        return;
    };
    let path = tmp("xhw.jsonl");
    std::fs::copy(&src, &path).unwrap(); // never mutate the witness original
    assert_eq!(Tape::verify(&path).unwrap(), 3);
    let t = Tape::open(&path).unwrap();
    // head hash recorded by verify_tape.py on the 2026-12-30 board lane
    assert_eq!(
        t.head_hash(),
        "bff72288e0617080fc0f1e0bec32a9270dbf333680475bf1914f16e4f6a946ae"
    );
    std::fs::remove_file(&path).unwrap();
}

/// The board-lane tape (float ts, nested arrays, escaped JSON-in-string) —
/// the exact artifact class where the 0.1.0-era module failed.
#[test]
fn board_lane_tape_verifies() {
    let src = Path::new(&home()).join("fleet-handoff/data/board-lane-2026-12-30/board-tape.jsonl");
    if !src.exists() {
        eprintln!("SKIP: board-tape.jsonl not present on this machine");
        return;
    }
    let path = tmp("board.jsonl");
    std::fs::copy(&src, &path).unwrap();
    assert_eq!(Tape::verify(&path).unwrap(), 16);
    let t = Tape::open(&path).unwrap();
    assert_eq!(
        t.head_hash(),
        "7d5ba45aedf34357a30f89ba7d24233deac1b05fc813e65fedd70f5075d05f8a"
    );
    std::fs::remove_file(&path).unwrap();
}

/// A tape.py-written UNOQ witness tape must also re-walk identically.
#[test]
fn unoq_fixture_verifies() {
    let Some(src) = fixture("unoq-tape.jsonl") else {
        eprintln!("SKIP: unoq-tape.jsonl fixture not present on this machine");
        return;
    };
    let path = tmp("unoq.jsonl");
    std::fs::copy(&src, &path).unwrap();
    assert_eq!(Tape::verify(&path).unwrap(), 5);
    let t = Tape::open(&path).unwrap();
    assert_eq!(
        t.head_hash(),
        "7080c0202d8ffaa2ed7c8690b3a3963ce39c13407021c35e3bae518b99ed60a6"
    );
    std::fs::remove_file(&path).unwrap();
}
