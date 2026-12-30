"""Pre-registered tests — see docs/PREREG.md. Written after PREREG, before release."""
import json, sys
from pathlib import Path

from determinism_cert import (fixture_path, issue, load_json, verify_certificate,
                              to_intoto_statement, verify_intoto_statement)


def load(n):
    """Load a packaged fixture by file name or by stem."""
    return load_json(fixture_path(n))


def test_positive_verifies_bit_identical():
    r = verify_certificate(load("integer-lattice.cert.json")); assert r.ok, r.errors; assert r.derived_verdict == "PASS"
def test_negative_fails_bit_identical():
    r = verify_certificate(load("float32-underflow-bitidentical.cert.json")); assert r.ok, r.errors; assert r.derived_verdict == "FAIL"
def test_negative_fails_tight_bound():
    r = verify_certificate(load("float32-underflow-tight-bound.cert.json")); assert r.derived_verdict == "FAIL"
def test_negative_passes_loose_bound():
    r = verify_certificate(load("float32-underflow-loose-bound.cert.json")); assert r.derived_verdict == "PASS"
def test_negative_fails_one_ulp_bound():
    rec = load("float32-underflow-tight-bound.measurement.json")
    rec["claim"] = {"class":"bounded-agreement","bound":{"type":"ulps","value":1}}
    assert issue(rec)["verdict"] == "FAIL"
def test_tampered_fails():
    c = load("integer-lattice.cert.json"); c["measurements"]["devices"][0]["values"][0] += 1
    r = verify_certificate(c); assert not r.ok and any("integrity" in e for e in r.errors)
def test_missing_claim_class_fails():
    c = load("integer-lattice.cert.json"); del c["claim_class"]
    r = verify_certificate(c); assert not r.ok and any("claim_class" in e for e in r.errors)
def test_forged_verdict_fails():
    c = load("float32-underflow-bitidentical.cert.json"); c["verdict"] = "PASS"
    assert not verify_certificate(c).ok
def test_issue_reproduces_verdicts():
    assert issue(load("integer-lattice.measurement.json"))["verdict"] == "PASS"
    assert issue(load("float32-underflow-bitidentical.measurement.json"))["verdict"] == "FAIL"
def test_intoto_roundtrip_and_wrong_type_rejected():
    stmt = to_intoto_statement(load("integer-lattice.cert.json"))
    r = verify_intoto_statement(stmt); assert r.ok, r.errors; assert r.derived_verdict == "PASS"
    stmt["predicateType"] = "https://example.invalid/other/v1"; assert not verify_intoto_statement(stmt).ok
def test_stdlib_only():
    import ast
    import determinism_cert
    src = Path(determinism_cert.__file__).parent
    for py in src.glob("*.py"):
        for node in ast.walk(ast.parse(py.read_text())):
            mods = []
            if isinstance(node, ast.Import): mods = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module: mods = [node.module.split(".")[0]]
            for mod in mods:
                assert mod in sys.stdlib_module_names or mod == "determinism_cert", (py, mod)