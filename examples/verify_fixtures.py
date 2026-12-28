"""Verify every shipped fixture certificate. Run: python examples/verify_fixtures.py"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from determinism_cert import load_json, verify_certificate
FIX = Path(__file__).parent.parent / "fixtures"
for cert in sorted(FIX.glob("*.cert.json")):
    r = verify_certificate(load_json(cert))
    print(f"{cert.name}: valid={r.ok} derived_verdict={r.derived_verdict}")
    assert r.ok, r.errors
print("All fixture certificates are valid; verdicts are re-derived, not trusted.")
