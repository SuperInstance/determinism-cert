"""Issue a bounded-agreement certificate from a measurement record, then verify it."""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from determinism_cert import issue, load_json, verify_certificate
rec = load_json(Path(__file__).parent.parent / "fixtures" / "float32-underflow-loose-bound.measurement.json")
cert = issue(rec)
print(json.dumps({"verdict": cert["verdict"], "divergence": cert["derived"]["divergence"]}, indent=2))
r = verify_certificate(cert); assert r.ok and r.derived_verdict == "PASS"; print("verified:", r.derived_verdict)
