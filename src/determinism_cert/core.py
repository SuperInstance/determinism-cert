"""Core: schema, derivation, verification, in-toto export. Stdlib only."""
from __future__ import annotations
import hashlib, json, math
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

PREDICATE_TYPE = "https://superinstance.dev/attestation/determinism/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
CLAIM_CLASSES = ("bit-identical", "bounded-agreement")
BOUND_TYPES = ("max_abs_error", "ulps")

@dataclass
class Check:
    name: str; passed: bool; detail: str = ""
@dataclass
class Result:
    ok: bool; derived_verdict: str | None = None
    checks: list = field(default_factory=list); errors: list = field(default_factory=list)

def load_json(path):
    """Read a JSON document. The file handle is always closed."""
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _body(cert): return {k: v for k, v in cert.items() if k != "integrity"}
def integrity_of(cert) -> str:
    return hashlib.sha256(canonical(_body(cert)).encode()).hexdigest()
def values_digest(values) -> str:
    return hashlib.sha256(canonical(values).encode()).hexdigest()

def observed_divergence(devices) -> dict:
    """Max pairwise abs difference and its size in ULPs of the larger operand."""
    vals = [d["values"] for d in devices]
    max_abs = 0.0; max_ulps = 0.0
    for i in range(len(vals)):
        for j in range(i + 1, len(vals)):
            for a, b in zip(vals[i], vals[j]):
                d = abs(float(a) - float(b))
                if d > max_abs: max_abs = d
                if d:
                    u = math.ulp(max(abs(float(a)), abs(float(b))))
                    if u: max_ulps = max(max_ulps, d / u)
    return {"max_abs_error": max_abs, "ulps": max_ulps}

def _schema_errors(cert) -> list:
    e = []
    if not isinstance(cert, dict): return ["certificate is not a JSON object"]
    if cert.get("schema") != "determinism-cert": e.append("schema must be 'determinism-cert'")
    if not cert.get("schema_version"): e.append("schema_version is required")
    if "claim_class" not in cert: e.append("claim_class is required")
    elif cert["claim_class"] not in CLAIM_CLASSES: e.append(f"claim_class must be one of {CLAIM_CLASSES}")
    if cert.get("claim_class") == "bounded-agreement":
        b = cert.get("claim", {}).get("bound") if isinstance(cert.get("claim"), dict) else None
        if not isinstance(b, dict): e.append("bounded-agreement requires claim.bound")
        elif b.get("type") not in BOUND_TYPES: e.append(f"claim.bound.type must be one of {BOUND_TYPES}")
        elif not isinstance(b.get("value"), (int, float)) or b["value"] < 0: e.append("claim.bound.value must be a number >= 0")
    m = cert.get("measurements")
    if not isinstance(m, dict) or not isinstance(m.get("devices"), list) or len(m["devices"]) < 2:
        e.append("measurements.devices must list at least two devices")
    else:
        n = None
        for d in m["devices"]:
            if not d.get("name"): e.append("every device needs a name")
            if not isinstance(d.get("values"), list) or not d["values"]: e.append(f"device {d.get('name')!r} needs non-empty values")
            elif n is None: n = len(d["values"])
            elif len(d["values"]) != n: e.append("all devices must report the same number of values")
            if not d.get("sha256"): e.append(f"device {d.get('name')!r} needs a sha256 digest")
    if not cert.get("subject"): e.append("subject is required")
    return e

def derive_verdict(cert) -> tuple:
    devices = cert["measurements"]["devices"]
    checks = []
    identical = all(d["values"] == devices[0]["values"] for d in devices[1:])
    digests_ok = all(d["sha256"] == values_digest(d["values"]) for d in devices)
    checks.append(Check("device_digests_match_values", digests_ok))
    div = observed_divergence(devices)
    if cert["claim_class"] == "bit-identical":
        passed = identical and len({d["sha256"] for d in devices}) == 1
        checks.append(Check("bit_identical", passed, "all values and digests equal" if passed else f"divergence {div}"))
    else:
        b = cert["claim"]["bound"]; observed = div[b["type"]]
        passed = observed <= b["value"]
        checks.append(Check("within_declared_bound", passed, f"observed {b['type']}={observed} vs bound {b['value']}"))
    return ("PASS" if all(c.passed for c in checks) else "FAIL"), checks, div

def issue(record) -> dict:
    """Issue a certificate from a measurement record (same envelope, kind=measurement-record)."""
    cert = {k: v for k, v in record.items() if k not in ("kind", "verdict", "integrity", "derived")}
    cert["kind"] = "certificate"
    for d in cert["measurements"]["devices"]:
        d["sha256"] = values_digest(d["values"])
    verdict, _checks, div = derive_verdict(cert)
    cert["verdict"] = verdict
    cert["derived"] = {"divergence": div}
    cert["integrity"] = integrity_of(cert)
    return cert

def verify_certificate(cert) -> Result:
    errors = _schema_errors(cert)
    if errors: return Result(False, None, [], errors)
    checks = []
    integ_ok = cert.get("integrity") == integrity_of(cert)
    checks.append(Check("integrity", integ_ok))
    if not integ_ok: errors.append("integrity hash mismatch: certificate was altered after issue")
    verdict, claim_checks, _div = derive_verdict(cert)
    checks.extend(claim_checks)
    if cert.get("verdict") != verdict:
        errors.append(f"stored verdict {cert.get('verdict')!r} does not match derived verdict {verdict!r}")
    return Result(not errors, verdict, checks, errors)

def to_intoto_statement(cert) -> dict:
    """Wrap a certificate as an in-toto Statement carrying it as the predicate.

    in-toto Statements permit arbitrary predicateType URIs and arbitrary
    predicate payloads, so no new envelope is needed for signing/transport:
    DSSE/cosign tooling can sign and verify this statement unchanged.
    """
    return {"_type": STATEMENT_TYPE,
            "subject": [{"name": cert["subject"].get("artefact", "artefact"),
                         "digest": {"sha256": cert["integrity"]}}],
            "predicateType": PREDICATE_TYPE, "predicate": cert}

def verify_intoto_statement(stmt) -> Result:
    if not isinstance(stmt, dict): return Result(False, None, [], ["statement is not an object"])
    errors = []
    if stmt.get("_type") != STATEMENT_TYPE: errors.append("_type must be the in-toto Statement v1 type")
    if stmt.get("predicateType") != PREDICATE_TYPE: errors.append(f"predicateType must be {PREDICATE_TYPE}")
    pred = stmt.get("predicate")
    if not isinstance(pred, dict): errors.append("predicate must be a determinism-cert certificate"); return Result(False, None, [], errors)
    r = verify_certificate(pred)
    errors.extend(r.errors)
    subj = (stmt.get("subject") or [{}])[0].get("digest", {}).get("sha256")
    if subj != pred.get("integrity"): errors.append("subject digest does not match the predicate certificate integrity")
    return Result(not errors, r.derived_verdict, r.checks, errors)

# ------------------------------------------------------------------ fixtures
def fixtures_dir() -> Path:
    """Directory holding the fixture certificates shipped inside the package."""
    return Path(resources.files("determinism_cert").joinpath("fixtures"))

def fixture_names() -> list:
    """Sorted names of the packaged fixture files."""
    return sorted(p.name for p in fixtures_dir().iterdir() if p.name.endswith(".json"))

def fixture_path(name) -> Path:
    """Path of a packaged fixture file.

    `name` may be a bare file name ("integer-lattice.cert.json") or a
    ".cert.json" / ".measurement.json" stem ("integer-lattice").
    """
    if not name.endswith(".json"):
        for suffix in (".cert.json", ".measurement.json"):
            candidate = fixtures_dir() / (name + suffix)
            if candidate.exists(): return candidate
        raise FileNotFoundError(name)
    path = fixtures_dir() / name
    if not path.exists(): raise FileNotFoundError(name)
    return path
