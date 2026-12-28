# AGENTS.md — using `determinism-cert` without a tutor

Everything here is backed by a test in `tests/test_prereg.py` or a
runnable example; if this file and the code disagree, code/tests win.

## What it is for
Certify/verify that one artefact's recorded outputs agree across
devices, under a named claim class. Not for: running measurements on
devices (no harness here, by design), signing (use DSSE/cosign on the
in-toto form), or float "close enough" claims without a declared bound.

## Decision tree
| Situation | Claim class |
|---|---|
| Integer/exact arithmetic, or byte outputs that must match | `bit-identical` |
| Float outputs, agreement matters, slack is honest | `bounded-agreement` + `max_abs_error` |
| Float outputs near a scale where relative error matters | `bounded-agreement` + `ulps` (float64 ULPs) |
| No class you are willing to name | Do not issue a certificate |

## API
- `issue(record) -> cert` — record is the envelope with
  `kind="measurement-record"`, per-device `values` (digests filled in),
  `claim_class`, and for bounded claims `claim.bound={type,value}`.
- `verify_certificate(cert) -> Result` — `Result.ok` means well-formed,
  integrity intact, stored verdict == re-derived verdict. A valid
  certificate can carry `derived_verdict="FAIL"` (that is a successful
  certification of a failure, like the underflow fixture).
- `to_intoto_statement(cert)` / `verify_intoto_statement(stmt)` —
  predicate type `https://superinstance.dev/attestation/determinism/v1`.
- CLI: `determinism-cert verify|issue|intoto <file...>`.

## Failure modes
| Symptom | Cause | Remedy |
|---|---|---|
| `claim_class is required` | Envelope missing the class | Name a class; there is no default |
| `integrity hash mismatch` | File altered after issue | Re-issue from the measurement record |
| stored verdict != derived | Verdict edited, or values edited and re-hashed | Trust the derived verdict; re-issue honestly |
| bounded FAIL you expected to pass | Bound tighter than observed divergence (recorded in `derived.divergence`) | Loosen the bound only if that claim is the one you mean |
