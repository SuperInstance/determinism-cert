# Changelog

## 0.1.2 — 2026-12-30

Cert-lane 2026-12-30 friction fixes (EXPERIENCE.md items 3, 6, 7). Tape
module untouched; tape interop suite stays green.

- **E030 boundary scoped to claim data** (friction #3): floats (and
  integers beyond 2^53-1, E031) remain BANNED in every field that
  participates in verdict re-derivation — `claim`, `verdict`, `artefact`,
  `devices` (incl. per-device values), `control` — but are now ALLOWED
  inside free-form subtrees rooted at a `provenance` or `annotations` key
  (any depth), which the validator never reads numerically. The cert lane
  can record `"timings_s": {"thor": 0.199}` instead of stringifying.
  Canonical payload rendering of such floats is byte-stable within the
  normal operating range (~1e-6..1e15); certificates that the Python
  sibling must verify should still use decimal strings (Python's
  `check_no_floats` refuses all floats — this is an intentional Rust-side
  metadata relaxation). New json API: `check_exact_doc` / `is_freeform_key`;
  strict `check_exact` is kept unchanged.
- **Unified exit codes** (friction #6): ONE mapping — 0 ok; 1 verification
  failure or SEMANTIC merge failure (E700 digest conflict AND M060/M061
  merge refusals, both printed as `CONFLICT: …`); 2 usage, I/O, or body
  content validation at issue (E005/E010/E030/E060 …); 3 unsigned under
  `--require-signature`. 0.1.1 exited 2 on M060, which read as usage/IO.
- **`dcert --version` / `-V`** prints `dcert <semver>` rc 0; `--help` / `-h`
  prints usage rc 0 (friction #7; fleet convention, matches fleet-cell).
- New regression suite `tests/friction_0_1_2.rs`: library tests for the
  float boundary (allow + ban paths), CLI tests for --version/--help,
  end-to-end provenance-float issue→verify, and E700/M060 both exiting 1.

## 0.1.1 — 2026-12-30

### Fixed (HIGH): tape module re-synced with fleet-evidence 0.1.1 canonical tape.py-compatible format

- The `tape` module was copied from fleet-evidence 0.1.0 pre-fix and was
  **fleet-incompatible**: 1-based `seq`, `"genesis"` string genesis
  `prev_hash`, and a newline-joined hash pre-image instead of canonical
  sorted-key compact JSON with Python-`ensure_ascii` escaping. Tapes issued
  by 0.1.0 (`dcert issue --tape`) are fleet-incompatible — re-issue.
- 0.1.1 ports fleet-evidence 0.1.1 `src/tape.rs` verbatim (attribution
  header preserved): 0-based `seq`, genesis = 64 `0` chars, `sha256` over
  the canonical JSON of `{seq, ts, measurement, prev_hash}`.
- New `tests/tape_interop.rs` mirrors fleet-evidence's interop suite: both
  directions cross-verified against the REAL `verify_tape.py`, plus the
  read-only xhw/unoq/board witness fixtures.

## 0.1.0 — 2026-12-30

First Rust release: zero-dep issuer/verifier for cert-envelope v2
(`determinism-cert/2`) determinism certificates — claim classes
`bitwise`/`ulp`/`abs`, verdict re-derivation, exact f16 + integer abs
arithmetic, merge, hash-chained tape hook, `dcert` CLI. Real-fleet fixtures
(ULP k=0, thermal 0/299.9M, GPU-vs-exact counterexample, Thor≡UNO Q
cross-device). No Ed25519 (see PROVENANCE).
