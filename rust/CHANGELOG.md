# Changelog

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
