# Changelog

## 0.2.0 — 2027-01-01

Optional Ed25519 DSSE signatures and exact f32/f64 abs re-derivation.

- Optional cargo feature `sig` vendors SHA-512 and Ed25519 (RFC 8032) with
  no third-party crates. Default issuance stays unsigned. Without a trusted
  key, present signatures stay `untrusted`. With the feature and a trusted
  public key, `verify_with_key` / `dcert verify --trusted-key` checks the
  DSSE PAE and reports `verified` on a matching signature.
- f32/f64 `abs` claims are re-derived exactly via dyadic-exact 0.1.0
  `from_f32_bits` / `from_f64_bits`. An abs claim outside the exact bound
  is a certifiable FAIL (`DC120`). The 0.1.4 E070 gap for those dtypes is
  closed. Bitwise and ulp decode paths are unchanged.
- Default-feature issue bytes for the five existing body fixtures match a
  real 0.1.4 run.
- Dual license files: LICENSE-MIT and LICENSE-APACHE.
- `#![forbid(unsafe_code)]`.

## 0.1.4 — 2027-01-01

Packaging + toolchain hygiene patch; behavior-preserving. Ships the full
MIT license text (LICENSE-MIT) that the `license = "MIT"` field declared
but no file contained — flagged by the estate hygiene sweep (F1) on this
6-consumer organ. Adds a README License section. rustfmt normalization
and five clippy-1.101 repairs (div_ceil, contains, NaN-guard reorder with
identical input-class semantics, range contains, SHA-256 K/w zip) — the
0.1.3 source predated the current gate discipline. All 0.1.3 APIs, wire
formats, and pinned fixtures unchanged: 23/23 tests pass on stable and
1.75, including the 43 canonical vectors and the real-fleet digests.

## 0.1.3 — 2026-12-30

### Fixed: float shortest-form TIE digit in the canonical writer

- Both float-emitting paths — `json::write_canon` (reached by
  provenance/annotations floats, allowed since 0.1.2) and the `tape` module
  writer — used Rust std `Display`, which rounds an exact shortest-form
  decimal midpoint UP: quilt canonical-vectors case 40 (upstream 971f9f1,
  jb0-conformance-differential.md §3.1) emitted `574536394552473.3` where
  ryū / CPython `repr` / tape.py take the round-half-EVEN
  `574536394552473.2`.
- Fix: shared `json::half_even_tie_digit` (exact midpoint test, no bignum;
  same algorithm as fleet-cell 0.2.1 / fleet-evidence 0.1.2; validated vs
  CPython `repr()` on 2.4M doubles, 0 mismatches).
- UNCHANGED by design (do not confuse with this fix): E030 still REFUSES
  floats in claim-verdict data (the differential's VECTOR-SEMANTICS class —
  those cases stay non-conforming); the float-marker drop on int-valued
  floats (`40.0` → `40`) and non-ASCII escaping stay as documented.
  Canonical agreement on quilt's 43 main vectors moves 15/43 → **16/43**
  (exactly the tie case; every other vector byte-identical to 0.1.2 —
  new `tests/canonical_vectors.rs` pins all 43 outputs).
- Existing certificates/tapes unaffected: fixture interop suites verify
  unchanged; only values at exact tie midpoints (never emitted in identical
  form by Python) change.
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
