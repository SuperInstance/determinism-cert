# RESULTS — determinism-cert 0.2.0

Measured on this box after PRE-REGISTRATION.md was frozen
(sha256 `6285fec21bc8ab5152bb43041cc120edbc32b019c0ab18b7946cb5bf4a405c1e`).
Kills were not re-tuned.

## Gate

| Command | Result |
| --- | --- |
| `cargo test --locked` stable 1.99.1, default features | 34/34 |
| `cargo test --locked --features sig` stable | 42/42 |
| `cargo +1.75.0 test --locked` default | 34/34 |
| `cargo +1.75.0 test --locked --features sig` | 42/42 |
| `cargo +1.101.0 clippy --all-targets -- -D warnings` default and `sig` | clean |
| `cargo fmt --check` | clean |

`Cargo.lock` stayed format version 3. The MSRV lock-aside procedure was not needed.

Packaging repair before commit: the 0.1.4 crates.io description still said
"Zero-dependency". 0.2.0 composes published dyadic-exact 0.1.0, so that
word was removed from `Cargo.toml` and from the PROVENANCE opening. Wire
bytes and verdicts are unchanged.

0.1.4 baseline on this box was 23/23. 0.2.0 adds bigint unit tests, abs fixtures, goldens, the README doctest, and (with `sig`) SHA-512, RFC 8032, and signature kills.

## Kills

| Kill | Measured |
| --- | --- |
| K1 RFC 8032 §7.1 Ed25519 vectors | `rfc8032_ed25519 5/5` |
| K2 forged signatures rejected | `forged_rejected 3/3` |
| K3 tampered payload under a valid signature | `tampered_payload_rejected 1/1` |
| K4 abs outside exact bound is certifiable FAIL | `abs_outside_bound_fail 2/2` |
| K5 default-feature goldens vs 0.1.4 | `default_goldens 5/5` |
| K6 differential vs python3 cryptography 46.0.5 | `differential_agreement 64/64` |

K3 detail: the frozen procedure flips one decoded payload byte and re-encodes. That flip made the payload fail JSON parse, so verify returned `ok=false` with authenticity `none` before the signature check. The kill rule was verification failure, which held. A JSON-preserving payload edit was not the frozen procedure and was not substituted.

K4 detail: f32 `1.0` vs next value, bound `0.0000001`, observed `1/8388608`, decision FAIL, verify ok. f64 `1.0` vs next value, bound `0.0000000000000002`, decision FAIL, verify ok. Inside-bound companions PASS.

## Supporting measurements

- Unsigned `dcert verify --require-signature` exits 3. [measured]
- Signed envelope with `--trusted-key` and `--require-signature` exits 0, authenticity `verified`. [measured]
- Same signed envelope without a trusted key reports authenticity `untrusted`. [measured]
- f32 ulp of the frozen pair still reports `max_ulp` `1`. [measured]
- `check_exact` still refuses a float claim bound with E030. [measured]
- Abs claims re-derived / issued on the frozen fixtures: f32 2/2, f64 2/2. [measured]

## Blast radius

Scratch copies only. Published consumer pins are `determinism-cert = "0.1.3"`, which cannot select 0.2.0. Scratch manifests were widened to `0.2.0` and patched to this crate.

| Consumer | Baseline | 0.2.0 default | 0.2.0 `sig` | Example stdout |
| --- | --- | --- | --- | --- |
| integer-island-cert 0.1.0 | 24/25 | 24/25 | 24/25 | byte-identical |
| life-replay-cert 0.1.1 | 18/18 | 18/18 | 18/18 | byte-identical |
| recognition-cert 0.1.1 | 24/24 | 24/24 | 24/24 | byte-identical |
| claim-sufficiency-cert 0.1.0 | 30/30 | 30/30 | 30/30 | byte-identical |
| float-rounding-cert 0.1.0 | 24/24 | 24/24 | 24/24 | byte-identical |
| speedplan-cert 0.1.0 (local) | 12/12 | 12/12 | 12/12 | not hashed |

integer-island-cert 0.1.0 published tarball fails one pre-existing test, `the_crate_forbids_unsafe_code_and_declares_its_msrv`: the test looks for `rust-version = "1.70"` and `publish = false`, while the published manifest says `1.75` and `publish = true`. The same 24/25 held on the baseline, the 0.2.0 default patch, and the `sig` patch. The certificate tests themselves passed 16/16 of the non-manifest assertions plus 8/8 lib tests.

PyPI sibling: this box has the older Python schema (`determinism-cert` fixtures under the GitHub snapshot), not cert-envelope v2 round-trip fixtures. `check_exact` / E030 stayed in place. No Python round-trip was run.

## What stayed [design]

- Key custody, rotation, Sigstore/cosign, Rekor.
- Ed25519ctx and Ed25519ph.
- Changing the unsigned default issue path.
- Publishing. Root gates and publishes.
