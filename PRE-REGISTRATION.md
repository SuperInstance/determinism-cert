# PRE-REGISTRATION — determinism-cert 0.2.0

Frozen before the first 0.2.0 test. Kills below are not re-tuned after any run.
A kill that fails stays a failed kill. Negatives are deliverables.

## Start point

- Published crate: determinism-cert 0.1.4 from crates.io.
- GitHub snapshot named by the task: SuperInstance/determinism-cert `9d090e8`.
- Worktree crate path: `breakthroughs/rnd/determinism-cert` on branch `grok/grok2-dcsig-refine-20270101`.
- 0.1.4 source copied from the published tarball, excluding `Cargo.toml.orig` and `.cargo_vcs_info.json`.

## Scope frozen

1. Optional cargo feature `sig`: vendored pure-Rust Ed25519 + SHA-512, DSSE PAE verification. Zero third-party crates. Default features stay unsigned issue/verify as 0.1.4.
2. With feature `sig` and a trusted 32-byte public key supplied, a present signature is no longer blanket-`untrusted`. Success authenticity string is `verified`. Without a trusted key, present signatures stay `untrusted` even when the feature is compiled in.
3. Close E070 for f32/f64 `abs` by decoding bits through dyadic-exact 0.1.0 `format::from_f32_bits` / `format::from_f64_bits`, then comparing the exact dyadic difference to the decimal bound. Bitwise and ulp decode paths stay byte-identical to 0.1.4 (`n: 0` and mantissa-only ulp order keys unchanged).
4. Default-feature issued envelopes for the five existing 0.1.4 body fixtures stay byte-identical to a real 0.1.4 run.
5. `check_exact` / E030 float refusal stays. Bound decimals stay capped at 18 digits.
6. Version 0.1.4 → 0.2.0. MSRV 1.75. `#![forbid(unsafe_code)]`. LICENSE-MIT + LICENSE-APACHE.

## Kills (frozen)

### K1 — RFC 8032 Ed25519 test vectors

- Source: RFC 8032 §7.1, Ed25519 (not Ed25519ctx, not Ed25519ph).
- Vectors, named as in the RFC: `1`, `2`, `3`, `1024`, `SHA(abc)`.
- Denominator frozen at extraction: **5**.
- Pass rule: for each vector, public-key derivation from the secret key matches, sign(sk, msg) matches the RFC signature, and verify(pk, msg, sig) accepts. All 5/5 must pass. Print `rfc8032_ed25519 N/5`.
- Independent pre-check of the extracted vectors against python3 `cryptography` 46.0.5 already measured 5/5 before this freeze. That pre-check does not replace the in-crate kill.

### K2 — forged signature fails verify

- Procedure: issue a real fixture envelope, sign its DSSE PAE with RFC 8032 TEST 1 secret key, then flip bit 0 of the 64-byte signature. Verify with feature `sig` and the matching trusted public key.
- Pass rule: verification fails. Authenticity is not `verified`. Print `forged_rejected N/N` with planted count frozen at **3**:
  1. bit-flipped valid signature
  2. 64 zero bytes as the signature
  3. valid signature under TEST 1, verified against TEST 2 public key
- All 3/3 must reject.

### K3 — tampered payload under a valid signature fails

- Procedure: sign a valid envelope PAE, then change one payload byte (flip a bit in the decoded statement bytes and re-encode) while leaving the original signature bytes in place. Verify with the trusted key that signed the original PAE.
- Pass rule: verification fails. Print `tampered_payload_rejected 1/1`.

### K4 — abs claim outside the exact bound FAILs as a certifiable result

- f32 fixture, frozen bits:
  - device A: `0x3f800000` (1.0)
  - device B: `0x3f800001` (next f32 above 1.0)
  - exact difference: `2^-23` = `1/8388608`
  - outside bound: `"0.0000001"` (1e-7 < 2^-23)
  - inside bound (supporting, not a kill): `"0.000001"` (1e-6 > 2^-23)
- f64 fixture, frozen bits:
  - device A: `0x3ff0000000000000` (1.0)
  - device B: `0x3ff0000000000001` (next f64 above 1.0)
  - exact difference: `2^-52`
  - outside bound: `"0.0000000000000002"` (2e-16 < 2^-52)
  - inside bound (supporting): `"0.0000000000000003"` (3e-16 > 2^-52)
- Pass rule for the kill: `cert::issue` succeeds, `cert::verify` returns `ok == true`, `decision == "FAIL"`, reason code `DC120`. A verification error (including leftover E070) is a kill failure. Print `abs_outside_bound_fail N/2` for the two outside-bound issues.

### K5 — default-feature goldens byte-identical to 0.1.4

- Capture, from a real 0.1.4 `dcert issue` of each existing body fixture, the SHA-256 of the rendered envelope file bytes:
  - `body-ulp-k0-nvfp4-m8.json`
  - `body-thermal-bitwise.json`
  - `body-gpu-vs-exact-bitwise-FAIL.json`
  - `body-xhw-cross-device-PASS.json`
  - `body-xhw-conflict.json`
- Denominator frozen: **5**.
- Pass rule: 0.2.0 default-feature issue of the same bodies produces the same five SHA-256 values. Print `default_goldens N/5`.
- Also: existing 0.1.4 tests keep their pinned verdicts (canonical 43, friction, real fixtures, tape interop).

### K6 — differential Ed25519 cross-check

- Independent implementation: python3 `cryptography` 46.0.5 (installed). OpenSSL 3.5.5 is present as a second witness if the script can drive Ed25519; nacl is not installed.
- Seed key: RFC 8032 TEST 1 secret key `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`.
- Messages: for `i` in `0..64`, message = first `(i % 33)` bytes of SHA-256(`determinism-cert-dcsig-diff` || byte `i`). Denominator frozen: **64**.
- Agreement: in-crate sign equals cryptography sign, in-crate verify accepts the cryptography signature, cryptography verify accepts the in-crate signature. Print `differential_agreement N/64`.
- Pass rule: 64/64.

## Supporting measurements (not kills, still printed with denominators)

- Abs claims re-derived / total, per dtype f32 and f64, on the frozen inside+outside fixtures (4 issues).
- Default `authenticate` on an unsigned envelope remains `unsigned`.
- Default `authenticate` on a structurally valid present signature remains `untrusted` when no trusted key is supplied.
- `dcert verify --require-signature` on an unsigned envelope still exits 3.
- Bitwise and ulp f32/f64 paths: one frozen pair each, observed fields match 0.1.4-style integer keys (ulp max is the mantissa-order difference already used by 0.1.4).

## MSRV lock procedure (frozen)

Published 0.1.4 `Cargo.lock` is format version 3. After adding dyadic-exact, if `cargo +1.75.0 test --locked` cannot read the lock:

1. Record SHA-256 of `Cargo.lock`.
2. Move `Cargo.lock` aside to `/home/proart/tmp/dcsig-Cargo.lock.aside`.
3. Run `cargo +1.75.0 test`.
4. Restore `Cargo.lock` and confirm the SHA-256 is unchanged.

## Blast radius (frozen)

Scratch copies only. Never edit estate trees.

Consumers:

- integer-island-cert (published)
- life-replay-cert (published)
- recognition-cert (published)
- claim-sufficiency-cert (published)
- float-rounding-cert (published)
- speedplan-cert at `/home/proart/tmp/grok4-build/speedplan-cert`

Procedure: copy each consumer to `/home/proart/tmp/dcsig-blast/<name>`. Because 0.2.0 is outside the published `0.1.3` requirement, the scratch `Cargo.toml` dependency is set to `0.2.0` and `[patch.crates-io] determinism-cert = { path = "<0.2.0 crate>" }`. Re-gate `cargo test --locked` (or the crate's documented test command) twice: default features, and `--features` only if the consumer exposes a pass-through; otherwise rebuild the consumer against determinism-cert with `--features sig` via a scratch patch of the dependency line `determinism-cert = { version = "0.2.0", features = ["sig"] }`. Default-feature consumer test outcomes must match a baseline run against published determinism-cert 0.1.4 (same pass/fail counts). Print each consumer as `passed/total`.

PyPI sibling: keep `check_no_floats` / E030. Python round-trip fixtures of the cert-envelope v2 wire form: if none are present on this box, record that absence; do not invent fixtures.

## Gate (frozen)

- `cargo test --locked` on stable
- `cargo +1.75.0 test --locked` (or the aside procedure above)
- `cargo +1.101.0 clippy --all-targets -- -D warnings`
- `cargo fmt --check`
- Feature `sig` tests run with `--features sig` in addition to the default-feature gate.

## Out of scope (stays [design])

- Key custody, key rotation, Sigstore/cosign, Rekor.
- Ed25519ctx / Ed25519ph.
- Changing unsigned default issuance.
- Publishing. Root gates and publishes.
