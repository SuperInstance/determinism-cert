# determinism-cert (Rust crate)

Zero-dependency Rust issuer/verifier for the **cert-envelope v2**
determinism certificate format shared with the Python sibling package
[`determinism-cert`](https://pypi.org/project/determinism-cert/) — the
format this repository's Python `src/determinism_cert/` package ships.

A certificate answers one question: *do the recorded outputs of one
artefact agree across the devices/records claimed, under a named claim
class?* The verifier **re-derives** the verdict from the values inside the
certificate; the stored verdict is checked (V020), never trusted.

- Certificate wire form: in-toto **Statement v1** (`https://in-toto.io/Statement/v1`)
  with predicateType
  `https://github.com/SuperInstance/determinism-cert/predicate/v2`,
  schema tag `determinism-cert/2`, carried in a DSSE envelope
  (`payloadType: application/vnd.in-toto+json`).
- Claim classes: `bitwise` (bit-identical), `ulp` (within N output-ULP),
  `abs` (within a declared absolute error). FAIL verdicts are certifiable
  results, not errors — a certificate of divergence is still valid.

## CLI

```text
dcert issue BODY.json -o CERT.json [--tape PATH]     # also: --from-results alias
dcert verify CERT.json [...] [--require-signature]
dcert merge A.json B.json -o OUT.json                 # semantic failure -> exit 1
dcert explain CERT.json
dcert --version | --help                                # name semver / usage, rc 0
```

Value discipline (0.1.2 boundary): floats and integers beyond 2^53-1 are
refused (E030/E031) in every field the verifier re-derives numerically —
`claim`, `verdict`, `artefact`, `devices` (incl. per-device values),
`control`. They are **allowed** inside free-form subtrees rooted at a
`provenance` or `annotations` key (any depth) — timing values like
`"timings_s": {"thor": 0.199}` are metadata, not claim data. Canonical
rendering of such floats is byte-stable in the normal operating range
(~1e-6..1e15); certificates the Python sibling must verify should still use
decimal strings (Python's own `check_no_floats` refuses all floats).

`BODY.json` is the fleet results block: the predicate without
`schema`/`verdict` — `claim`, `artefact {name,dtype,count,by_construction}`,
`fixture_kind`, optional `provenance`, `devices` (>= 2 of
`id/platform/output_sha256/[values_b64]`), optional `control`. A device may
use `values_file` instead: the file is read, SHA-256'd and (for `ulp`/`abs`)
embedded. `--tape` appends a hash-chained witness line
(`{seq,ts,measurement,prev_hash,sha256}`, the fleet tape format copied from
`fleet-evidence`, see PROVENANCE).

Exit codes (one unified mapping since 0.1.2): **0** ok; **1** verification
failure or semantic merge failure — E700 digest conflict **and** M060/M061
merge refusals both exit 1 (`CONFLICT: …` on stderr); **2** usage, I/O, or
body content validation at issue (E005/E010/E030/E060 …); **3** content-ok
but no trusted signature under `--require-signature`.

## Library

```rust
use determinism_cert::{cert, json::parse_json};
let body = parse_json(&std::fs::read_to_string("body.json")?)?;
let (envelope, payload_bytes) = cert::issue(&body)?;
let report = cert::verify(&envelope);
assert_eq!(report.decision.as_deref(), Some("PASS"));
```

## 0.1.0 scope vs the Python sibling (honest limits)

- **No Ed25519 (zero deps).** Envelopes issue unsigned (`signatures: []`,
  which the format allows; Python reports `unsigned`). Signatures present
  are reported `untrusted` and are **not** cryptographically checked —
  authenticate with the Python sibling or DSSE/cosign tooling. Adding
  signature verification is the planned 0.2.0 (would need a crypto dep or
  a vendored port; the fleet convention is to gate that behind an optional
  cargo feature).
- **`abs` re-derivation**: exact for `f16` and integer dtypes; `f32`/`f64`
  abs claims return `E070` (no bignum rationals yet) — use the Python
  sibling. `bitwise` and `ulp` are exact for all dtypes (ULP order keys are
  pure bit arithmetic).
- Bound decimals are capped (18 digits) so every exact comparison stays
  inside u128.
- Device ids, digests, subjects, canonical payload bytes and every error
  code (`E0xx`, `V0xx`, `DC1xx`) match the Python implementation, so an
  envelope issued here round-trips through `determinism-cert verify` there.

## Tests

`tests/real_fixtures.rs` asserts exact verdicts on four transcribed
**real fleet measurements** from the Jetson Thor fleet (see PROVENANCE for
artifact paths and commits): the k=0 ULP NVFP4 certificate, the thermal
sweep (0 flips / 299,892,736 comparisons), a bitwise FAIL counterexample,
and the cross-device Thor CPU ≡ UNO Q certificate — plus merge/conflict
and tamper-detection behaviour.

## License

MIT — the full text ships in `LICENSE-MIT`.
