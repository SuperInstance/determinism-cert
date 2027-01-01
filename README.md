# determinism-cert (Rust crate)

Issuer and verifier for **cert-envelope v2** determinism certificates.
A certificate answers one question: do the recorded outputs of one artefact
agree across the devices or records named in the claim, under a named claim
class? The verifier re-derives the verdict from the values inside the
certificate. The stored verdict is checked (V020) and never trusted.

- Wire form: in-toto Statement v1 (`https://in-toto.io/Statement/v1`) with
  predicateType `https://github.com/SuperInstance/determinism-cert/predicate/v2`,
  schema tag `determinism-cert/2`, carried in a DSSE envelope
  (`payloadType: application/vnd.in-toto+json`).
- Claim classes: `bitwise` (bit-identical), `ulp` (within N output-ULP),
  `abs` (within a declared absolute error). A FAIL verdict is a certifiable
  result: a certificate of divergence is still a valid certificate.

## CLI

```text
dcert issue BODY.json -o CERT.json [--tape PATH]
dcert verify CERT.json [...] [--require-signature]
dcert merge A.json B.json -o OUT.json
dcert explain CERT.json
dcert --version | --help
```

With the optional cargo feature `sig`:

```text
dcert issue BODY.json -o CERT.json --sign-key HEX
dcert verify CERT.json --trusted-key HEX [--require-signature]
```

`HEX` is 64 lowercase or uppercase hex characters (32 bytes). Default
issuance stays unsigned. `--require-signature` exits 3 unless authenticity
is `verified`.

Value discipline: floats and integers beyond 2^53-1 are refused (E030/E031)
in every field the verifier re-derives numerically — `claim`, `verdict`,
`artefact`, `devices`, `control`. They are allowed inside free-form
subtrees rooted at `provenance` or `annotations`. Certificates a strict
no-floats reader must verify should still use decimal strings.

`BODY.json` is the results block: the predicate without `schema`/`verdict`.
A device may use `values_file` instead of `output_sha256` / `values_b64`.
`--tape` appends a hash-chained witness line.

Exit codes: **0** ok; **1** verification failure or semantic merge failure;
**2** usage, I/O, or body content validation at issue; **3** content-ok but
no trusted signature under `--require-signature`.

## Library

```rust
use determinism_cert::cert;
use determinism_cert::json::parse_json;

let digest = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";
let body = parse_json(&format!(
    r#"{{
      "claim": {{"class": "bitwise", "bound": null}},
      "fixture_kind": "synthetic",
      "artefact": {{"name": "demo", "dtype": "u8", "count": 1, "by_construction": true}},
      "devices": [
        {{"id": "a", "platform": "cpu", "output_sha256": "{digest}"}},
        {{"id": "b", "platform": "cpu", "output_sha256": "{digest}"}}
      ]
    }}"#
)).unwrap();
let (envelope, _payload) = cert::issue(&body).unwrap();
let report = cert::verify(&envelope);
assert_eq!(report.decision.as_deref(), Some("PASS"));
assert_eq!(report.authenticity, "unsigned");
```

## Signatures

Default features issue unsigned envelopes (`signatures: []`). A document
that carries signatures still verifies its content, and authenticity is
reported as `untrusted` until a trusted key is supplied.

The optional feature `sig` vendors SHA-512 and Ed25519 in this crate. With
that feature and a trusted public key, `cert::verify_with_key` checks each
signature over the DSSE PAE (`DSSEv1` pre-authentication encoding). A
matching signature reports authenticity `verified`. A forged signature or a
payload changed after signing fails verification.

Key custody, rotation, and transparency logs stay outside this crate.

## Absolute error

`abs` claims are re-derived exactly for every numeric dtype. f16 and
integer values use the scaled-integer path from 0.1.4. f32 and f64 values
are decoded with dyadic-exact 0.1.0 (`from_f32_bits` / `from_f64_bits`) and
compared as exact dyadic rationals to the decimal bound. An observed
difference outside the bound is a FAIL verdict (`DC120`), not an error.

`bitwise` and `ulp` paths are unchanged from 0.1.4. Bound decimals stay
capped at 18 digits.

## Tests

`tests/real_fixtures.rs` asserts exact verdicts on four transcribed real
fleet measurements from the Jetson Thor fleet (see PROVENANCE).
`tests/goldens_014.rs` pins default-feature issue bytes to a real 0.1.4
run. `tests/abs_f32_f64.rs` covers the f32/f64 abs path. With `--features
sig`, `tests/sig_kills.rs` covers RFC 8032 vectors, forged signatures,
tampered payloads, and a differential check against an independent Ed25519
implementation.

## License

MIT OR Apache-2.0. Full texts ship in `LICENSE-MIT` and `LICENSE-APACHE`.
