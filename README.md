# determinism-cert

A portable certificate that a training/eval artefact is **consistent
across the devices claimed** — where *consistent* is **claim-classed**.
Every certificate names its claim class:

- `bit-identical` — every device reported exactly the same values
  (and therefore the same SHA-256 digest of those values); or
- `bounded-agreement` — devices agreed within a **declared bound**:
  `max_abs_error` or `ulps` (ULPs are float64 ULPs of the recorded
  values, the larger operand's ULP). The observed divergence is
  recorded in the certificate; the verifier re-derives it.

Bit identity is the strongest class, not the only one. A certificate
never says merely "deterministic": it says which claim survived, and
the verifier **re-derives the verdict from the per-device values**
inside the certificate — the stored verdict is checked, never trusted.
Tampering with any value breaks the SHA-256 integrity field; a
certificate with no `claim_class` fails schema validation.

## The in-toto check (done first, binding)

**Question:** can an in-toto attestation predicate already carry a
cross-device equality claim, making a new envelope unnecessary?

**Outcome: yes.** An in-toto Statement (`_type:
https://in-toto.io/Statement/v1`) dispatches on a `predicateType` URI
and carries an arbitrary structured `predicate`; custom predicate
types are a normal, documented use of the framework (alongside the
standard SLSA/SPDX/CycloneDX types), and DSSE/cosign tooling signs and
verifies any of them. So determinism-cert ships **as that predicate
plus a verifier, not a new envelope**:

- predicate type: `https://superinstance.dev/attestation/determinism/v1`
- the predicate is the determinism-cert certificate itself;
- `determinism_cert.to_intoto_statement(cert)` wraps it (subject =
  the certificate's integrity hash), and
  `verify_intoto_statement(stmt)` unwraps and verifies it, rejecting
  any other predicateType.

The native JSON form and the in-toto form are the same object; sign
the in-toto form with your usual DSSE/cosign tooling if you need
issuer authenticity (see Non-claims).

## Envelope

The certificate envelope mirrors the sibling `device-fit-cert`
envelope (same release window): versioned JSON with `schema` /
`schema_version` (`determinism-cert` / `1.0`), a `claim_class` field,
a `subject`, a `measurements` payload (here: per-device `name`,
`values`, `sha256`), a re-derived `verdict`, and an `integrity`
SHA-256 over the canonicalised certificate. *Reconciliation point:*
device-fit-cert was still being built in parallel when this envelope
was frozen; if its final field names differ in detail, the mapping is
a rename in `core._schema_errors`/`issue`, not a redesign.

## Fixtures (recorded data, shipped in `fixtures/`)

1. **Positive — integer-lattice training.** Integer state trajectory
   (`state_bits_per_100`, counters included) reported identically in
   the paper-09 experiment files for VM, Thor, ProArt, Oracle and
   Orin, each carrying checksum `c5f49c25a695a2e6`. (The float loss
   curve in the same files differs in last-ULP digits and is *not*
   part of the certified values; the programme summary listed the
   fifth device as Uno Q — the fixture follows the experiment files.) Verifies PASS at `bit-identical`.
   **Honesty note:** integer arithmetic is bit-identical *by
   construction* — this fixture demonstrates the verifier, it is not
   a finding about training in general.
2. **Negative control — float32 underflow.** Halving the smallest
   normal float32: IEEE devices keep the denormal
   5.877471754111438e-39, a flush-to-zero device reports 0.0
   (paper-13-style underflow). It **FAILs `bit-identical`**, FAILs
   `bounded-agreement` at max_abs_error 1e-40 (tighter than its actual
   divergence), and PASSes only at a looser bound (1e-38) — the real
   proof that the verifier discriminates.

## Install

```bash
pip install determinism-cert                   # installs the `determinism-cert` console script
# or run without installing:
PYTHONPATH=src python3 -m determinism_cert --help
```

## Tests

```bash
python3 -m pytest -q tests
```

## Use

```bash
determinism-cert verify path/to/cert.json
determinism-cert issue path/to/measurement.json > cert.json
determinism-cert intoto path/to/cert.json > statement.json
determinism-cert verify statement.json   # in-toto form verifies too
```

```python
from determinism_cert import verify_certificate, load_json
r = verify_certificate(load_json("cert.json"))
r.ok, r.derived_verdict, r.checks, r.errors
```

The fixture certificates ship inside the package, so they are reachable from
an installed copy:

```python
from determinism_cert import fixture_path, load_json, verify_certificate
cert = load_json(fixture_path("integer-lattice.cert.json"))
verify_certificate(cert).derived_verdict   # 'PASS'
```

Runnable examples: `examples/verify_fixtures.py` and
`examples/make_cert.py`. Agents: read `AGENTS.md`.

## Non-claims

- Integrity is SHA-256 **tamper evidence, not a signature**: anyone
  who can edit the file can re-issue a hash. Issuer authenticity
  belongs to the DSSE/in-toto signing layer, out of scope here.
- The **measurement harness** (running the artefact on devices) is
  deliberately not in this package — per the split ruling it is a
  future crate, held until someone other than the builder runs it on
  their own artefact on two devices. This package certifies and
  verifies recorded measurements.
- `ulps` bounds are float64 ULPs of the recorded JSON values.

## Licence

MIT.
