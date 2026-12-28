# PREREG — determinism-cert 0.1.0 (written before implementation)

## Promised
A certificate that a training/eval artefact is consistent across claimed
devices, where consistent is CLAIM-CLASSED: every certificate names
`claim_class` = `bit-identical`, or `bounded-agreement` with a declared
bound (`max_abs_error` or `ulps`). Verdict is re-derived from the
per-device values inside the certificate, never trusted as stored.

## Pre-registered tests
1. Positive fixture (integer-lattice, 5 devices) verifies, derived PASS
   at `bit-identical`.
2. Negative control (float32-underflow) derives FAIL at `bit-identical`.
3. Negative control derives FAIL at `bounded-agreement` with a bound
   tighter than its actual divergence (max_abs_error=1e-40; ulps=1).
4. Negative control derives PASS at a bound looser than its divergence
   (shows the class is a real parameter, not a rubber stamp).
5. Tampered cert (any per-device value changed, no re-issue) fails integrity.
6. Cert without `claim_class` fails schema validation.
7. Forged stored verdict fails verification (verdict is re-derived).
8. Issuing from each shipped measurement record reproduces fixture verdicts.
9. in-toto export verifies: statement predicate round-trips and verifies;
   a statement with the wrong predicateType is rejected.
10. Stdlib only (import scan).

## Non-claims
- Integrity is SHA-256 tamper evidence, not PKI/signature: it proves the
  file was not altered after issue, not who issued it.
- The integer-lattice positive is bit-identical BY CONSTRUCTION; it
  demonstrates the verifier, it is not a finding about float training.
- The harness that runs measurements on devices is NOT in this package
  (held per the S3 split ruling, on a trigger).
