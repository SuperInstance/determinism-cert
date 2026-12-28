# Claim audit — determinism-cert 0.1.0

| Claim (README/docs) | Evidence |
|---|---|
| Positive fixture PASSes bit-identical across 5 named devices | `test_positive_verifies_bit_identical`; fleet checksum c5f49c25a695a2e6 recorded in subject/provenance |
| Positive is by-construction, presented as demonstration not finding | README honesty note + fixture provenance |
| Negative FAILs bit-identical and any bound tighter than its divergence | tests for bit-identical, 1e-40 bound, 1-ULP bound; loose-bound PASS test proves discrimination |
| Tampered cert fails; missing claim_class fails; forged verdict fails | tests 5–7 in PREREG numbering |
| in-toto predicate can carry the claim; shipped as predicate + verifier | README in-toto check (Statement v1 custom predicateType); round-trip + wrong-type tests |
| Envelope mirrors device-fit-cert | Same schema/schema_version/claim_class/subject/measurements/integrity shape; reconciliation point flagged in README |
| No harness ships | Package contains no device-execution code; README non-claims |
| Stdlib only | import-scan (AST) test |

No claim is made about issuer authenticity, float training in
general, or divergence of hardware not in the fixtures.
