# Narrated example: the underflow control, class by class

`float32-underflow` is one recorded artefact checked three ways (run
`python examples/verify_fixtures.py`; captured output in `output.txt`):

1. As `bit-identical` it FAILs — one device flushed a denormal to 0.0,
   the others kept 5.877471754111438e-39. That is the point of the
   negative control: a verifier that passes this is broken.
2. As `bounded-agreement` with max_abs_error = 1e-40 it also FAILs —
   the bound is tighter than the actual divergence (5.88e-39).
3. With max_abs_error = 1e-38 it PASSes. Same data, different claim.
   The certificate does not say "deterministic"; it says exactly which
   claim survived.

The integer-lattice certificate PASSes `bit-identical` — and its
provenance says why that is not a discovery: integer arithmetic is
bit-identical by construction. It demonstrates the verifier.
