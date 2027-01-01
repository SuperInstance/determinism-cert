# PROVENANCE

## What this crate is

The Rust issuer/verifier of the **cert-envelope v2 /
`determinism-cert/2`** certificate format defined and published by this
repository's Python package. One format, two ecosystems: the sibling
relationships are deliberate (same family: PyPI `determinism-cert`,
crates.io `determinism-cert`, repo `SuperInstance/determinism-cert`).
0.2.0 has no third-party crates. It composes published dyadic-exact 0.1.0
for f32/f64 abs decode.

## Format origin

- Format of record: `_envelope.py` ("cert-envelope v2": in-toto Statement
  v1 inside DSSE, canonical JSON, no-floats discipline) and `core.py`
  (claim classes `bitwise|ulp|abs`, verdict re-derivation, error codes)
  from the sibling Python package. The GitHub `main` snapshot matches the
  published PyPI release; this crate implements the `determinism-cert/2`
  schema carried by the sibling's current build (vendored LOCKED
  `_envelope.py`, shared verbatim with `device-fit-cert`). Rust error codes
  and JSON field names are the Python ones verbatim so envelopes
  round-trip between implementations.
- Positioning vs standards (per the fleet research report
  `~/fleet-handoff/reports/grok-l3-crdt-edge-attestation.md` §2): no prior
  art was found for re-verifiable cross-device *compute* certificates; the
  envelope therefore does not reinvent attestation plumbing — it is plain
  in-toto Statement v1 + DSSE (adjacent: SLSA / reproducible-builds /
  C2PA / Sigstore-Rekor), and the novelty it carries is the *claim-classed,
  verdict-re-deriving predicate*, not signatures.

## Test pattern origin (borrowed, cited)

From `~/fleet-handoff/reports/grok-l1-quant-ecosystem.md` §5
("determinism-cert — BUILD the certificate, BORROW the tests"):

- vLLM's M-vs-1 `torch.equal` batch-invariance test:
  https://github.com/vllm-project/vllm/blob/a9dcfae9/tests/v1/determinism/test_cutlass_batch_invariance.py
  and merged CUTLASS NVFP4 batch-invariant path
  https://github.com/vllm-project/vllm/pull/39912 ;
  docs: https://docs.vllm.ai/en/stable/features/batch_invariance/
- FlashInfer's bitwise batch-invariance claim (BF16/FP8/MXFP8/NVFP4/MXFP4
  on Blackwell/Rubin — note: SM100/103/107, **not** Thor; the fleet's
  sm_110a results are unique published data for Thor):
  https://flashinfer.ai/2026-11-17/rl-ready-kernels.html

The certificates this crate issues record hardware (arch/driver/cuBLASLt
version), algorithm (gemm config), batch sizes and bit identity exactly as
that section prescribes.

## Real measurement provenance (tests/data fixtures)

All from `~/fleet-handoff/reports/groundbreaking-experiments.md` and the
`SuperInstance/thor-metal` repository (Jetson Thor, Blackwell sm_110a,
CUDA 13.5, driver 595.113):

- `body-ulp-k0-nvfp4-m8.json` — report §3, thor-metal commit `deca73b`
  (`ulp-certificate/certificate.json`: FP8/NVFP4 bit-identical across batch
  M ∈ {1,128,512,2048}, memory placement, reruns; reproducibility_ulp_k=0;
  cuBLASLt 131100). Certifiable bytes: `cross-hardware-witness/dump/D_gpu.f16`
  (sha256 5a0fa4040a4f96b4… — re-hashed on this build host, matches
  xhw-tape seq 0 and the UNO Q board's independent hash of the received
  dump). Per-M sweep buffers were not archived with digests; the fixture
  certifies the archived k=0 record pair and cites the sweep counts in
  provenance.
- `body-thermal-bitwise.json` — report §9, thor-metal commit `54f8888`
  (`thermal-determinism/baseline.sha256` + sweep CSV rows): 0 bit flips /
  299,892,736 comparisons / 1,144 runs, Tj 45.062→73.25 °C, single output
  sha256 `ac19e812b6b035542e87c98920a0519c…`.
- `body-gpu-vs-exact-bitwise-FAIL.json` — counterexample certificate
  (verdict FAIL, DC100): the fleet's headline non-determinism results are
  FP32 `cublasSgemm` NOT batch-invariant (report §3: 0/6 prefix pairs
  bit-identical, maxdiff 5.4836e-06) — those runs archived counts but no
  per-run digests, so the fixture certifies the archived real bit-divergent
  pair instead: NVFP4 GPU output vs exact CPU FP16 recomputation
  (1/4096 mismatch, commit `b6585b0`, `result_thor_cpu.json`). A valid
  certificate of a divergence — the format's key feature.
- `body-xhw-cross-device-PASS.json` / `body-xhw-conflict.json` — report §9
  cross-hardware witness, thor-metal commit `b6585b0`, tape
  `~/fleet-handoff/data/unoq-witness/tape/xhw-tape.jsonl` seq 1/2: Thor CPU
  ≡ UNO Q board exact FP16, sha256 `296de0d00a2a55dc05d673c07d312da0…`
  (bit-identical, digests equal). The conflict fixture is the same
  devices with a deliberately wrong digest on one record — merge must
  refuse with E700 (exit 1).

## Copied code (attribution)

- `src/sha256.rs` — copied verbatim from fleet sibling `fleet-evidence`
  (`src/sha256.rs`), itself copied verbatim from `gguf-mmap` (MIT, same
  fleet); attribution header travels with it.
- `src/tape.rs` — copied from `fleet-evidence` (`src/tape.rs`, MIT) with
  this attribution; doctest fenced `ignore`. Re-synced at 0.1.1 to
  `fleet-evidence` **0.1.1**'s canonical module: the tape line shape
  `{seq,ts,measurement,prev_hash,sha256}` is the fleet witness-tape format
  — `sha256` over the canonical (sorted-key, compact, Python-`ensure_ascii`)
  JSON of `{seq, ts, measurement, prev_hash}`, 0-based `seq`, genesis
  `prev_hash` = 64 `0` chars. The 0.1.0 copy carried fleet-evidence 0.1.0's
  pre-fix newline-joined chain input (`"{seq}\n{ts}\n{measurement}\n{prev_hash}"`),
  which `verify_tape.py` rejects — see CHANGELOG 0.1.1.
- `src/json.rs` parser — adapted from fleet sibling `fleet-cert`
  (`src/schema.rs`, MIT, zero-dep); canonical emitter and `check_exact`
  written here to match the Python `_envelope.canonical_json` /
  `check_no_floats` byte-for-byte.
- `src/sha512.rs` and `src/ed25519.rs` — written for 0.2.0 from FIPS 180-4
  and RFC 8032. RFC 8032 §7.1 vectors are embedded as test data.
- f32/f64 abs decode composes published dyadic-exact 0.1.0
  (`format::from_f32_bits` / `format::from_f64_bits`).

## Relationship to the PyPI sibling — documented decisions

1. Same name across registries (crates.io `determinism-cert` 0.1.0, PyPI
   `determinism-cert`), same repository, one format; Rust crate lives at
   `rust/` in this repo. Version numbers are independent per ecosystem.
2. This crate does NOT add a parallel schema (`determinism-cert/v1` was
   dropped in favour of the sibling's existing format).
3. Unsigned issuance remains the default in 0.2.0 (see README). The format
   itself defines how to add DSSE signatures without a schema change. The
   optional `sig` feature vendors Ed25519 verification of those signatures.
4. GPU arch, cuBLASLt/CUDA versions, algorithm and batch sizes are carried
   in `artefact.name` + `device.platform` + `provenance` — the vLLM/
   FlashInfer-derived recording discipline from the L1 report — because the
   locked envelope has no dedicated hardware block (additive extension
   proposed for determinism-cert/3).
