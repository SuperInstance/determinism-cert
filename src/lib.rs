//! # determinism-cert (Rust)
//!
//! Zero-dependency Rust issuer/verifier for the fleet's
//! **cert-envelope v2** determinism certificates: an in-toto Statement v1
//! (`https://in-toto.io/Statement/v1`) with predicate type
//! `https://github.com/SuperInstance/determinism-cert/predicate/v2` and
//! schema `determinism-cert/2), carried in a DSSE envelope, byte-compatible
//! with the Python sibling package `determinism-cert` (PyPI).
//!
//! Claim classes: `bitwise` (bit-identical across records), `ulp` and
//! `abs` (bounded agreement with the observed divergence recorded). The
//! verifier **re-derives** every verdict from the per-device values embedded
//! in the certificate — the stored verdict is checked, never trusted.
//!
//! ## 0.1.0 scope notes (vs. the Python sibling)
//! * No Ed25519 (zero deps): envelopes issue unsigned (`signatures: []`,
//!   which the format explicitly allows). A certificate carrying signatures
//!   verifies its *content* but reports authenticity `untrusted` — use the
//!   Python sibling or DSSE tooling to authenticate. `--require-signature`
//!   exits 3 on such a result, matching the Python CLI.
//! * `abs` claims are re-derived exactly for `f16` and integer dtypes;
//!   `f32`/`f64` abs re-derivation returns error `E070` (documented gap;
//!   use the Python sibling for those).
//!
//! ```text
//! dcert issue BODY.json -o CERT.json [--tape PATH]
//! dcert verify CERT.json [...]
//! dcert merge A.json B.json -o OUT.json
//! dcert explain CERT.json
//! ```
pub mod base64;
pub mod cert;
pub mod envelope;
pub mod exact;
pub mod json;
pub mod sha256;
pub mod tape;
