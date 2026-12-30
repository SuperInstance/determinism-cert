"""determinism-cert: claim-classed cross-device consistency certificates.

A certificate is also an in-toto predicate: see ``to_intoto_statement``.
The predicate type is ``https://superinstance.dev/attestation/determinism/v1``.
"""
from .core import (
    PREDICATE_TYPE, STATEMENT_TYPE, Result, Check,
    canonical, integrity_of, values_digest, observed_divergence,
    derive_verdict, issue, verify_certificate,
    to_intoto_statement, verify_intoto_statement, load_json,
    fixture_path, fixture_names, fixtures_dir,
)
__version__ = "0.1.0"
__all__ = ["PREDICATE_TYPE","STATEMENT_TYPE","Result","Check","canonical",
 "integrity_of","values_digest","observed_divergence","derive_verdict",
 "issue","verify_certificate","to_intoto_statement","verify_intoto_statement",
 "load_json","fixture_path","fixture_names","fixtures_dir","__version__"]
