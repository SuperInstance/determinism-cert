"""CLI-level tests for the determinism-cert console script."""
import json
import os
import subprocess
import sys
from pathlib import Path

from determinism_cert import fixture_path

SRC = str(Path(__file__).resolve().parent.parent / "src")


def _run(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, "-m", "determinism_cert", *args],
                          capture_output=True, text=True, env=env)


def test_verify_fixture_reports_pass(capsys):
    from determinism_cert.__main__ import main
    rc = main(["verify", str(fixture_path("integer-lattice.cert.json"))])
    assert rc == 0
    out = capsys.readouterr().out
    assert "derived_verdict=PASS" in out


def test_verify_in_toto_statement_roundtrip(capsys, tmp_path):
    from determinism_cert import load_json, to_intoto_statement
    from determinism_cert.__main__ import main
    cert = load_json(fixture_path("integer-lattice.cert.json"))
    stmt = tmp_path / "statement.json"
    stmt.write_text(json.dumps(to_intoto_statement(cert)), encoding="utf-8")
    rc = main(["verify", str(stmt)])
    assert rc == 0
    assert "derived_verdict=PASS" in capsys.readouterr().out


def test_issue_prints_certificate(capsys):
    from determinism_cert.__main__ import main
    rc = main(["issue", str(fixture_path("integer-lattice.measurement.json"))])
    assert rc == 0
    cert = json.loads(capsys.readouterr().out)
    assert cert["verdict"] == "PASS"
    assert cert["kind"] == "certificate"


def test_intoto_prints_statement(capsys):
    from determinism_cert.__main__ import main
    rc = main(["intoto", str(fixture_path("integer-lattice.cert.json"))])
    assert rc == 0
    stmt = json.loads(capsys.readouterr().out)
    assert stmt["_type"] == "https://in-toto.io/Statement/v1"
    assert stmt["predicateType"] == "https://superinstance.dev/attestation/determinism/v1"


def test_usage_error_exit_code():
    assert _run().returncode == 2
    assert _run("bogus", "x").returncode == 2