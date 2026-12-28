"""CLI: determinism-cert verify CERT... | issue RECORD | intoto CERT"""
import json, sys
from .core import issue, load_json, to_intoto_statement, verify_certificate, verify_intoto_statement
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) < 2: print(__doc__); return 2
    cmd, paths = argv[0], argv[1:]
    if cmd == "issue":
        print(json.dumps(issue(load_json(paths[0])), indent=2, sort_keys=True)); return 0
    if cmd == "intoto":
        print(json.dumps(to_intoto_statement(load_json(paths[0])), indent=2, sort_keys=True)); return 0
    if cmd == "verify":
        bad = 0
        for p in paths:
            data = load_json(p)
            r = verify_intoto_statement(data) if data.get("predicateType") else verify_certificate(data)
            print(f"{p}: {'OK' if r.ok else 'INVALID'} derived_verdict={r.derived_verdict}")
            for c in r.checks: print(f"  [{'x' if c.passed else ' '}] {c.name} {c.detail}")
            for e in r.errors: print(f"  ERROR: {e}")
            bad += 0 if r.ok else 1
        return 1 if bad else 0
    print(__doc__); return 2
if __name__ == "__main__": raise SystemExit(main())
