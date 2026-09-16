#!/usr/bin/env python3
"""Verify that conclusions are stable across independent runs.

The corpus is *regenerated* on every run: fresh EC keys, fresh salts, fresh
certificates. So the credential bytes differ run to run and the artifact is NOT
byte-reproducible. What must hold — and what every claim in the paper rests on — is that
the accept/reject decisions are identical anyway.

This script runs the suite twice and compares the (case, adapter) -> decision mapping.
Exit code 0 means stable. Run it with `make verify-stability`.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = ROOT / ".venv" / "bin" / "python"
RESULTS = ROOT / "results" / "results.json"
CASES = ROOT / "results" / "cases.json"


def one_run() -> tuple[dict, dict]:
    subprocess.run([str(PY), str(ROOT / "run_demo.py")], cwd=ROOT,
                   capture_output=True, text=True, check=True)
    results = json.loads(RESULTS.read_text())
    cases = json.loads(CASES.read_text())
    decisions = {(r["case_id"], r["adapter"]): r["decision"] for r in results}
    presentations = {c["id"]: c["presentation"] for c in cases}
    return decisions, presentations


def main() -> int:
    d1, p1 = one_run()
    d2, p2 = one_run()

    if set(d1) != set(d2):
        missing = set(d1) ^ set(d2)
        print(f"FAIL: the two runs produced different (case, adapter) pairs: {len(missing)}")
        for k in list(missing)[:10]:
            print("   ", k)
        return 1

    differing = {k: (d1[k], d2[k]) for k in d1 if d1[k] != d2[k]}
    identical_bytes = sum(1 for k in p1 if p1.get(k) == p2.get(k))

    print(f"(case, adapter) pairs compared : {len(d1)}")
    print(f"decisions differing            : {len(differing)}")
    print(f"presentations byte-identical   : {identical_bytes}/{len(p1)} "
          f"(0 is expected — the corpus is regenerated each run)")

    if differing:
        print("\nFAIL: conclusions are NOT stable across runs:")
        for k, v in list(differing.items())[:10]:
            print(f"   {k}: {v[0]} -> {v[1]}")
        return 1

    print("\nPASS: identical decisions on both runs; conclusions are reproducible "
          "even though the credential bytes are not.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
