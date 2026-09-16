#!/usr/bin/env python3
"""Verify that conclusions are stable across independent runs.

The corpus is *regenerated* on every run: fresh EC keys, fresh salts, fresh
certificates. So the credential bytes differ run to run and the artifact is NOT
byte-reproducible. What must hold — and what every claim in the paper rests on — is that
the conclusions are identical anyway.

Two things are compared, because one of them is not enough:

  1. **Decisions** — the (case, adapter) -> accept/reject/error mapping.
  2. **Classifications** — the (case, adapter) -> CLAIM-FORGERY / MISSED-CHECK /
     DEFAULT-OFF / NO-MECHANISM / ok-* label that the paper actually reports.

Comparing decisions alone is insufficient, and we learned that the hard way. A mutation
operator that selects its target by list position, while the case's content oracle names a
specific claim, can yield a perfectly stable *decision* and an unstable *severity label*:
`forge_data_element` mutated `items[0]`, issuance does not preserve element order, and the
label oscillated between CLAIM-FORGERY and MISSED-CHECK while this script still reported
0 differing of 118. The defect was invisible because every other mdoc library rejects that
input and so returns no payload to assert on. Decision-stability does not imply
classification-stability, so both are now checked.

Adapters come from `run_demo.build_adapters()` rather than being re-listed here, so the
classification uses exactly the same `mechanism_gaps` as the report and cannot drift.

Exit code 0 means stable. Run it with `make verify-stability`.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

PY = ROOT / ".venv" / "bin" / "python"
RESULTS = ROOT / "results" / "results.json"
CASES = ROOT / "results" / "cases.json"

from harness.analysis import classify  # noqa: E402
from harness.model import AdapterResult, Decision, Expectation, TestCase  # noqa: E402
from run_demo import build_adapters  # noqa: E402


def _gaps_by_adapter() -> dict[str, dict[str, str]]:
    """Same mapping render_report() builds, from the same adapter roster."""
    return {a.name: dict(getattr(a, "mechanism_gaps", {}) or {})
            for a in build_adapters()}


def _rehydrate(case_json: dict, result_json: dict) -> tuple[TestCase, AdapterResult]:
    """Rebuild the minimum objects classify() needs from the persisted artifacts."""
    case = TestCase(
        id=case_json["id"],
        fmt=case_json["fmt"],
        rule_family=case_json["rule_family"],
        operator=case_json["operator"],
        presentation="",                      # not needed for classification
        verify_params={},
        expected=Expectation(case_json["expected"]),
        spec_ref=case_json.get("spec_ref", ""),
        rationale=case_json.get("rationale", ""),
        security_assert=case_json.get("security_assert"),
    )
    res = AdapterResult(
        case_id=result_json["case_id"],
        adapter=result_json["adapter"],
        decision=Decision(result_json["decision"]),
        reason=result_json.get("reason", ""),
        payload=result_json.get("payload"),
    )
    return case, res


def one_run() -> tuple[dict, dict, dict]:
    subprocess.run([str(PY), str(ROOT / "run_demo.py")], cwd=ROOT,
                   capture_output=True, text=True, check=True)
    results = json.loads(RESULTS.read_text())
    cases = {c["id"]: c for c in json.loads(CASES.read_text())}
    gaps = _gaps_by_adapter()

    decisions: dict[tuple[str, str], str] = {}
    classifications: dict[tuple[str, str], str] = {}
    for r in results:
        key = (r["case_id"], r["adapter"])
        decisions[key] = r["decision"]
        case, res = _rehydrate(cases[r["case_id"]], r)
        classifications[key] = classify(case, res, gaps.get(r["adapter"], {}))

    presentations = {cid: c["presentation"] for cid, c in cases.items()}
    return decisions, classifications, presentations


def main() -> int:
    d1, c1, p1 = one_run()
    d2, c2, p2 = one_run()

    if set(d1) != set(d2):
        missing = set(d1) ^ set(d2)
        print(f"FAIL: the two runs produced different (case, adapter) pairs: {len(missing)}")
        for k in list(missing)[:10]:
            print("   ", k)
        return 1

    differing_d = {k: (d1[k], d2[k]) for k in d1 if d1[k] != d2[k]}
    differing_c = {k: (c1[k], c2[k]) for k in c1 if c1[k] != c2[k]}
    identical_bytes = sum(1 for k in p1 if p1.get(k) == p2.get(k))

    print(f"(case, adapter) pairs compared : {len(d1)}")
    print(f"decisions differing            : {len(differing_d)}")
    print(f"classifications differing      : {len(differing_c)}")
    print(f"presentations byte-identical   : {identical_bytes}/{len(p1)} "
          f"(0 is expected — the corpus is regenerated each run)")

    if differing_d or differing_c:
        if differing_d:
            print("\nFAIL: decisions are NOT stable across runs:")
            for k, v in list(differing_d.items())[:10]:
                print(f"   {k}: {v[0]} -> {v[1]}")
        if differing_c:
            print("\nFAIL: severity classifications are NOT stable across runs:")
            print("      (a stable decision with an unstable label usually means a")
            print("       mutation operator targets by position while its content")
            print("       oracle names a specific claim — see module docstring)")
            for k, v in list(differing_c.items())[:10]:
                print(f"   {k}: {v[0]} -> {v[1]}")
        return 1

    print("\nPASS: identical decisions AND identical severity classifications on both "
          "runs; conclusions are reproducible even though the credential bytes are not.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
