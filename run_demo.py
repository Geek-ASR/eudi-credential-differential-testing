#!/usr/bin/env python3
"""End-to-end demo: generate the SD-JWT-VC adversarial corpus, run it through
every registered SD-JWT verifier adapter, and report differential results.

Usage:  ./.venv/bin/python run_demo.py
"""
from __future__ import annotations

import json
import pathlib

from harness.corpus.sdjwt_baseline import make_baseline, make_baseline_no_kb
from harness.corpus.sdjwt_mutations import build_corpus
from harness.corpus.sdjwt_advanced import build_advanced_corpus
from harness.adapters.sdjwt_python_adapter import SDJWTPythonAdapter
from harness.adapters.sdjwt_node_adapter import SDJWTNodeAdapter
from harness.runner import run
from harness.analysis import render_report

RESULTS_DIR = pathlib.Path("results")


def main() -> None:
    kb = make_baseline()
    nokb = make_baseline_no_kb()
    cases = build_corpus(kb, nokb) + build_advanced_corpus()

    adapters = [SDJWTPythonAdapter(), SDJWTNodeAdapter()]  # rust/java/go plug in here

    results = run(cases, adapters)

    print(render_report(cases, results))

    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "sdjwt_cases.json").write_text(
        json.dumps([c.to_json() for c in cases], indent=2))
    (RESULTS_DIR / "sdjwt_results.json").write_text(
        json.dumps([r.to_json() for r in results], indent=2))
    print(f"\n[written] {RESULTS_DIR}/sdjwt_cases.json and sdjwt_results.json")


if __name__ == "__main__":
    main()
