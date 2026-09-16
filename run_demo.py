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
from harness.corpus.mdoc_baseline import make_mdoc_baseline
from harness.corpus.mdoc_mutations import build_mdoc_corpus
from harness.corpus.mdoc_devresp import build_devresp_corpus
from harness.adapters.sdjwt_python_adapter import SDJWTPythonAdapter
from harness.adapters.sdjwt_node_adapter import SDJWTNodeAdapter
from harness.adapters.sdjwt_meeco_adapter import SDJWTMeecoAdapter
from harness.adapters.mdoc_pymdoccbor_adapter import MdocPyMdocCborAdapter
from harness.adapters.mdoc_auth0_adapter import MdocAuth0Adapter
from harness.adapters.mdoc_owf_adapter import MdocOwfAdapter
from harness.adapters.mdoc_isomdl_adapter import MdocIsomdlAdapter
from harness.runner import run
from harness.analysis import render_report

RESULTS_DIR = pathlib.Path("results")


def build_adapters() -> list:
    """The adapter roster, in one place.

    `tools/check_stability.py` imports this so the stability check classifies results with
    exactly the same adapters — and therefore the same `mechanism_gaps` — as the report.
    Duplicating the list there would let the two drift silently.
    """
    return [SDJWTPythonAdapter(), SDJWTNodeAdapter(), SDJWTMeecoAdapter(),
            MdocPyMdocCborAdapter(), MdocAuth0Adapter(), MdocOwfAdapter(),
            MdocIsomdlAdapter()]


def main() -> None:
    kb = make_baseline()
    nokb = make_baseline_no_kb()
    cases = build_corpus(kb, nokb) + build_advanced_corpus()
    mdoc_baseline = make_mdoc_baseline()
    cases += build_mdoc_corpus(mdoc_baseline)
    cases += build_devresp_corpus(mdoc_baseline)

    # The runner dispatches each case only to adapters matching its format.
    adapters = build_adapters()

    results = run(cases, adapters)

    print(render_report(cases, results, adapters))

    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "cases.json").write_text(
        json.dumps([c.to_json() for c in cases], indent=2))
    (RESULTS_DIR / "results.json").write_text(
        json.dumps([r.to_json() for r in results], indent=2))
    print(f"\n[written] {RESULTS_DIR}/cases.json and results.json")


if __name__ == "__main__":
    main()
