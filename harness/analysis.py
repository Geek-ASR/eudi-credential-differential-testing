"""Metrics and reporting for the differential-testing results.

Key definitions (see research-design.md §6.3):
  * silent-accept : expected REJECT but adapter ACCEPTed  -> SECURITY finding
  * missed-reject : expected REJECT but adapter ERRORed    -> robustness finding
  * over-strict   : expected ACCEPT but adapter REJECTed   -> interoperability bug
  * validation-strictness score = correctly-rejected / total MUST-REJECT
"""
from __future__ import annotations

from collections import defaultdict

from harness.model import (TestCase, AdapterResult, Expectation, Decision,
                           assertion_violated)


def index_cases(cases: list[TestCase]) -> dict[str, TestCase]:
    return {c.id: c for c in cases}


def classify(case: TestCase, r: AdapterResult) -> str:
    """Outcome classes, ordered by severity.

      CLAIM-FORGERY  : should-reject, accepted, AND attacker content entered the
                       verified payload -> CRITICAL security finding.
      LENIENT-ACCEPT : should-reject, accepted, but attacker content did NOT enter
                       the payload (bad disclosure silently dropped) -> spec
                       deviation, medium severity.
      error-on-reject: crashed instead of cleanly rejecting -> robustness finding.
      over-strict / error-on-valid : should-accept but rejected/crashed -> interop bug.
    """
    exp, dec = case.expected, r.decision
    if exp == Expectation.ACCEPT:
        return "ok-accept" if dec == Decision.ACCEPT else (
            "over-strict" if dec == Decision.REJECT else "error-on-valid")
    if exp == Expectation.REJECT:
        if dec == Decision.REJECT:
            return "ok-reject"
        if dec == Decision.ACCEPT:
            if assertion_violated(r.payload, case.security_assert):
                return "CLAIM-FORGERY"
            return "LENIENT-ACCEPT"
        return "error-on-reject"
    return "ambiguous"


def strictness_score(cases_by_id, results_for_adapter) -> tuple[int, int]:
    """Return (correctly_rejected, total_must_reject) for one adapter."""
    total = correct = 0
    for r in results_for_adapter:
        c = cases_by_id[r.case_id]
        if c.expected == Expectation.REJECT:
            total += 1
            if r.decision == Decision.REJECT:
                correct += 1
    return correct, total


def render_report(cases: list[TestCase], results: list[AdapterResult]) -> str:
    by_id = index_cases(cases)
    by_adapter: dict[str, list[AdapterResult]] = defaultdict(list)
    for r in results:
        by_adapter[r.adapter].append(r)

    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("DIFFERENTIAL RESULTS  (per case x adapter)")
    lines.append("=" * 78)
    header = f"{'case':32} {'expected':9} " + " ".join(
        f"{a.split('@')[0][:18]:18}" for a in by_adapter)
    lines.append(header)
    lines.append("-" * len(header))
    for c in cases:
        row = f"{c.id:32} {c.expected.value:9} "
        for a in by_adapter:
            r = next((x for x in by_adapter[a] if x.case_id == c.id), None)
            cls = classify(c, r) if r else "-"
            row += f"{cls:18} "
        lines.append(row.rstrip())

    # cross-implementation disagreements (RQ1): cases where adapters differ
    adapter_names = list(by_adapter)
    disagreements = []
    if len(adapter_names) > 1:
        for c in cases:
            decs = {}
            for a in adapter_names:
                r = next((x for x in by_adapter[a] if x.case_id == c.id), None)
                if r:
                    decs[a] = r.decision.value
            if len(set(decs.values())) > 1:
                disagreements.append((c.id, decs))
        lines.append("")
        lines.append("=" * 78)
        lines.append(f"CROSS-IMPLEMENTATION DISAGREEMENTS (RQ1): {len(disagreements)}"
                     f" / {len(cases)} cases")
        lines.append("=" * 78)
        for cid, decs in disagreements:
            lines.append(f"  {cid}")
            for a, d in decs.items():
                lines.append(f"       {a:30} -> {d}")

    lines.append("")
    lines.append("=" * 78)
    lines.append("VALIDATION-STRICTNESS SCORE  (correctly rejected / MUST-REJECT)")
    lines.append("=" * 78)
    for a, rs in by_adapter.items():
        correct, total = strictness_score(by_id, rs)
        pct = (100.0 * correct / total) if total else float("nan")
        lines.append(f"  {a:28}  {correct}/{total}  ({pct:.0f}%)")

    # security findings summary
    flagged = ("CLAIM-FORGERY", "LENIENT-ACCEPT", "error-on-reject",
               "over-strict", "error-on-valid")
    findings = []
    for r in results:
        c = by_id[r.case_id]
        cls = classify(c, r)
        if cls in flagged:
            findings.append((cls, r.adapter, c.id, c.rule_family, r.reason[:70]))
    lines.append("")
    lines.append("=" * 78)
    lines.append(f"FLAGGED OUTCOMES: {len(findings)}")
    lines.append("=" * 78)
    for cls, adapter, cid, fam, reason in sorted(findings):
        lines.append(f"  [{cls:14}] {adapter:24} {cid:30} ({fam})")
        if reason:
            lines.append(f"       evidence: {reason}")
    return "\n".join(lines)
