"""Metrics and reporting for the differential-testing results.

Outcome taxonomy (ordered by severity). The key distinction, added after noticing that a
raw pass/fail score is misleading, is *why* a library failed to reject something:

  CLAIM-FORGERY : should-reject, accepted, AND attacker-controlled content entered the
                  verified payload. Realized impact -> reported regardless of cause.
  MISSED-CHECK  : should-reject, accepted, and the library could have checked it.
                  A genuine defect.
  DEFAULT-OFF   : a mechanism exists but is not enabled in the default configuration
                  (e.g. pymdoccbor's trusted_root_certs) -> an insecure default.
  NO-MECHANISM  : the API exposes no way to perform the check at all
                  (e.g. @meeco/sd-jwt has no expected-aud/nonce parameters).
  error-on-*    : crashed instead of deciding cleanly -> robustness finding.
  over-strict   : should-accept but rejected -> interoperability bug.

Two strictness figures are reported, because one number cannot be fair across APIs:
  * default-config strictness = rejected / all MUST-REJECT  (what a user gets out of the box)
  * mechanism-adjusted        = rejected / (MUST-REJECT - NO-MECHANISM)
                                (excludes checks the API cannot express)
"""
from __future__ import annotations

from collections import defaultdict

from harness.model import (TestCase, AdapterResult, Expectation, Decision,
                           assertion_violated)

FLAGGED = ("CLAIM-FORGERY", "MISSED-CHECK", "DEFAULT-OFF", "NO-MECHANISM",
           "error-on-reject", "over-strict", "error-on-valid")


def index_cases(cases: list[TestCase]) -> dict[str, TestCase]:
    return {c.id: c for c in cases}


def classify(case: TestCase, r: AdapterResult,
             gaps: dict[str, str] | None = None) -> str:
    gaps = gaps or {}
    exp, dec = case.expected, r.decision

    if exp == Expectation.ACCEPT:
        return "ok-accept" if dec == Decision.ACCEPT else (
            "over-strict" if dec == Decision.REJECT else "error-on-valid")

    if exp == Expectation.REJECT:
        if dec == Decision.REJECT:
            return "ok-reject"
        if dec == Decision.ACCEPT:
            # Realized impact outranks the explanation for why the check was absent.
            if assertion_violated(r.payload, case.security_assert):
                return "CLAIM-FORGERY"
            gap = gaps.get(case.operator)
            if gap == "no-mechanism":
                return "NO-MECHANISM"
            if gap == "default-off":
                return "DEFAULT-OFF"
            return "MISSED-CHECK"
        return "error-on-reject"

    # AMBIGUOUS cases are never scored as defects, but the decision must stay visible:
    # the entire purpose of such a case is to reveal what each implementation chose when
    # the spec does not mandate an answer. A bare "ambiguous" label would hide exactly
    # the information the case exists to surface.
    return f"ambig-{dec.value}"


def strictness(by_id: dict[str, TestCase], results: list[AdapterResult],
               gaps: dict[str, str]) -> tuple[int, int, int, int]:
    """(correctly_rejected, total_must_reject, n_no_mechanism, n_default_off)."""
    total = correct = no_mech = default_off = 0
    for r in results:
        c = by_id[r.case_id]
        if c.expected != Expectation.REJECT:
            continue
        total += 1
        cls = classify(c, r, gaps)
        if cls == "ok-reject":
            correct += 1
        elif cls == "NO-MECHANISM":
            no_mech += 1
        elif cls == "DEFAULT-OFF":
            default_off += 1
    return correct, total, no_mech, default_off


def render_report(cases: list[TestCase], results: list[AdapterResult],
                  adapters=None) -> str:
    by_id = index_cases(cases)
    gaps_by_adapter: dict[str, dict[str, str]] = {
        a.name: dict(getattr(a, "mechanism_gaps", {}) or {}) for a in (adapters or [])
    }

    by_adapter: dict[str, list[AdapterResult]] = defaultdict(list)
    for r in results:
        by_adapter[r.adapter].append(r)

    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("DIFFERENTIAL RESULTS  (per case x adapter)")
    lines.append("=" * 78)
    header = f"{'case':34} {'expect':7} " + " ".join(
        f"{a.split('@')[0][:16]:16}" for a in by_adapter)
    lines.append(header)
    lines.append("-" * len(header))
    for c in cases:
        row = f"{c.id:34} {c.expected.value:7} "
        for a in by_adapter:
            r = next((x for x in by_adapter[a] if x.case_id == c.id), None)
            row += f"{(classify(c, r, gaps_by_adapter.get(a)) if r else '-'):16} "
        lines.append(row.rstrip())

    # RQ1: cross-implementation disagreements (decision-level, per format)
    adapter_names = list(by_adapter)
    if len(adapter_names) > 1:
        disagreements = []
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
        lines.append(f"CROSS-IMPLEMENTATION DISAGREEMENTS (RQ1): "
                     f"{len(disagreements)} / {len(cases)} cases")
        lines.append("=" * 78)
        for cid, decs in disagreements:
            lines.append(f"  {cid}")
            for a, d in decs.items():
                lines.append(f"       {a:30} -> {d}")

    # Payload divergence: several verifiers ACCEPT the same credential but derive
    # different claim values from it. Decision-level agreement can hide this, yet two
    # relying parties disagreeing about what a signed credential says is a security
    # problem in its own right (e.g. duplicate JSON keys inside a disclosure).
    if len(adapter_names) > 1:
        divergent = []
        for c in cases:
            accepted = []
            for a in adapter_names:
                r = next((x for x in by_adapter[a]
                          if x.case_id == c.id and x.decision == Decision.ACCEPT), None)
                if r and isinstance(r.payload, dict):
                    accepted.append((a, r.payload))
            if len(accepted) < 2:
                continue
            keys = set().union(*(set(p) for _a, p in accepted))
            diffs = {}
            for k in keys:
                vals = {a: p[k] for a, p in accepted if k in p}
                if len({repr(v) for v in vals.values()}) > 1:
                    diffs[k] = vals
            if diffs:
                divergent.append((c.id, diffs))
        if divergent:
            lines.append("")
            lines.append("=" * 78)
            lines.append(f"PAYLOAD DIVERGENCE (same credential, different claims): "
                         f"{len(divergent)}")
            lines.append("=" * 78)
            for cid, diffs in divergent:
                lines.append(f"  {cid}")
                for k, vals in diffs.items():
                    lines.append(f"       claim '{k}':")
                    for a, v in vals.items():
                        lines.append(f"           {a:30} -> {v!r}")

    lines.append("")
    lines.append("=" * 78)
    lines.append("VALIDATION-STRICTNESS  (default config | mechanism-adjusted)")
    lines.append("=" * 78)
    for a, rs in by_adapter.items():
        correct, total, no_mech, off = strictness(by_id, rs, gaps_by_adapter.get(a, {}))
        enforceable = total - no_mech
        d_pct = (100.0 * correct / total) if total else float("nan")
        m_pct = (100.0 * correct / enforceable) if enforceable else float("nan")
        lines.append(f"  {a:30} {correct}/{total} ({d_pct:.0f}%) | "
                     f"{correct}/{enforceable} ({m_pct:.0f}%)"
                     f"   [no-mechanism: {no_mech}, default-off: {off}]")

    findings = []
    for r in results:
        c = by_id[r.case_id]
        cls = classify(c, r, gaps_by_adapter.get(r.adapter))
        if cls in FLAGGED:
            findings.append((cls, r.adapter, c.id, c.rule_family, r.reason[:70]))
    lines.append("")
    lines.append("=" * 78)
    lines.append(f"FLAGGED OUTCOMES: {len(findings)}")
    lines.append("=" * 78)
    order = {k: i for i, k in enumerate(FLAGGED)}
    for cls, adapter, cid, fam, reason in sorted(findings, key=lambda f: (order[f[0]], f[1])):
        lines.append(f"  [{cls:14}] {adapter:30} {cid:32} ({fam})")
    return "\n".join(lines)
