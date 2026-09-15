"""Orchestrator: run every TestCase through every Adapter, collect results."""
from __future__ import annotations

from harness.model import TestCase, AdapterResult
from harness.adapters.base import Adapter


def run(cases: list[TestCase], adapters: list[Adapter]) -> list[AdapterResult]:
    results: list[AdapterResult] = []
    for case in cases:
        for adapter in adapters:
            if adapter.fmt and adapter.fmt != case.fmt:
                continue
            # Configurations the library's API cannot express are skipped, not scored.
            if case.operator in getattr(adapter, "skip_operators", frozenset()):
                continue
            results.append(adapter.verify(case))
    return results
