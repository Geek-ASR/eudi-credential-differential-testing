"""Adapter contract.

Every credential library under test is wrapped behind this single interface, so
the orchestrator is agnostic to language and transport. In this repo the Python
library runs in-process; other-language libraries will be wrapped as subprocess
or Docker adapters that speak the same JSON protocol (see research-design.md §6.1).

An adapter's ONLY job is: given a presentation + verify params, decide
accept / reject / error, and return evidence. It must never raise; unexpected
exceptions are caught and reported as Decision.ERROR (a robustness finding).
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from harness.model import TestCase, AdapterResult, Decision


class Adapter(ABC):
    #: human-readable identity incl. pinned version, e.g. "sd-jwt-python@0.10.4"
    name: str = "abstract"
    #: which format this adapter verifies
    fmt: str = ""
    #: Why a given operator is not rejected by this library, when that reason is
    #: structural rather than a failed check. Maps operator name -> one of:
    #:   "no-mechanism" : the API exposes no way to perform this check at all
    #:   "default-off"  : a mechanism exists but is not enabled in the default config
    #: Anything unannotated that is wrongly accepted counts as a genuine MISSED-CHECK.
    #: Every entry must be evidence-backed (source read or behaviour verified), never
    #: assumed — see lab-notebook methodology rules.
    mechanism_gaps: dict[str, str] = {}
    #: Operators whose *configuration* cannot be expressed in this library's API at all
    #: (e.g. @auth0/mdl cannot verify without trust anchors, so an "anchor-less default"
    #: case is unrepresentable). Such (case, adapter) pairs are skipped entirely rather
    #: than scored — neither a pass nor a fail — to avoid inventing a result.
    skip_operators: frozenset[str] = frozenset()

    @abstractmethod
    def _verify(self, case: TestCase) -> AdapterResult:
        """Do the real work; may raise — the public verify() wraps it."""
        raise NotImplementedError

    def verify(self, case: TestCase) -> AdapterResult:
        try:
            return self._verify(case)
        except Exception as e:  # noqa: BLE001 - deliberate: crashes are data, not failures
            return AdapterResult(
                case_id=case.id,
                adapter=self.name,
                decision=Decision.ERROR,
                reason=f"{type(e).__name__}: {e}",
            )
