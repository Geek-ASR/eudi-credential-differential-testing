"""Core data model for the EUDI credential-format differential-testing harness.

A TestCase is a single (possibly mutated) credential presentation together with
its ground-truth label (the oracle) and the parameters a verifier needs. Every
adapter turns a TestCase into an AdapterResult. Divergence across adapters, and
divergence between an adapter and the oracle, are the study's raw signal.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional


class Expectation(str, Enum):
    """Ground-truth label for a test case, derived from the specs (the oracle)."""
    ACCEPT = "accept"        # a valid presentation a conformant verifier MUST accept
    REJECT = "reject"        # a spec violation a conformant verifier MUST reject
    AMBIGUOUS = "ambiguous"  # the spec is unclear; reported separately, never scored as a bug


class Decision(str, Enum):
    """What an adapter actually did with a test case."""
    ACCEPT = "accept"        # verifier returned a validated payload
    REJECT = "reject"        # verifier cleanly refused (validation error)
    ERROR = "error"          # verifier crashed / unhandled exception (robustness finding)


@dataclass
class TestCase:
    id: str
    fmt: str                 # "sd-jwt-vc" | "mdoc"
    rule_family: str         # e.g. "disclosure-digest", "key-binding", "issuer-signature"
    operator: str            # the mutation operator that produced this case
    presentation: str        # the compact wire form fed to the verifier
    verify_params: dict[str, Any]   # issuer_pub (JWK json), aud, nonce, ...
    expected: Expectation
    spec_ref: str            # citation anchoring the label (e.g. "RFC 9901 §7.3")
    rationale: str           # one line: why this label

    def to_json(self) -> dict:
        d = asdict(self)
        d["expected"] = self.expected.value
        return d


@dataclass
class AdapterResult:
    case_id: str
    adapter: str             # adapter name, e.g. "sd-jwt-python@0.10.4"
    decision: Decision
    reason: str = ""         # exception type / verifier message (evidence)
    raw: Optional[str] = None

    @property
    def is_silent_accept(self) -> bool:
        # meaningful only when paired with an expected label; see analysis.py
        return self.decision == Decision.ACCEPT

    def to_json(self) -> dict:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d
