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
    spec_ref: str            # citation anchoring the label (e.g. "RFC 9901 §4.1")
    rationale: str           # one line: why this label
    # Optional content oracle: lets us tell CLAIM-FORGERY (the attacker's value
    # actually enters the verified payload) apart from a LENIENT silent-drop
    # (bad disclosure ignored but not injected). Keys:
    #   forbidden_values: {claim: value}  -> violated if payload[claim] == value
    #   forbidden_claims: [name, ...]     -> violated if name in payload
    security_assert: Optional[dict[str, Any]] = None

    def to_json(self) -> dict:
        d = asdict(self)
        d["expected"] = self.expected.value
        return d


def assertion_violated(payload: Optional[dict], sa: Optional[dict]) -> bool:
    """True iff the accepted payload contains attacker-controlled content
    (i.e. a real forgery/injection, not a mere silent-drop)."""
    if not sa or payload is None:
        return False
    for claim, value in (sa.get("forbidden_values") or {}).items():
        if payload.get(claim) == value:
            return True
    for claim in (sa.get("forbidden_claims") or []):
        if claim in payload:
            return True
    return False


@dataclass
class AdapterResult:
    case_id: str
    adapter: str             # adapter name, e.g. "sd-jwt-python@0.10.4"
    decision: Decision
    reason: str = ""         # exception type / verifier message (evidence)
    payload: Optional[dict] = None   # verified claims returned on ACCEPT (content oracle)
    raw: Optional[str] = None

    def to_json(self) -> dict:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d
