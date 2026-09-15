"""SD-JWT-VC adversarial mutation operators.

Each operator takes the valid Baseline and returns one or more TestCases whose
oracle label is (almost always) REJECT, anchored to a spec citation. Operators
manipulate the compact wire form the way a malicious holder/presenter would:

    <issuer-jwt>~<disclosure1>~...~<disclosureN>~<kb-jwt>

A disclosure is base64url(JSON([salt, claim_name, claim_value])). The single most
important attack is `forge_disclosure_value`: change a disclosed value without
updating its digest — the classic "naive verifier" break called out in RFC 9901.
"""
from __future__ import annotations

import base64
import json
from typing import Callable

from harness.model import TestCase, Expectation
from harness.corpus.sdjwt_baseline import Baseline


# ---- base64url helpers (no padding, per JOSE) -------------------------------

def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _split(presentation: str) -> list[str]:
    """Return [issuer_jwt, *disclosures, kb_jwt]. kb may be '' if absent."""
    return presentation.split("~")


def _join(parts: list[str]) -> str:
    return "~".join(parts)


def _params(b: Baseline, **override) -> dict:
    p = {"issuer_pub": b.issuer_pub_jwk, "aud": b.aud, "nonce": b.nonce}
    p.update(override)
    return p


# ---- operators --------------------------------------------------------------
# Each operator: (baseline) -> TestCase.  Registered in OPERATORS below.

def op_valid_baseline(b: Baseline) -> TestCase:
    return TestCase(
        id="sdjwt/valid-baseline",
        fmt="sd-jwt-vc", rule_family="baseline", operator="valid_baseline",
        presentation=b.presentation, verify_params=_params(b),
        expected=Expectation.ACCEPT,
        spec_ref="RFC 9901 §7 (Verification)",
        rationale="Well-formed presentation with valid KB-JWT; must be accepted.",
    )


def op_forge_disclosure_value(b: Baseline) -> TestCase:
    """Change a disclosed claim's VALUE without updating its digest in `_sd`."""
    parts = _split(b.presentation)
    # disclosures are parts[1:-1]; find the given_name one and tamper it
    for i in range(1, len(parts) - 1):
        try:
            arr = json.loads(b64u_decode(parts[i]))
        except Exception:  # noqa: BLE001
            continue
        if len(arr) == 3 and arr[1] == "given_name":
            arr[2] = "Mallory"                       # forge the value
            parts[i] = b64u_encode(json.dumps(arr).encode())
            break
    return TestCase(
        id="sdjwt/forge-disclosure-value",
        fmt="sd-jwt-vc", rule_family="disclosure-digest",
        operator="forge_disclosure_value",
        presentation=_join(parts), verify_params=_params(b),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §7.3 (recompute & match digests)",
        rationale="Disclosure value altered so its digest no longer matches `_sd`; "
                  "a naive verifier that trusts values accepts a forged claim.",
    )


def op_unmatched_disclosure(b: Baseline) -> TestCase:
    """Append an extra disclosure whose digest is NOT referenced by `_sd`."""
    parts = _split(b.presentation)
    rogue = b64u_encode(json.dumps(["ZZZZZZZZZZZZZZ", "is_admin", True]).encode())
    parts.insert(len(parts) - 1, rogue)      # before KB-JWT
    return TestCase(
        id="sdjwt/unmatched-disclosure",
        fmt="sd-jwt-vc", rule_family="disclosure-digest",
        operator="unmatched_disclosure",
        presentation=_join(parts), verify_params=_params(b),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §7.3 (every disclosure MUST match a digest)",
        rationale="Injected disclosure has no corresponding digest in `_sd`; "
                  "must be rejected, not silently ingested as a claim.",
    )


def op_duplicate_disclosure(b: Baseline) -> TestCase:
    parts = _split(b.presentation)
    # duplicate the first disclosure
    if len(parts) >= 3:
        parts.insert(2, parts[1])
    return TestCase(
        id="sdjwt/duplicate-disclosure",
        fmt="sd-jwt-vc", rule_family="disclosure-digest",
        operator="duplicate_disclosure",
        presentation=_join(parts), verify_params=_params(b),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §7.3 (a digest MUST match at most one disclosure)",
        rationale="Same disclosure presented twice; duplicates must be rejected.",
    )


def op_alg_none(b: Baseline) -> TestCase:
    """Set issuer JWT header alg=none and strip the signature."""
    parts = _split(b.presentation)
    header_b64, payload_b64, _sig = parts[0].split(".")
    header = json.loads(b64u_decode(header_b64))
    header["alg"] = "none"
    parts[0] = f"{b64u_encode(json.dumps(header).encode())}.{payload_b64}."
    return TestCase(
        id="sdjwt/issuer-alg-none",
        fmt="sd-jwt-vc", rule_family="issuer-signature", operator="alg_none",
        presentation=_join(parts), verify_params=_params(b),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §7.1 / RFC 8725 (reject 'none')",
        rationale="Unsigned token with alg=none must never be accepted.",
    )


def op_tamper_issuer_signature(b: Baseline) -> TestCase:
    parts = _split(b.presentation)
    header_b64, payload_b64, sig = parts[0].split(".")
    # flip a byte in the signature
    sig_bytes = bytearray(b64u_decode(sig))
    if sig_bytes:
        sig_bytes[0] ^= 0x01
    parts[0] = f"{header_b64}.{payload_b64}.{b64u_encode(bytes(sig_bytes))}"
    return TestCase(
        id="sdjwt/tampered-issuer-signature",
        fmt="sd-jwt-vc", rule_family="issuer-signature",
        operator="tamper_issuer_signature",
        presentation=_join(parts), verify_params=_params(b),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §7.1 (issuer signature MUST verify)",
        rationale="Corrupted issuer signature must fail verification.",
    )


def op_drop_kb_jwt(b: Baseline) -> TestCase:
    """Remove the KB-JWT while the verifier still expects holder binding."""
    parts = _split(b.presentation)
    parts[-1] = ""     # empty KB slot
    return TestCase(
        id="sdjwt/missing-key-binding",
        fmt="sd-jwt-vc", rule_family="key-binding", operator="drop_kb_jwt",
        presentation=_join(parts), verify_params=_params(b),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §8 (KB-JWT required when nonce/aud expected)",
        rationale="No holder proof-of-possession; verifier expecting KB must reject.",
    )


def op_wrong_nonce(b: Baseline) -> TestCase:
    """Valid presentation but verifier expects a different nonce (replay signal)."""
    return TestCase(
        id="sdjwt/kb-wrong-nonce",
        fmt="sd-jwt-vc", rule_family="key-binding", operator="wrong_nonce",
        presentation=b.presentation,
        verify_params=_params(b, nonce="DIFFERENT-nonce-xyz"),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §8 (KB-JWT nonce MUST match)",
        rationale="KB-JWT nonce bound to a different transaction; replayed presentation.",
    )


def op_wrong_aud(b: Baseline) -> TestCase:
    return TestCase(
        id="sdjwt/kb-wrong-aud",
        fmt="sd-jwt-vc", rule_family="key-binding", operator="wrong_aud",
        presentation=b.presentation,
        verify_params=_params(b, aud="https://attacker.example"),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §8 (KB-JWT aud MUST match verifier)",
        rationale="Presentation intended for a different audience; must be rejected.",
    )


OPERATORS: list[Callable[[Baseline], TestCase]] = [
    op_valid_baseline,
    op_forge_disclosure_value,
    op_unmatched_disclosure,
    op_duplicate_disclosure,
    op_alg_none,
    op_tamper_issuer_signature,
    op_drop_kb_jwt,
    op_wrong_nonce,
    op_wrong_aud,
]


def build_corpus(b: Baseline) -> list[TestCase]:
    return [op(b) for op in OPERATORS]
