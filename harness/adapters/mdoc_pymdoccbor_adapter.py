"""Adapter for pyMDOC-CBOR (ISO 18013-5 mdoc), in-process.

pymdoccbor's verifier returns a bool rather than raising, which gives a cleaner
decision surface than the SD-JWT libraries:
    verify() is True  -> ACCEPT
    verify() is False -> REJECT
    exception         -> ERROR (robustness finding)

The library prints diagnostics to stdout ("Hash mismatch ...", "digestID 99 not
found ..."); we capture that as the result's evidence instead of letting it
pollute the report.

`verify_params["trusted_roots_b64"]`, when present, enables X.509 trust-anchor
validation — the difference between default and anchored verification is itself
one of the study's findings.
"""
from __future__ import annotations

import base64
import contextlib
import importlib.metadata as md
import io

import cbor2
from cryptography.x509 import load_der_x509_certificate
from pymdoccbor.mdoc.verifier import MdocCbor

from harness.adapters.base import Adapter
from harness.model import TestCase, AdapterResult, Decision


def _elements(blob: bytes) -> dict:
    """Flatten issuer-signed data elements into {elementIdentifier: value}.

    This is what a relying party would consume after verification, so it is the
    surface our content oracle checks for attacker-controlled claims.
    """
    out: dict = {}
    try:
        top = cbor2.loads(blob)
        for doc in top.get("documents", []):
            for _ns, items in doc["issuerSigned"]["nameSpaces"].items():
                for item in items:
                    data = cbor2.loads(item.value)
                    out[data["elementIdentifier"]] = data["elementValue"]
    except Exception:  # noqa: BLE001 - payload extraction is best-effort
        pass
    return out


class MdocPyMdocCborAdapter(Adapter):
    fmt = "mdoc"
    # untrusted_issuer: behaviourally verified — verify(trusted_root_certs=[Certificate])
    #   rejects the attacker credential, so chain validation exists but is off by default.
    # expired_validity: source-verified — the only date logic in mso/verifier.py checks the
    #   DS certificate (not_valid_before/after_utc); MSO validityInfo is never consulted and
    #   no parameter enables it.
    mechanism_gaps = {
        "untrusted_issuer": "default-off",
        "expired_validity": "no-mechanism",
    }

    # pyMDOC-CBOR performs no device authentication at all ('deviceAuth' appears in none
    # of its sources) because its verify() targets issuer-signed documents rather than
    # presentations. Device-auth cases are therefore unrepresentable for it — skipped
    # rather than scored, so a scope difference is not misreported as a failure.
    skip_operators = frozenset({"device_auth_valid", "replay_cross_session",
                                "device_wrong_key"})

    def __init__(self) -> None:
        try:
            ver = md.version("pymdoccbor")
        except Exception:  # noqa: BLE001
            ver = "unknown"
        self.name = f"pymdoccbor@{ver}"

    def _verify(self, case: TestCase) -> AdapterResult:
        blob = base64.b64decode(case.presentation)
        p = case.verify_params
        # Chain validation only when the configuration under test enables it; the
        # anchor-less path is pyMDOC-CBOR's own default and is what Finding #4 measures.
        roots = []
        if p.get("use_anchor") and p.get("trust_anchor_b64"):
            roots = [load_der_x509_certificate(base64.b64decode(p["trust_anchor_b64"]))]

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            v = MdocCbor()
            v.loads(blob)
            ok = v.verify(trusted_root_certs=roots) if roots else v.verify()

        evidence = " | ".join(
            ln.strip() for ln in buf.getvalue().splitlines()
            if ln.strip() and "self-signed certificate will be created" not in ln
        )[:300]

        if ok:
            return AdapterResult(case.id, self.name, Decision.ACCEPT,
                                 reason=evidence or "verified",
                                 payload=_elements(blob))
        return AdapterResult(case.id, self.name, Decision.REJECT,
                             reason=evidence or "verify() returned False")
