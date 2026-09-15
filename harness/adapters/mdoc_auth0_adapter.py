"""Subprocess adapter for @auth0/mdl — the independent mdoc implementation.

Judged on the ISSUER_AUTH + DATA_INTEGRITY assessment categories only (see
verify_mdoc_auth0.js for why). The payload for the content oracle is decoded from the
credential on the Python side, reusing the same element extraction as the pyMDOC-CBOR
adapter so both mdoc adapters report claims identically.
"""
from __future__ import annotations

import json
import pathlib
import subprocess

from harness.adapters.base import Adapter
from harness.adapters.mdoc_pymdoccbor_adapter import _elements
from harness.model import TestCase, AdapterResult, Decision
from harness.corpus.mdoc_baseline import b64d

_NODE_DIR = pathlib.Path(__file__).parent / "node"
_VERIFY_JS = _NODE_DIR / "verify_mdoc_auth0.js"


def _pkg_version() -> str:
    try:
        lock = json.loads((_NODE_DIR / "package-lock.json").read_text())
        v = lock.get("packages", {}).get("node_modules/@auth0/mdl", {}).get("version")
        return v or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


class MdocAuth0Adapter(Adapter):
    fmt = "mdoc"

    # @auth0/mdl's Verifier constructor REQUIRES issuersRootCertificates, so an
    # anchor-less ("default") configuration cannot be expressed in this API at all.
    # That is not a pass or a fail — it is unrepresentable, so the case is skipped
    # rather than scored. (The contrast with pymdoccbor, whose anchor-less default is
    # the norm, is itself the RQ4 finding.)
    skip_operators = frozenset({"untrusted_issuer"})

    def __init__(self) -> None:
        self.name = f"auth0-mdl@{_pkg_version()}"

    def _verify(self, case: TestCase) -> AdapterResult:
        # @auth0/mdl always requires trust anchors, so it always receives the legitimate
        # one. (The anchor-less configuration is skipped via skip_operators.) This
        # asymmetry with pyMDOC-CBOR is the RQ4 point, not a measurement artifact.
        anchor = case.verify_params.get("trust_anchor_b64")
        req = json.dumps({
            "presentation": case.presentation,
            "trusted_roots_der_b64": [anchor] if anchor else [],
            # Present only for presentation artifacts; it also switches DEVICE_AUTH
            # into scope on the JS side (MD-6 / MD-7).
            "session_transcript_b64": case.verify_params.get("session_transcript_b64"),
        })
        proc = subprocess.run(
            ["node", str(_VERIFY_JS)],
            input=req, capture_output=True, text=True, timeout=60,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            return AdapterResult(case.id, self.name, Decision.ERROR,
                                 reason=f"node exit {proc.returncode}: {proc.stderr[:200]}")
        out = json.loads(proc.stdout)
        dec = {"accept": Decision.ACCEPT, "reject": Decision.REJECT,
               "error": Decision.ERROR}[out["decision"]]
        payload = _elements(b64d(case.presentation)) if dec == Decision.ACCEPT else None
        return AdapterResult(case.id, self.name, dec,
                             reason=out.get("reason", ""), payload=payload)
