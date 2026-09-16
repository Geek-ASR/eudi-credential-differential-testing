"""Subprocess adapter for @owf/mdoc — the maintained successor to @auth0/mdl.

WHY THIS ADAPTER EXISTS
-----------------------
D-9/D-10 (duplicate digestID) and D-11 (unsigned envelope docType) were found against
@auth0/mdl 3.0.1. That repository is now **archived and deprecated** (auth0-lab/mdl
README: "Development has moved to ... openwallet-foundation-labs/mdoc-ts"), so the
defects cannot be fixed there. A reviewer will reasonably ask whether they are artifacts
of an abandoned library. This adapter answers that empirically against the successor's
current npm release.

RESULT (measured 2026-09-16, not inferred): the duplicate-digestID defect **survives in
@owf/mdoc 0.7.0**, the current `latest` on npm. Reading the project's `main` branch had
suggested both defects were fixed — but those fixes sit beside 20 unreleased `.changeset`
files and are absent from every released version. Source reading alone would have
produced a false "already fixed" claim; only running the corpus caught it.

LIFECYCLE
---------
Our mdoc issuance artifacts are {version, status, documents:[{docType, issuerSigned}]}
with NO deviceSigned. @owf/mdoc's DeviceResponse.verify() calls
`document.deviceSigned.deviceAuth.verify(...)` unguarded, and DeviceResponse.decode()
rejects such artifacts outright ("Error decoding DeviceSigned: Expected map, received
undefined" — verified in both 0.7.0 and the alpha). We therefore drive
IssuerSigned.verify() directly, which is also pyMDOC-CBOR's lifecycle, and judge the
ISSUER_AUTH + DATA_INTEGRITY categories — the same scope rule as the @auth0/mdl adapter.
"""
from __future__ import annotations

import base64
import json
import pathlib
import subprocess

import cbor2

from harness.adapters.base import Adapter
from harness.adapters.mdoc_pymdoccbor_adapter import _elements
from harness.model import TestCase, AdapterResult, Decision

_NODE_DIR = pathlib.Path(__file__).parent / "node"
_VERIFY_JS = _NODE_DIR / "verify_mdoc_owf.mjs"
_PKG = "@owf/mdoc"


def _pkg_version() -> str:
    try:
        lock = json.loads((_NODE_DIR / "package-lock.json").read_text())
        v = lock.get("packages", {}).get(f"node_modules/{_PKG}", {}).get("version")
        return v or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def _issuer_signed_b64(presentation_b64: str) -> str | None:
    """Extract documents[0].issuerSigned so it can be fed to IssuerSigned.decode().

    Re-encoding is safe: each IssuerSignedItem is an opaque CBORTag(24) byte string whose
    bytes are what the MSO digests cover, and issuerAuth is carried through untouched.
    Only the unsigned nameSpaces map ordering could change, which nothing depends on.
    """
    try:
        top = cbor2.loads(base64.b64decode(presentation_b64))
        isg = top["documents"][0].get("issuerSigned")
        return base64.b64encode(cbor2.dumps(isg)).decode() if isg else None
    except Exception:  # noqa: BLE001
        return None


class MdocOwfAdapter(Adapter):
    fmt = "mdoc"

    # Both defects are genuine MISSED-CHECKs in 0.7.0, not capability gaps: the released
    # bundle contains ZERO occurrences of either check string ("multiple elements",
    # "must match the docType"), so no API surface exists to enable them. Hence no
    # mechanism_gaps entries — they are scored as real misses.
    mechanism_gaps: dict[str, str] = {}

    # untrusted_issuer: @owf/mdoc's DEFAULT is anchored verification. An anchor-less
    #   default is unrepresentable — and MEASURED to be degenerate in 0.7.0: passing
    #   disableCertificateChainValidation=True still emits a FAILED "Unable to determine a
    #   trusted issuance chain", rejecting even a valid credential. Skipped rather than
    #   scored, exactly as for @auth0/mdl.
    # device_* : this adapter verifies issuer-signed documents, not DeviceResponses.
    skip_operators = frozenset({"untrusted_issuer", "device_auth_valid",
                                "replay_cross_session", "device_wrong_key"})

    def __init__(self) -> None:
        self.name = f"owf-mdoc@{_pkg_version()}"

    def _verify(self, case: TestCase) -> AdapterResult:
        anchor = case.verify_params.get("trust_anchor_b64")
        req = json.dumps({
            "issuer_signed_b64": _issuer_signed_b64(case.presentation),
            "presentation": case.presentation,
            # Always anchored: chain validation is this API's default (see skip_operators).
            "trusted_roots_der_b64": [anchor] if anchor else [],
            "use_anchor": True,
            "pkg": _PKG,
        })
        proc = subprocess.run(
            ["node", str(_VERIFY_JS)],
            input=req, capture_output=True, text=True, timeout=120,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            return AdapterResult(case.id, self.name, Decision.ERROR,
                                 reason=f"node exit {proc.returncode}: {proc.stderr[:200]}")
        out = json.loads(proc.stdout)
        dec = {"accept": Decision.ACCEPT, "reject": Decision.REJECT,
               "error": Decision.ERROR}[out["decision"]]
        payload = _elements(base64.b64decode(case.presentation)) if dec == Decision.ACCEPT else None
        return AdapterResult(case.id, self.name, dec,
                             reason=out.get("reason", ""), payload=payload)
