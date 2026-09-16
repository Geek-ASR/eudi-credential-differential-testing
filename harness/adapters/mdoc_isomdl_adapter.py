"""Subprocess adapter for spruceid/isomdl — the THIRD mdoc lineage.

WHY THIS ADAPTER EXISTS
-----------------------
The duplicate-`digestID` finding (D-9/D-10/D-12) spanned pyMDOC-CBOR and the
@auth0/mdl -> @owf/mdoc line. Those are only **two independent lineages**, because
@owf/mdoc descends from @auth0/mdl. The draft therefore could not call duplicate
acceptance an ecosystem-level property. `isomdl` (SpruceID, Rust) is a genuinely
independent third implementation, so it is the experiment that can settle it.

RESULT (measured 2026-09-16): isomdl accepts the duplicate at **both** revisions tested,
including a revision that is otherwise strict — so the invariant fails across three
independent lineages.

VERSION HANDLING (same rule as @owf/mdoc 0.7.0 vs 0.8.0-alpha)
--------------------------------------------------------------
crates.io `isomdl` 0.2.0 (2025-10-09) is the only release, and it performs **no
value-digest binding at all**: `issuer_authentication` verifies just the COSE_Sign1 over
the MSO. Upstream `main` fixed this in "Fix digest verification" (#132) and "Fix MSO
validity period verification" (#133), neither of which is released. We therefore score the
RELEASED crate — consistent with "status claims are measured against published artifacts"
— and keep the pinned commit `fcb49d15` as a pre-release comparison reported in prose.

LIFECYCLE
---------
Drives `issuer_authentication` against a decoded `IssuerSigned`, matching pyMDOC-CBOR and
@owf/mdoc. We deliberately do NOT use isomdl's own `reader::parse`, which filters on
`doc_type == "org.iso.18013.5.1.mDL"` while our corpus uses `eu.europa.ec.eudiw.pid.1` —
every case would be refused with DocumentTypeError, a doctype filter rather than a
security judgement.
"""
from __future__ import annotations

import base64
import json
import pathlib
import subprocess

from harness.adapters.base import Adapter
from harness.adapters.mdoc_owf_adapter import _issuer_signed_b64
from harness.adapters.mdoc_pymdoccbor_adapter import _elements
from harness.model import TestCase, AdapterResult, Decision

_RUST_DIR = pathlib.Path(__file__).parent / "rust"
_BIN = _RUST_DIR / "isomdl_released" / "target" / "debug" / "isomdl_probe_released"


def _pkg_version() -> str:
    """Read the pinned isomdl version out of the committed Cargo.lock."""
    try:
        lock = (_RUST_DIR / "isomdl_released" / "Cargo.lock").read_text()
        blocks = lock.split("[[package]]")
        for b in blocks:
            if 'name = "isomdl"' in b:
                for line in b.splitlines():
                    if line.strip().startswith("version = "):
                        return line.split('"')[1]
    except Exception:  # noqa: BLE001
        pass
    return "unknown"


class MdocIsomdlAdapter(Adapter):
    fmt = "mdoc"

    # No mechanism_gaps entries. In the released crate the missing value-digest binding is
    # not an API the caller could have switched on — `issuer_authentication` simply does
    # not perform it — so these are genuine misses, not capability gaps. (Upstream agrees:
    # commit #132 is titled "Fix digest verification".)
    mechanism_gaps: dict[str, str] = {}

    # doctype_mismatch: isomdl's `IssuerSigned` carries NO docType — it lives in
    #   `Document`, the response envelope — so an envelope-vs-MSO comparison is
    #   structurally unrepresentable at this layer (same as @owf/mdoc).
    # untrusted_issuer*: isomdl separates issuer authentication from X.509 chain
    #   validation, which lives in a distinct async `ValidationRuleset::Mdl::validate`
    #   API taking a TrustAnchorRegistry. This adapter does not wire it, so scoring these
    #   would measure our integration rather than the library — the same reason the
    #   Authlete SD-JWT adapter was rejected. Skipped, not scored.
    # device_*: this adapter verifies issuer-signed documents, not DeviceResponses.
    skip_operators = frozenset({
        "doctype_mismatch",
        "untrusted_issuer", "untrusted_issuer_anchored",
        "device_auth_valid", "replay_cross_session", "device_wrong_key",
    })

    def __init__(self) -> None:
        self.name = f"isomdl@{_pkg_version()}"

    def _verify(self, case: TestCase) -> AdapterResult:
        anchor = case.verify_params.get("trust_anchor_b64")
        req = json.dumps({
            "issuer_signed_b64": _issuer_signed_b64(case.presentation),
            "trusted_roots_der_b64": [anchor] if anchor else [],
            "use_anchor": True,
        })
        proc = subprocess.run(
            [str(_BIN)], input=req, capture_output=True, text=True, timeout=120,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            return AdapterResult(case.id, self.name, Decision.ERROR,
                                 reason=f"probe exit {proc.returncode}: {proc.stderr[:200]}")
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        dec = {"accept": Decision.ACCEPT, "reject": Decision.REJECT,
               "error": Decision.ERROR}[out["decision"]]
        # Prefer the payload the library itself surfaced (its own content oracle); fall
        # back to CBOR extraction so all mdoc adapters report claims identically.
        payload = None
        if dec == Decision.ACCEPT:
            payload = out.get("payload") or _elements(base64.b64decode(case.presentation))
        return AdapterResult(case.id, self.name, dec,
                             reason=out.get("reason", ""), payload=payload)
