"""Subprocess adapter for @meeco/sd-jwt (independent of the @sd-jwt/* lineage).

Provenance matters for this study: @hopae/sd-jwt shares ancestry with @sd-jwt/*, so it
would NOT be an independent data point, whereas @meeco/sd-jwt is a separate codebase.
Only independent implementations are counted in agreement/divergence statistics
(see lab-notebook, "implementation lineage caveat").
"""
from __future__ import annotations

import json
import pathlib
import subprocess

from harness.adapters.base import Adapter
from harness.model import TestCase, AdapterResult, Decision

_NODE_DIR = pathlib.Path(__file__).parent / "node"
_VERIFY_JS = _NODE_DIR / "verify_meeco.js"


def _pkg_version() -> str:
    try:
        lock = json.loads((_NODE_DIR / "package-lock.json").read_text())
        v = lock.get("packages", {}).get("node_modules/@meeco/sd-jwt", {}).get("version")
        return v or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


class SDJWTMeecoAdapter(Adapter):
    fmt = "sd-jwt-vc"
    # verifySDJWT(sdjwt, verifier, getHasher, opts) exposes no expected-aud/nonce and no
    # KB freshness parameter (source-verified in dist/types/verifier.d.ts + types.d.ts),
    # so these are structural capability gaps, not failed checks.
    # NOTE: kb_wrong_typ is deliberately NOT listed — KB_JWT_TYPE_HEADER ('kb+jwt') is
    # defined in constants.js but never referenced in the verify path, so accepting a
    # wrong `typ` is a genuine omission (MISSED-CHECK), not a missing mechanism.
    mechanism_gaps = {
        "wrong_nonce": "no-mechanism",
        "wrong_aud": "no-mechanism",
        "kb_stale_iat": "no-mechanism",
        # 'vct' appears in 0 files across the published dist — no credential-type check
        # is offered, and choosing an acceptable type needs a caller-supplied value.
        "vct_mismatch": "no-mechanism",
    }

    def __init__(self) -> None:
        self.name = f"sd-jwt-meeco@{_pkg_version()}"

    def _verify(self, case: TestCase) -> AdapterResult:
        p = case.verify_params
        req = json.dumps({
            "presentation": case.presentation,
            "issuer_pub": p["issuer_pub"],
            "aud": p.get("aud"),
            "nonce": p.get("nonce"),
        })
        proc = subprocess.run(
            ["node", str(_VERIFY_JS)],
            input=req, capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            return AdapterResult(case.id, self.name, Decision.ERROR,
                                 reason=f"node exit {proc.returncode}: {proc.stderr[:200]}")
        out = json.loads(proc.stdout)
        dec = {"accept": Decision.ACCEPT, "reject": Decision.REJECT,
               "error": Decision.ERROR}[out["decision"]]
        return AdapterResult(case.id, self.name, dec,
                             reason=out.get("reason", ""), payload=out.get("payload"))
