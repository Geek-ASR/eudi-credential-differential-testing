"""Subprocess adapter for the @sd-jwt/core (SD-JWT JS) library via Node.

Speaks the harness JSON protocol to `adapters/node/verify.js`. This is the
"subprocess adapter" transport from research-design.md §6.1 — the same contract
Docker adapters will use, so the orchestrator stays language-agnostic.
"""
from __future__ import annotations

import json
import pathlib
import subprocess

from harness.adapters.base import Adapter
from harness.model import TestCase, AdapterResult, Decision

_NODE_DIR = pathlib.Path(__file__).parent / "node"
_VERIFY_JS = _NODE_DIR / "verify.js"


def _pkg_version() -> str:
    try:
        lock = json.loads((_NODE_DIR / "package-lock.json").read_text())
        v = lock.get("packages", {}).get("node_modules/@sd-jwt/core", {}).get("version")
        return v or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


class SDJWTNodeAdapter(Adapter):
    fmt = "sd-jwt-vc"
    # Behaviourally verified: with keyBindingMaxAgeSeconds set, @sd-jwt/core rejects a
    # stale KB ("Key Binding JWT is too old"); it accepts one when the option is absent.
    # So freshness is enforceable but off unless the caller opts in.
    # vct_mismatch: VerifierOptions has ten fields and none concerns credential type
    # (verified in dist/index.d.ts); `requiredClaimKeys` can force `vct` to be *present*
    # but cannot constrain its *value*. Capability gap, not a failed check.
    mechanism_gaps = {"kb_stale_iat": "default-off",
                      "vct_mismatch": "no-mechanism"}

    def __init__(self) -> None:
        self.name = f"sd-jwt-js(@sd-jwt/core)@{_pkg_version()}"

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
