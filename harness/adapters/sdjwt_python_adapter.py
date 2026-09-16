"""Adapter for the OpenWallet Foundation `sd-jwt` Python library (sd-jwt-python).

Maps the library's behaviour onto the harness decision model:
  - get_verified_payload() returns  -> ACCEPT
  - a *validation* exception          -> REJECT
  - any other/unexpected exception    -> ERROR (robustness finding)

We keep a small allow-list of exception types that clearly mean "clean
validation refusal"; everything else is treated as ERROR so that crashes on
malformed input surface as robustness issues rather than being laundered into
benign rejects.
"""
from __future__ import annotations

import importlib.metadata as md

from jwcrypto import jwk

from sd_jwt.verifier import SDJWTVerifier
from sd_jwt.common import SDJWTHasSDClaimException

from harness.adapters.base import Adapter
from harness.model import TestCase, AdapterResult, Decision

# Exception types that represent a clean, intentional validation refusal.
# (jwcrypto raises JWException subclasses on bad signatures; the sd_jwt layer
# raises ValueError for structural/binding problems.)
_REJECT_EXC = ("InvalidJWSSignature", "InvalidJWSObject", "JWException",
               "SDJWTHasSDClaimException", "ValueError")


class SDJWTPythonAdapter(Adapter):
    fmt = "sd-jwt-vc"
    # Verified by reading SDJWTVerifier.__init__: it accepts only expected_aud and
    # expected_nonce — there is no KB `iat` freshness parameter of any kind.
    # vct_mismatch: SDJWTVerifier exposes no expected-credential-type parameter, and
    # choosing an acceptable type requires a caller-supplied value (like aud/nonce), so
    # this is a capability gap rather than a failed check.
    mechanism_gaps = {"kb_stale_iat": "no-mechanism",
                      "vct_mismatch": "no-mechanism"}

    def __init__(self) -> None:
        try:
            ver = md.version("sd-jwt")
        except Exception:  # noqa: BLE001
            ver = "unknown"
        self.name = f"sd-jwt-python@{ver}"

    def _verify(self, case: TestCase) -> AdapterResult:
        p = case.verify_params
        issuer_pub = jwk.JWK.from_json(p["issuer_pub"])

        def cb_get_issuer_key(issuer: str, header: dict):
            return issuer_pub

        try:
            v = SDJWTVerifier(
                case.presentation,
                cb_get_issuer_key,
                expected_aud=p.get("aud"),
                expected_nonce=p.get("nonce"),
            )
            payload = v.get_verified_payload()
            return AdapterResult(case.id, self.name, Decision.ACCEPT,
                                 reason="verified", payload=payload)
        except Exception as e:  # noqa: BLE001
            exc_name = type(e).__name__
            # Walk the MRO names so subclasses of the allow-listed types count.
            mro_names = {c.__name__ for c in type(e).__mro__}
            if mro_names & set(_REJECT_EXC):
                return AdapterResult(case.id, self.name, Decision.REJECT,
                                     reason=f"{exc_name}: {e}")
            # Anything else = unexpected crash on input => robustness finding.
            return AdapterResult(case.id, self.name, Decision.ERROR,
                                 reason=f"{exc_name}: {e}")
