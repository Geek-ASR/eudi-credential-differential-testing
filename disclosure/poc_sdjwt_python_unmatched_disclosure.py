#!/usr/bin/env python3
"""PoC for D-3 — sd-jwt-python silently drops unreferenced disclosures (no key binding).

RFC 9901 §7.3 requires that a presented Disclosure whose digest is not referenced by
`_sd` causes the SD-JWT to be **rejected**. sd-jwt-python instead ignores it and returns
a verified payload.

IMPORTANT — severity: the attacker's value does NOT enter the verified payload, so this
is lenient parsing, not claim injection. The PoC prints the payload to make that explicit,
so the report cannot be mistaken for a forgery claim.

Run:  ./.venv/bin/python disclosure/poc_sdjwt_python_unmatched_disclosure.py
"""
import base64
import json
import sys

from jwcrypto import jwk
from sd_jwt.common import SDObj
from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.holder import SDJWTHolder
from sd_jwt.verifier import SDJWTVerifier


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def main() -> int:
    issuer_key = jwk.JWK.generate(kty="EC", crv="P-256")
    issuer_pub = jwk.JWK.from_json(issuer_key.export_public())

    # Issue WITHOUT a holder key, so the presentation carries no KB-JWT. Without a
    # KB `sd_hash` to catch tampering, only the `_sd` digest path can reject it.
    claims = {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
              SDObj("given_name"): "Alice", SDObj("age_over_18"): True}
    issuance = SDJWTIssuer(claims, issuer_key, sign_alg="ES256").sd_jwt_issuance

    holder = SDJWTHolder(issuance)
    holder.create_presentation({"given_name": True})       # no KB-JWT
    parts = holder.sd_jwt_presentation.split("~")

    # Inject a disclosure that no `_sd` digest references.
    rogue = b64u_encode(json.dumps(["AAAAAAAAAAAAAAAA", "is_admin", True]).encode())
    parts.insert(len(parts) - 1, rogue)
    tampered = "~".join(parts)

    verifier = SDJWTVerifier(tampered, lambda _iss, _hdr: issuer_pub)
    payload = verifier.get_verified_payload()

    print("presentation with an unreferenced disclosure -> ACCEPTED")
    print(f"verified payload: {payload}")
    print(f"is_admin present in payload? {'is_admin' in payload}"
          "   <- False: the claim is dropped, NOT injected")
    print("\nExpected per RFC 9901 §7.3: the SD-JWT MUST be rejected.")
    print("Independent implementations agree: @sd-jwt/core and @meeco/sd-jwt both reject.")

    ok = "is_admin" not in payload      # accepted, but no injection
    print("\nPoC reproduced (lenient accept, no forgery)." if ok
          else "\nUnexpected: claim was injected — escalate severity and re-check.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
