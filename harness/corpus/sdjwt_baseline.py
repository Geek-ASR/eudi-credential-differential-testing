"""Generate a valid SD-JWT-VC presentation baseline + verifier parameters.

The baseline is the SHOULD-ACCEPT seed; every mutation operator derives
MUST-REJECT cases from it. We use the sd-jwt-python library only to *produce*
well-formed inputs — the library-under-test role is separate (adapters/).
"""
from __future__ import annotations

from dataclasses import dataclass

from jwcrypto import jwk
from sd_jwt.common import SDObj
from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.holder import SDJWTHolder

DEFAULT_AUD = "https://verifier.eudi.example"
DEFAULT_NONCE = "n-0S6_WzA2Mj"


@dataclass
class Baseline:
    presentation: str          # valid compact SD-JWT-VC presentation (with KB-JWT)
    issuer_pub_jwk: str        # issuer public key (JWK json) for the verifier
    aud: str
    nonce: str
    disclosed: list[str]       # claim names disclosed in the presentation
    withheld: list[str]        # SD claim names deliberately not disclosed


def make_baseline(aud: str = DEFAULT_AUD, nonce: str = DEFAULT_NONCE,
                  seed_label: str = "pid") -> Baseline:
    issuer_key = jwk.JWK.generate(kty="EC", crv="P-256")
    holder_key = jwk.JWK.generate(kty="EC", crv="P-256")
    issuer_pub = jwk.JWK.from_json(issuer_key.export_public())

    # A minimal Person Identification Data (PID)-like credential. iss/vct are
    # always-present (not selectively disclosable); the rest are SD.
    claims = {
        "iss": "https://issuer.eudi.example",
        "vct": "urn:eudi:pid:1",
        SDObj("given_name"): "Alice",
        SDObj("family_name"): "Doe",
        SDObj("birthdate"): "1990-01-01",
        SDObj("age_over_18"): True,
        SDObj("nationality"): "DE",
    }
    issuer = SDJWTIssuer(claims, issuer_key, holder_key=holder_key,
                         sign_alg="ES256", add_decoy_claims=True)

    holder = SDJWTHolder(issuer.sd_jwt_issuance)
    disclose = {"given_name": True, "age_over_18": True}
    holder.create_presentation(disclose, nonce=nonce, aud=aud,
                               holder_key=holder_key, sign_alg="ES256")

    return Baseline(
        presentation=holder.sd_jwt_presentation,
        issuer_pub_jwk=issuer_pub.export_public(),
        aud=aud,
        nonce=nonce,
        disclosed=["given_name", "age_over_18"],
        withheld=["family_name", "birthdate", "nationality"],
    )
