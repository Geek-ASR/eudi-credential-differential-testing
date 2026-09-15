"""Valid ISO/IEC 18013-5 mdoc baselines (CBOR/COSE side of the study).

mdoc credentials are binary CBOR, while TestCase.presentation is a str, so every
mdoc blob is carried base64-encoded and decoded again inside the adapter.

We issue with pymdoccbor's bundled demo key/cert fixtures (Apache-2.0). TODO:
inline our own key + cert_info so the corpus does not depend on a library's
test package.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass

import cbor2
from pymdoccbor.mdoc.issuer import MdocCborIssuer
from pymdoccbor.tests.cert_data import CERT_DATA
from pymdoccbor.tests.pkey import PKEY

DOCTYPE = "eu.europa.ec.eudiw.pid.1"
VALID = {"issuance_date": "2025-01-17", "expiry_date": "2030-11-13"}
EXPIRED = {"issuance_date": "2020-01-01", "expiry_date": "2021-01-01"}

LEGIT_CLAIMS = {DOCTYPE: {"given_name": "Alice", "family_name": "Doe",
                          "age_over_18": True}}
FORGED_CLAIMS = {DOCTYPE: {"given_name": "Mallory", "family_name": "Evil",
                           "age_over_18": True}}

# An "attacker" issuer: a different private key, still able to self-sign a cert.
ATTACKER_KEY = {**PKEY,
                "D": bytes([(b + 7) % 256 for b in PKEY["D"]]),
                "KID": b"attacker-kid"}


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def issue_mdoc(key=PKEY, data=None, validity=None) -> bytes:
    """Issue an mdoc and return its CBOR encoding."""
    issuer = MdocCborIssuer(private_key=key, alg="ES256", cert_info=CERT_DATA)
    doc = issuer.new(doctype=DOCTYPE, data=data or LEGIT_CLAIMS,
                     validity=validity or VALID, devicekeyinfo=key)
    return cbor2.dumps(doc)


def issuer_cert_der(blob: bytes) -> bytes:
    """Extract the DS certificate (COSE unprotected header 33 / x5chain)."""
    ia = cbor2.loads(blob)["documents"][0]["issuerSigned"]["issuerAuth"]
    cert = ia[1][33]
    return bytes(cert[0]) if isinstance(cert, list) else bytes(cert)


@dataclass
class MdocBaseline:
    encoded_b64: str            # valid mdoc from the legitimate issuer
    attacker_b64: str           # self-signed mdoc minting forged claims
    expired_b64: str            # legit issuer, MSO validUntil in the past
    trust_anchor_b64: str       # legitimate issuer DS cert (DER)
    doctype: str = DOCTYPE


def make_mdoc_baseline() -> MdocBaseline:
    legit = issue_mdoc()
    return MdocBaseline(
        encoded_b64=b64e(legit),
        attacker_b64=b64e(issue_mdoc(key=ATTACKER_KEY, data=FORGED_CLAIMS)),
        expired_b64=b64e(issue_mdoc(validity=EXPIRED)),
        trust_anchor_b64=b64e(issuer_cert_der(legit)),
    )
