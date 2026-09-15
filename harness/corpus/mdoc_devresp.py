"""MD-6 / MD-7: device authentication and SessionTranscript replay.

These are *presentation* artifacts rather than issuance artifacts: a DeviceResponse is
signed by the holder's device key and bound to a SessionTranscript. The builder for this
lives only in JavaScript (@auth0/mdl), so we shell out to `build_devresp.mjs`.

SessionTranscripts are constructed here in Python and handed to both the builder and the
verifier, which guarantees they match and keeps the experiment controlled — the ISO
Annex B/OID4VP derivation is not needed for a differential test.

Coverage caveat: pyMDOC-CBOR performs no device authentication at all, so these cases are
single-implementation. That is recorded as a scope property of a library aimed at
issuance artifacts, not as a defect, and pyMDOC-CBOR skips them.
"""
from __future__ import annotations

import base64
import json
import pathlib
import subprocess

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

from harness.model import TestCase, Expectation
from harness.corpus.mdoc_baseline import (DOCTYPE, MdocBaseline, b64d)
from pymdoccbor.tests.pkey import PKEY

_BUILDER = pathlib.Path(__file__).parents[1] / "adapters" / "node" / "build_devresp.mjs"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def session_transcript(label: str) -> bytes:
    """A CBOR Tag-24 wrapped array, the shape the builder documents as acceptable."""
    return cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps([None, None, label])))


def _jwk_from_ec(priv: ec.EllipticCurvePrivateKey) -> dict:
    nums = priv.private_numbers()
    pub = priv.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256",
            "d": _b64u(nums.private_value.to_bytes(32, "big")),
            "x": _b64u(pub.x.to_bytes(32, "big")),
            "y": _b64u(pub.y.to_bytes(32, "big"))}


def device_jwk() -> dict:
    """The real device key: the mdoc is issued with devicekeyinfo=PKEY."""
    return _jwk_from_ec(ec.derive_private_key(int.from_bytes(PKEY["D"], "big"),
                                              ec.SECP256R1()))


def rogue_jwk() -> dict:
    """A valid-but-wrong signer (not a malformed key), isolating 'wrong device key'."""
    return _jwk_from_ec(ec.generate_private_key(ec.SECP256R1()))


def build_device_response(mdoc_b64: str, jwk: dict, transcript: bytes) -> str | None:
    req = json.dumps({"mdoc_b64": mdoc_b64, "doctype": DOCTYPE,
                      "device_jwk": jwk,
                      "transcript_b64": base64.b64encode(transcript).decode()})
    proc = subprocess.run(["node", str(_BUILDER)], input=req,
                          capture_output=True, text=True, timeout=60)
    if proc.returncode != 0 and not proc.stdout.strip():
        return None
    out = json.loads(proc.stdout)
    return out.get("device_response_b64")


def build_devresp_corpus(b: MdocBaseline) -> list[TestCase]:
    ts_a, ts_b = session_transcript("session-A"), session_transcript("session-B")
    valid = build_device_response(b.encoded_b64, device_jwk(), ts_a)
    rogue = build_device_response(b.encoded_b64, rogue_jwk(), ts_a)
    if not valid or not rogue:
        return []          # builder unavailable; corpus simply omits these cases

    def params(transcript: bytes) -> dict:
        return {"trust_anchor_b64": b.trust_anchor_b64, "use_anchor": True,
                "session_transcript_b64": base64.b64encode(transcript).decode()}

    return [
        TestCase(
            id="mdoc/devresp-valid", fmt="mdoc", rule_family="device-auth",
            operator="device_auth_valid", presentation=valid,
            verify_params=params(ts_a), expected=Expectation.ACCEPT,
            spec_ref="ISO 18013-5 §9.1.3",
            rationale="Device-signed response bound to the session it is presented in.",
        ),
        TestCase(
            id="mdoc/devresp-replay-other-session", fmt="mdoc", rule_family="device-auth",
            operator="replay_cross_session", presentation=valid,
            verify_params=params(ts_b), expected=Expectation.REJECT,
            spec_ref="ISO 18013-5 §9.1.5 (SessionTranscript binds the response)",
            rationale="A valid response replayed into a different session must not verify.",
        ),
        TestCase(
            id="mdoc/devresp-wrong-device-key", fmt="mdoc", rule_family="device-auth",
            operator="device_wrong_key", presentation=rogue,
            verify_params=params(ts_a), expected=Expectation.REJECT,
            spec_ref="ISO 18013-5 §9.1.3 (DeviceAuth vs the MSO device key)",
            rationale="Signed by a key other than the one bound in the MSO.",
        ),
    ]
