"""ISO mdoc (CBOR/COSE) adversarial operators.

Deliberately mirrors the SD-JWT-VC operators so the two securing stacks can be
compared on identical attack semantics (RQ4, JOSE vs COSE):

    SD-JWT `forge_disclosure_value`  <->  mdoc `forge_data_element`
    SD-JWT `unmatched_disclosure`    <->  mdoc `inject_element`
    SD-JWT `tamper_issuer_signature` <->  mdoc `tamper_mso_signature`

Plus two mdoc-specific rules with no SD-JWT analogue, because mdoc carries its
issuer certificate in-band: trust-anchor validation (MD-2) and MSO validityInfo
(MD-3).
"""
from __future__ import annotations

import cbor2

from harness.model import TestCase, Expectation
from harness.corpus.mdoc_baseline import MdocBaseline, b64d, b64e


def _mutate(blob_b64: str, fn) -> str:
    top = cbor2.loads(b64d(blob_b64))
    fn(top)
    return b64e(cbor2.dumps(top))


def _params(b: MdocBaseline, anchored: bool = False) -> dict:
    """Verifier parameters for an mdoc case.

    The legitimate trust anchor is *always* carried, while `use_anchor` states whether
    the verifier configuration under test enables chain validation. The distinction
    matters because the two libraries differ structurally:
      * pyMDOC-CBOR verifies anchor-less by default (`use_anchor=False`) — that default
        is itself the finding;
      * @auth0/mdl cannot construct a Verifier without trust anchors at all, so it
        always uses the anchor, and the anchor-less case is skipped for it as
        unrepresentable rather than scored.
    """
    return {"trust_anchor_b64": b.trust_anchor_b64, "use_anchor": anchored}


# ---- structural mutations ---------------------------------------------------

def _forge(top) -> None:
    items = top["documents"][0]["issuerSigned"]["nameSpaces"]["eu.europa.ec.eudiw.pid.1"]
    item = cbor2.loads(items[0].value)
    item["elementValue"] = "FORGED"
    items[0] = cbor2.CBORTag(24, cbor2.dumps(item))


def _inject(top) -> None:
    items = top["documents"][0]["issuerSigned"]["nameSpaces"]["eu.europa.ec.eudiw.pid.1"]
    rogue = {"random": b"\x00" * 32, "digestID": 99,
             "elementIdentifier": "is_admin", "elementValue": True}
    items.append(cbor2.CBORTag(24, cbor2.dumps(rogue)))


def _tamper_sig(top) -> None:
    ia = top["documents"][0]["issuerSigned"]["issuerAuth"]
    sig = bytearray(ia[3])
    sig[0] ^= 0x01
    ia[3] = bytes(sig)


def _strip_x5chain(top) -> None:
    """MD-10: clear the COSE *unprotected* header holding the DS certificate.

    COSE unprotected headers are NOT covered by the signature, so an attacker can edit
    them freely. Removing label 33 (x5chain) leaves a structurally valid, correctly
    signed MSO with no issuer certificate to identify who signed it.
    """
    top["documents"][0]["issuerSigned"]["issuerAuth"][1] = {}


# ---- test-case builders -----------------------------------------------------

def build_mdoc_corpus(b: MdocBaseline) -> list[TestCase]:
    def tc(cid, family, op, pres, expected, ref, why, anchored=False, assertion=None):
        return TestCase(id=cid, fmt="mdoc", rule_family=family, operator=op,
                        presentation=pres, verify_params=_params(b, anchored),
                        expected=expected, spec_ref=ref, rationale=why,
                        security_assert=assertion)

    return [
        tc("mdoc/valid-baseline", "baseline", "valid_baseline",
           b.encoded_b64, Expectation.ACCEPT,
           "ISO 18013-5 §9.1.2", "Well-formed mdoc from the legitimate issuer."),

        tc("mdoc/forge-data-element", "value-digest", "forge_data_element",
           _mutate(b.encoded_b64, _forge), Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (valueDigests MUST match)",
           "Data element value altered; its digest no longer matches the MSO.",
           assertion={"forbidden_values": {"age_over_18": "FORGED"}}),

        tc("mdoc/inject-element", "value-digest", "inject_element",
           _mutate(b.encoded_b64, _inject), Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (every element MUST be covered by the MSO)",
           "Extra data element whose digestID is absent from the MSO.",
           assertion={"forbidden_claims": ["is_admin"]}),

        tc("mdoc/tamper-mso-signature", "issuer-signature", "tamper_mso_signature",
           _mutate(b.encoded_b64, _tamper_sig), Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (MSO COSE_Sign1 MUST verify)",
           "Corrupted issuer signature must fail verification."),

        tc("mdoc/strip-x5chain", "trust-anchor", "strip_x5chain",
           _mutate(b.encoded_b64, _strip_x5chain), Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (DS certificate required to identify the issuer)",
           "COSE unprotected headers are unsigned; with x5chain removed there is no "
           "issuer certificate at all, so issuer identity cannot be established.",
           anchored=True),

        tc("mdoc/expired-validity", "validity", "expired_validity",
           b.expired_b64, Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (validityInfo.validUntil)",
           "MSO validUntil lies in the past; an expired credential must be refused."),

        # MD-2: the same attacker credential judged with and without a trust anchor.
        tc("mdoc/untrusted-issuer/default", "trust-anchor", "untrusted_issuer",
           b.attacker_b64, Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (DS cert MUST chain to a trusted IACA root)",
           "Self-signed attacker issuer minting forged claims, default verification.",
           assertion={"forbidden_values": {"given_name": "Mallory"}}),

        tc("mdoc/untrusted-issuer/anchored", "trust-anchor", "untrusted_issuer_anchored",
           b.attacker_b64, Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (DS cert MUST chain to a trusted IACA root)",
           "Same attacker credential, but verified WITH the legitimate trust anchor.",
           anchored=True,
           assertion={"forbidden_values": {"given_name": "Mallory"}}),
    ]
