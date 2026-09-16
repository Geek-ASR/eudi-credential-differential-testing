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


def _items(top):
    return top["documents"][0]["issuerSigned"]["nameSpaces"]["eu.europa.ec.eudiw.pid.1"]


def _idx_of(items, ident: str) -> int:
    for i, it in enumerate(items):
        if cbor2.loads(it.value).get("elementIdentifier") == ident:
            return i
    return 0


def _duplicate_digest_id(top) -> None:
    """MD-5a: the same IssuerSignedItem presented twice.

    Not neutralised by the digest: the bytes are identical, so the digest still matches.
    This is the mdoc analogue of SD-7 (duplicate disclosure) and tests whether a verifier
    notices that one digestID has been consumed twice.
    """
    items = _items(top)
    items.append(items[_idx_of(items, "given_name")])


def _conflicting_digest_id(top) -> None:
    """MD-5b: two items share a digestID but carry different values.

    One copy matches the MSO digest, the forged copy does not. A verifier that takes the
    last (or first) match without detecting the conflict may surface the forged value, and
    two verifiers resolving it differently would derive different claims from the same
    signed credential.
    """
    items = _items(top)
    i = _idx_of(items, "given_name")
    forged = dict(cbor2.loads(items[i].value))
    forged["elementValue"] = "FORGED"        # same digestID, different value
    items.append(cbor2.CBORTag(24, cbor2.dumps(forged)))


def _duplicate_document(top) -> None:
    """MD-12a: the same document appears twice in the response envelope.

    The envelope around `issuerSigned` is not covered by the issuer signature, so
    duplicating a whole document costs an attacker nothing. Whether a verifier MUST reject
    this is not something we can assert — the normative ISO text is paywalled and we do not
    have it — so the case is labelled AMBIGUOUS and we report observed behaviour instead of
    scoring a defect.
    """
    top["documents"].append(top["documents"][0])


def _doctype_mismatch(top) -> None:
    """MD-12b: the envelope `docType` disagrees with the signed MSO `docType`.

    `docType` appears twice: once in the unsigned Document envelope and once inside the
    signed MSO. This is the classic "unsigned field trusted over signed field" shape — a
    relying party that reads the envelope copy can be told it received a different
    credential type than the issuer actually signed. Also AMBIGUOUS: a library that
    validates against the MSO and ignores the envelope is not obviously wrong, so what
    matters is which value it surfaces.
    """
    top["documents"][0]["docType"] = "org.attacker.fake.1"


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

        tc("mdoc/duplicate-document", "envelope", "duplicate_document",
           _mutate(b.encoded_b64, _duplicate_document), Expectation.AMBIGUOUS,
           "ISO 18013-5 §8.3 (response envelope; exact clause not verifiable — ISO text paywalled)",
           "The unsigned envelope carries the same document twice. Reported as observed "
           "behaviour, not scored: we cannot cite a MUST we have not read.",
           anchored=True),

        tc("mdoc/envelope-doctype-mismatch", "envelope", "doctype_mismatch",
           _mutate(b.encoded_b64, _doctype_mismatch), Expectation.REJECT,
           "ISO 18013-5 §8.3 — BASIS NOTE: the exact clause is not verifiable (ISO text is "
           "paywalled). This REJECT label rests on the security principle that signed data "
           "outranks unsigned data, corroborated by an independent implementation: "
           "@auth0/mdl refuses with 'The issuerAuth docType must be ...'. Flagged as a "
           "judgement call so a reviewer can disagree.",
           "Unsigned envelope docType contradicts the signed MSO docType. A verifier that "
           "accepts it lets a relying party be told it holds a different credential type "
           "than the issuer actually signed (credential-type confusion).",
           anchored=True),

        tc("mdoc/duplicate-digest-id", "value-digest", "duplicate_digest_id",
           _mutate(b.encoded_b64, _duplicate_digest_id), Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (each digestID is covered once)",
           "The same issuer-signed item is presented twice; the digest still matches "
           "because the bytes are identical, so only an explicit duplicate check catches it.",
           anchored=True),

        tc("mdoc/conflicting-digest-id", "value-digest", "conflicting_digest_id",
           _mutate(b.encoded_b64, _conflicting_digest_id), Expectation.REJECT,
           "ISO 18013-5 §9.1.2 (valueDigests MUST match; digestID must be unambiguous)",
           "Two items share a digestID with different values; whichever the verifier "
           "picks, the conflict must be detected rather than silently resolved.",
           anchored=True,
           assertion={"forbidden_values": {"given_name": "FORGED"}}),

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
