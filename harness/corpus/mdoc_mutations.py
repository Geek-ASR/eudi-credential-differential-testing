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
    """MD-4: alter a disclosed element's value so its digest no longer matches the MSO.

    Targets `age_over_18` **by name**, not by list position. The original version mutated
    `items[0]`, but issuance does not preserve element order: three regenerations produced
    items[0] = family_name, age_over_18, age_over_18. Since the case's content oracle
    asserts on `age_over_18`, a positional target made the *severity* classification
    depend on corpus ordering — CLAIM-FORGERY when the two coincided, MISSED-CHECK when
    they did not. Latent until isomdl 0.2.0 became the first implementation to accept this
    input and therefore produce a payload at all. See lab-notebook 2026-09-16.
    """
    items = top["documents"][0]["issuerSigned"]["nameSpaces"]["eu.europa.ec.eudiw.pid.1"]
    i = _idx_of(items, "age_over_18")
    item = cbor2.loads(items[i].value)
    item["elementValue"] = "FORGED"
    items[i] = cbor2.CBORTag(24, cbor2.dumps(item))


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
    """MD-5a: the same IssuerSignedItem presented twice (verbatim repeat).

    Not neutralised by the digest: the bytes are identical, so the digest still matches
    and the item SATISFIES ISO §9.3 step 3. Labelled AMBIGUOUS — see the test case for the
    spec analysis; no ISO clause requires uniqueness of presented items.

    Note this repeat duplicates `digestID` AND `elementIdentifier` simultaneously, so it
    cannot by itself say which invariant a library enforces. A pure digestID-only
    duplicate that still passes digest binding is impossible by construction: to match the
    MSO digest the bytes must be identical, which necessarily repeats the identifier too.
    The complementary case is MD-5c (`duplicate_element_identifier`), where the ISSUER
    mints two digest-valid items sharing an elementIdentifier under distinct digestIDs.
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
           "ISO 18013-5 §9.3 validation procedure, STEP 4: \"Verify that the DocType in "
           "the MSO matches the relevant DocType in the Documents structure.\" Basis "
           "upgraded 2026-09-16: an earlier label called this a judgement call because the "
           "ISO text is paywalled. The numbered procedure is reproduced verbatim in "
           "pyMDOC-CBOR's docs/DIAGN-VALIDATE.md, independently enumerated by walt.id's "
           "verifier documentation (\"Verify the doc_type\"), and cited as \"9.3.1 step 4\" "
           "in @owf/mdoc's own source at the exact check. This is a conformance "
           "requirement, not an inference from \"signed data outranks unsigned\".",
           "Unsigned envelope docType contradicts the signed MSO docType. A verifier that "
           "accepts it lets a relying party be told it holds a different credential type "
           "than the issuer actually signed (credential-type confusion).",
           anchored=True),

        tc("mdoc/duplicate-digest-id", "value-digest", "duplicate_digest_id",
           _mutate(b.encoded_b64, _duplicate_digest_id), Expectation.AMBIGUOUS,
           "ISO 18013-5 §9.3 — NO NORMATIVE BASIS FOUND. As reproduced in three public sources, the §9.3 procedure "
           "has five steps (certificate; IssuerAuth signature; per-item digest equality; "
           "DocType match; ValidityInfo), none of which imposes a uniqueness requirement on "
           "presented items. A byte-identical duplicate SATISFIES step 3, because its "
           "digest does equal the corresponding MSO digest. Corroborated by three "
           "independent sources that enumerate the procedure (pyMDOC-CBOR's "
           "docs/DIAGN-VALIDATE.md quoting the standard verbatim; walt.id's verifier "
           "documentation; UIDAI's Aadhaar mdoc specification) — none mentions "
           "duplicates. Contrast RFC 9901 §4.1, which DOES mandate it for SD-JWT ("
           "\"The same digest value MUST NOT appear more than once\"). Relabelled REJECT -> "
           "AMBIGUOUS on 2026-09-16; the earlier label cited a clause we never verified.",
           "The same issuer-signed item is presented twice. Reported as observed "
           "behaviour, not scored: accepting it appears to be CONFORMANT, so uniform "
           "acceptance across implementations is evidence of a specification gap rather "
           "than of implementation defects. This case is the mdoc side of the RQ4 "
           "SD-JWT-vs-mdoc asymmetry.",
           anchored=True),

        tc("mdoc/duplicate-element-identifier", "value-digest",
           "duplicate_element_identifier",
           b.dup_identifier_b64, Expectation.AMBIGUOUS,
           "ISO 18013-5 §9.3 — NO NORMATIVE BASIS FOUND, as for MD-5a. Both items are "
           "digest-valid, so both SATISFY step 3; nothing in the five-step procedure "
           "constrains repetition of an elementIdentifier. Reported, not scored.",
           "MD-5c: the issuer commits to `given_name` TWICE under distinct digestIDs with "
           "different values ('Alice' and 'Mallory'), so both copies verify against the "
           "MSO. This separates the two invariants MD-5a conflates: a verbatim repeat "
           "duplicates digestID AND elementIdentifier at once, and a digestID-only "
           "duplicate that still passes digest binding is impossible by construction. "
           "Only an explicit identifier-uniqueness check can reject this — the invariant "
           "@owf/mdoc's unreleased alpha added. Which value a verifier surfaces to the "
           "relying party is the observable of interest.",
           anchored=True,
           assertion={"forbidden_values": {"given_name": "Mallory"}}),

        tc("mdoc/conflicting-digest-id", "value-digest", "conflicting_digest_id",
           _mutate(b.encoded_b64, _conflicting_digest_id), Expectation.REJECT,
           "ISO 18013-5 §9.3 step 3 / §9.1.2.5: each returned IssuerSignedItem's "
           "recomputed digest MUST equal the corresponding MSO digest. The second copy "
           "carries altered bytes, so its digest cannot match — this is a plain step-3 "
           "violation and needs no uniqueness requirement to justify the REJECT label. "
           "(The earlier wording \"digestID must be unambiguous\" was dropped: no such "
           "clause was ever verified.)",
           "Two items share a digestID with different values. The forged copy fails digest "
           "equality outright; a verifier that instead resolves the conflict silently may "
           "surface the attacker's value.",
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
