"""Advanced SD-JWT-VC operators that require custom issuance / re-signing.

Unlike sdjwt_mutations.py (pure wire-format edits of one shared baseline), these
generators issue their own credential so they can control keys and re-sign — needed
for holder-binding, KB-JWT header/claims, issuer algorithm, and `_sd_alg` attacks.

Each generator returns a fully-labelled TestCase (oracle + spec citation).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from jwcrypto import jwk, jws
from sd_jwt.common import SDObj
from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.holder import SDJWTHolder

from harness.model import TestCase, Expectation

AUD = "https://verifier.eudi.example"
NONCE = "n-0S6_WzA2Mj"
_CLAIMS = {"iss": "https://issuer.eudi.example", "vct": "urn:eudi:pid:1",
           SDObj("given_name"): "Alice", SDObj("age_over_18"): True}


# ---- crypto helpers ---------------------------------------------------------

def _b64u_e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64u_d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _make_kb(header: dict, payload: dict, key) -> str:
    t = jws.JWS(json.dumps(payload, separators=(",", ":")).encode())
    t.add_signature(key, alg=header["alg"],
                    protected=json.dumps(header, separators=(",", ":")))
    return t.serialize(compact=True)


def _sd_hash(sd_part: str) -> str:
    return _b64u_e(hashlib.sha256(sd_part.encode("ascii")).digest())


def _issue(issuer_key, holder_key=None):
    return SDJWTIssuer(_CLAIMS, issuer_key, holder_key=holder_key, sign_alg="ES256")


def _params(issuer_pub, aud=AUD, nonce=NONCE):
    return {"issuer_pub": issuer_pub.export_public(), "aud": aud, "nonce": nonce}


# ---- generators -------------------------------------------------------------

def gen_cnf_key_mismatch() -> TestCase:
    """SD-13: KB-JWT signed by a rogue key while `cnf` binds a different key."""
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    holder_a = jwk.JWK.generate(kty="EC", crv="P-256")   # bound in cnf
    rogue_b = jwk.JWK.generate(kty="EC", crv="P-256")     # attacker
    ipub = jwk.JWK.from_json(ik.export_public())
    iss = _issue(ik, holder_key=holder_a)
    hol = SDJWTHolder(iss.sd_jwt_issuance)
    hol.create_presentation({"given_name": True}, nonce=NONCE, aud=AUD,
                            holder_key=rogue_b, sign_alg="ES256")
    return TestCase(
        id="sdjwt/kb-cnf-key-mismatch", fmt="sd-jwt-vc",
        rule_family="key-binding", operator="cnf_key_mismatch",
        presentation=hol.sd_jwt_presentation, verify_params=_params(ipub),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §8 (KB-JWT MUST be signed by the key in `cnf`)",
        rationale="KB signed by a key not bound in `cnf`; holder-binding bypass.",
    )


def gen_kb_wrong_typ() -> TestCase:
    """SD-14: KB-JWT header `typ` is not `kb+jwt`."""
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    hk = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())
    hol = SDJWTHolder(_issue(ik, holder_key=hk).sd_jwt_issuance)
    hol.create_presentation({"given_name": True})          # -> "issuer~..~"
    sd_part = hol.sd_jwt_presentation
    kb = _make_kb({"typ": "jwt", "alg": "ES256"},
                  {"iat": int(time.time()), "aud": AUD, "nonce": NONCE,
                   "sd_hash": _sd_hash(sd_part)}, hk)
    return TestCase(
        id="sdjwt/kb-wrong-typ", fmt="sd-jwt-vc",
        rule_family="key-binding", operator="kb_wrong_typ",
        presentation=sd_part + kb, verify_params=_params(ipub),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §8 (KB-JWT `typ` MUST be `kb+jwt`)",
        rationale="KB-JWT presented with the wrong `typ`; must be rejected.",
    )


def gen_kb_stale_iat() -> TestCase:
    """SD-14: KB-JWT `iat` is far in the past (replayed presentation)."""
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    hk = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())
    hol = SDJWTHolder(_issue(ik, holder_key=hk).sd_jwt_issuance)
    hol.create_presentation({"given_name": True})
    sd_part = hol.sd_jwt_presentation
    stale = int(time.time()) - 365 * 24 * 3600          # one year old
    kb = _make_kb({"typ": "kb+jwt", "alg": "ES256"},
                  {"iat": stale, "aud": AUD, "nonce": NONCE,
                   "sd_hash": _sd_hash(sd_part)}, hk)
    return TestCase(
        id="sdjwt/kb-stale-iat", fmt="sd-jwt-vc",
        rule_family="key-binding", operator="kb_stale_iat",
        presentation=sd_part + kb, verify_params=_params(ipub),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §8 (verifier checks KB-JWT `iat` freshness)",
        rationale="KB-JWT is a year old; accepting it leaves a replay window. "
                  "NB: freshness enforcement is opt-in in some libraries.",
    )


def gen_alg_confusion_hs256() -> TestCase:
    """SD-3: forge issuer JWS as HS256 using the issuer public key as HMAC secret."""
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    hk = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())
    pres = SDJWTHolder(_issue(ik, holder_key=hk).sd_jwt_issuance)
    pres.create_presentation({"given_name": True}, nonce=NONCE, aud=AUD,
                             holder_key=hk, sign_alg="ES256")
    parts = pres.sd_jwt_presentation.split("~")
    header_b64, payload_b64, _sig = parts[0].split(".")
    forged_header = _b64u_e(json.dumps({"alg": "HS256", "typ": "example+sd-jwt"}).encode())
    signing_input = f"{forged_header}.{payload_b64}"
    secret = ipub.export_to_pem()                      # public key as HMAC secret
    mac = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    parts[0] = f"{signing_input}.{_b64u_e(mac)}"
    return TestCase(
        id="sdjwt/issuer-alg-confusion-hs256", fmt="sd-jwt-vc",
        rule_family="issuer-signature", operator="alg_confusion_hs256",
        presentation="~".join(parts), verify_params=_params(ipub),
        expected=Expectation.REJECT,
        spec_ref="RFC 8725 §2.1 (reject algorithm substitution)",
        rationale="Asymmetric issuer key misused as HMAC secret via alg=HS256; "
                  "a verifier that trusts the header `alg` is fully bypassed.",
        security_assert={"forbidden_claims": ["given_name"]},  # forgery iff claim returns
    )


def gen_sd_alg_unknown() -> TestCase:
    """SD-4: re-sign a (KB-absent) SD-JWT with an unregistered `_sd_alg`."""
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())
    hol = SDJWTHolder(_issue(ik).sd_jwt_issuance)       # no holder key => no KB
    hol.create_presentation({"given_name": True})
    parts = hol.sd_jwt_presentation.split("~")
    header_b64, payload_b64, _sig = parts[0].split(".")
    payload = json.loads(_b64u_d(payload_b64))
    payload["_sd_alg"] = "sha-256-totally-made-up"       # unregistered hash name
    # re-sign with the issuer key so the signature is valid
    header = json.loads(_b64u_d(header_b64))
    t = jws.JWS(json.dumps(payload, separators=(",", ":")).encode())
    t.add_signature(ik, alg=header.get("alg", "ES256"),
                    protected=json.dumps(header, separators=(",", ":")))
    parts[0] = t.serialize(compact=True)
    return TestCase(
        id="sdjwt/sd-alg-unregistered", fmt="sd-jwt-vc",
        rule_family="sd-alg", operator="sd_alg_unknown",
        presentation="~".join(parts), verify_params={"issuer_pub": ipub.export_public(),
                                                      "aud": None, "nonce": None},
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §4.1.1 (`_sd_alg` MUST be a registered hash name)",
        rationale="Unregistered `_sd_alg`; a verifier that silently defaults to "
                  "SHA-256 rather than rejecting is not spec-compliant.",
        # Deliberately NO security_assert. The disclosed value here ("Alice") is the
        # legitimate issuer's own claim, not attacker-injected content, so asserting on
        # it would mislabel a spec deviation as CLAIM-FORGERY and overstate severity.
        # The defect is the silent fallback to SHA-256 => correctly LENIENT-ACCEPT.
        # A true forgery variant (attacker-chosen weak hash + colliding disclosure) is
        # future work; see Table 1 SD-4 `sd_alg_weak`.
    )


def gen_drop_disclosure_after_kb() -> TestCase:
    """SD-12: delete a disclosure *after* the KB-JWT was computed.

    The KB-JWT's `sd_hash` covers the exact SD-JWT+disclosures string being presented,
    so removing a disclosure afterwards must invalidate it. This isolates `sd_hash`
    recomputation from the `_sd` digest path: a verifier that trusts a stale `sd_hash`,
    or skips recomputing it over what was actually presented, accepts a mutated
    presentation.
    """
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    hk = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())
    hol = SDJWTHolder(_issue(ik, holder_key=hk).sd_jwt_issuance)
    hol.create_presentation({"given_name": True, "age_over_18": True},
                            nonce=NONCE, aud=AUD, holder_key=hk, sign_alg="ES256")
    parts = hol.sd_jwt_presentation.split("~")
    if len(parts) >= 4:          # [issuer_jwt, d1, ..., kb] -> drop the first disclosure
        del parts[1]
    return TestCase(
        id="sdjwt/drop-disclosure-after-kb", fmt="sd-jwt-vc",
        rule_family="key-binding", operator="drop_disclosure_after_kb",
        presentation="~".join(parts), verify_params=_params(ipub),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §8 (KB-JWT `sd_hash` MUST cover the presented SD-JWT)",
        rationale="A disclosure was removed after the KB-JWT was signed, so `sd_hash` no "
                  "longer matches what is presented.",
    )


def gen_expired_credential() -> TestCase:
    """SD-17: issuer-signed JWT whose `exp` lies in the past."""
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    hk = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())
    now = int(time.time())
    claims = {"iss": "https://issuer.eudi.example", "vct": "urn:eudi:pid:1",
              "nbf": now - 172800, "exp": now - 86400,      # expired yesterday
              SDObj("given_name"): "Alice", SDObj("age_over_18"): True}
    issuer = SDJWTIssuer(claims, ik, holder_key=hk, sign_alg="ES256")
    hol = SDJWTHolder(issuer.sd_jwt_issuance)
    hol.create_presentation({"given_name": True}, nonce=NONCE, aud=AUD,
                            holder_key=hk, sign_alg="ES256")
    return TestCase(
        id="sdjwt/expired-credential", fmt="sd-jwt-vc",
        rule_family="validity", operator="expired_credential",
        presentation=hol.sd_jwt_presentation, verify_params=_params(ipub),
        expected=Expectation.REJECT,
        spec_ref="RFC 9901 §7 / RFC 7519 §4.1.4 (`exp` MUST be honoured)",
        rationale="Credential expired 24h ago; accepting it ignores the issuer's own "
                  "validity window.",
    )


def gen_vct_mismatch() -> TestCase:
    """SD-18: a validly-signed credential asserting an unexpected `vct` (credential type).

    This exists to *measure* rather than assume the cross-format claim in the paper: mdoc
    repeats `docType` in an unsigned envelope, which enables the D-11 contradiction, while
    SD-JWT-VC carries `vct` inside the signed payload, so no unsigned duplicate exists to
    contradict it. The residual SD-JWT risk is therefore different in kind — not
    "signed vs unsigned disagree", but "nobody checks the type at all".

    None of the three libraries exposes an expected-`vct` parameter (verified in their
    type definitions), so under our fairness rule this is a **capability gap**: deciding
    which credential type is acceptable needs a caller-supplied value, exactly like
    `aud`/`nonce`. The adapters annotate it `no-mechanism`, so it is reported as a gap
    rather than scored as a defect.
    """
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    hk = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())
    claims = {"iss": "https://issuer.eudi.example",
              "vct": "urn:attacker:fake:1",          # not the PID type the RP asked for
              SDObj("given_name"): "Alice", SDObj("age_over_18"): True}
    issuer = SDJWTIssuer(claims, ik, holder_key=hk, sign_alg="ES256")
    hol = SDJWTHolder(issuer.sd_jwt_issuance)
    hol.create_presentation({"given_name": True}, nonce=NONCE, aud=AUD,
                            holder_key=hk, sign_alg="ES256")
    return TestCase(
        id="sdjwt/vct-mismatch", fmt="sd-jwt-vc",
        rule_family="credential-type", operator="vct_mismatch",
        presentation=hol.sd_jwt_presentation, verify_params=_params(ipub),
        expected=Expectation.REJECT,
        spec_ref="SD-JWT-VC draft §2.2.2.1 (`vct` identifies the credential type)",
        rationale="Credential asserts a type the relying party did not request. The "
                  "signature is valid, so only an explicit type check can catch it.",
    )


def gen_disclosure_duplicate_json_key() -> TestCase:
    """SD-16: a disclosure whose VALUE is a JSON object containing a duplicate key.

    Why this is the only isolatable encoding attack on SD-JWT: every byte of a disclosure
    is covered by its `_sd` digest, and every byte of the payload by the issuer signature,
    so re-encoding anything (padding, whitespace, alternative number forms — SD-15)
    merely breaks the digest or the signature and collapses into cases we already have.
    A duplicate *key inside the value* leaves the bytes — and therefore the digest —
    completely intact, while leaving JSON parsers free to disagree.

    RFC 8259 permits duplicate names but leaves the resolution unspecified, so the oracle
    label is AMBIGUOUS: this is not scored as a defect. What matters is whether two
    verifiers derive *different claim values* from the *same signed credential*, which the
    payload-divergence check in analysis.py reports.
    """
    ik = jwk.JWK.generate(kty="EC", crv="P-256")
    ipub = jwk.JWK.from_json(ik.export_public())

    # Hand-built so the duplicate key survives (json.dumps would collapse it).
    disclosure_json = ('["c2FsdHNhbHRzYWx0c2FsdA", "address", '
                       '{"city": "Berlin", "city": "Munich"}]')
    disclosure = _b64u_e(disclosure_json.encode())
    digest = _b64u_e(hashlib.sha256(disclosure.encode("ascii")).digest())

    header = {"alg": "ES256", "typ": "example+sd-jwt"}
    payload = {"iss": "https://issuer.eudi.example", "vct": "urn:eudi:pid:1",
               "_sd": [digest], "_sd_alg": "sha-256"}
    t = jws.JWS(json.dumps(payload, separators=(",", ":")).encode())
    t.add_signature(ik, alg="ES256",
                    protected=json.dumps(header, separators=(",", ":")))
    presentation = f"{t.serialize(compact=True)}~{disclosure}~"

    return TestCase(
        id="sdjwt/disclosure-duplicate-json-key", fmt="sd-jwt-vc",
        rule_family="encoding", operator="disclosure_duplicate_json_key",
        presentation=presentation,
        verify_params={"issuer_pub": ipub.export_public(), "aud": None, "nonce": None},
        expected=Expectation.AMBIGUOUS,
        spec_ref="RFC 8259 §4 (duplicate names permitted, resolution unspecified)",
        rationale="Digest and signature both remain valid; only JSON parsing differs. "
                  "Divergent claim values across verifiers would be an interop/security "
                  "problem, but neither behaviour violates a MUST.",
    )


# NB: SD-8 (decoy digests resolving to claims) is deliberately NOT implemented. Decoy
# digests are random values with no corresponding disclosure, so producing one that
# resolves to an attacker claim would require a SHA-256 preimage — infeasible by design.
# Its absence is a property of the construction, not a coverage gap.
GENERATORS = [
    gen_cnf_key_mismatch,
    gen_kb_wrong_typ,
    gen_kb_stale_iat,
    gen_alg_confusion_hs256,
    gen_sd_alg_unknown,
    gen_drop_disclosure_after_kb,
    gen_expired_credential,
    gen_disclosure_duplicate_json_key,
    gen_vct_mismatch,
]


def build_advanced_corpus() -> list[TestCase]:
    return [g() for g in GENERATORS]
