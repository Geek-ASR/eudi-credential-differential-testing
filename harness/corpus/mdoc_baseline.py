"""Valid ISO/IEC 18013-5 mdoc baselines (CBOR/COSE side of the study).

mdoc credentials are binary CBOR while TestCase.presentation is a str, so every mdoc
blob is carried base64-encoded and decoded inside the adapter.

Credentials are issued under a **proper IACA root CA -> Document Signer (DS) chain**
(correct basicConstraints/keyUsage, DS key derived from the COSE signing key). This
matters: pyMDOC-CBOR's demo `cert_info` produces a self-signed leaf that is not
CA-capable, which made @auth0/mdl reject *every* credential including the legitimate
one — a fixture defect that blocked any cross-implementation comparison until fixed
(see lab-notebook, valid-baseline gate).
"""
from __future__ import annotations

import base64
import datetime
from dataclasses import dataclass

import cbor2
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pymdoccbor.mdoc.issuer import MdocCborIssuer
from pymdoccbor.tests.pkey import PKEY

DOCTYPE = "eu.europa.ec.eudiw.pid.1"
VALID = {"issuance_date": "2025-01-17", "expiry_date": "2030-11-13"}
EXPIRED = {"issuance_date": "2020-01-01", "expiry_date": "2021-01-01"}

LEGIT_CLAIMS = {"given_name": "Alice", "family_name": "Doe", "age_over_18": True}
FORGED_CLAIMS = {"given_name": "Mallory", "family_name": "Evil", "age_over_18": True}

# An "attacker" issuer: a different private key, with its own self-signed root.
ATTACKER_KEY = {**PKEY,
                "D": bytes([(b + 7) % 256 for b in PKEY["D"]]),
                "KID": b"attacker-kid"}


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def build_chain(cose_key: dict, root_cn: str):
    """Return (ca_cert, ds_cert) where ds is signed by ca and matches cose_key."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ds_priv = ec.derive_private_key(int.from_bytes(cose_key["D"], "big"), ec.SECP256R1())
    ca_priv = ec.generate_private_key(ec.SECP256R1())

    ca = (x509.CertificateBuilder()
          .subject_name(_name(root_cn)).issuer_name(_name(root_cn))
          .public_key(ca_priv.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True,
                                       False, False), critical=True)
          .sign(ca_priv, hashes.SHA256()))

    ds = (x509.CertificateBuilder()
          .subject_name(_name(root_cn + " DS")).issuer_name(ca.subject)
          .public_key(ds_priv.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, False, False,
                                       False, False), critical=True)
          .sign(ca_priv, hashes.SHA256()))
    return ca, ds


def issue_mdoc(cose_key, ds_cert, claims: dict, validity: dict) -> bytes:
    issuer = MdocCborIssuer(private_key=cose_key, alg="ES256")
    doc = issuer.new(doctype=DOCTYPE, data={DOCTYPE: claims}, validity=validity,
                     devicekeyinfo=cose_key,
                     x509_chain=[ds_cert.public_bytes(serialization.Encoding.DER)])
    return cbor2.dumps(doc)


def issue_mdoc_duplicate_identifier(cose_key, ds_cert, claims: dict,
                                    validity: dict, dup_element: str,
                                    dup_value) -> bytes:
    """MD-5c fixture: two DIGEST-VALID items sharing an `elementIdentifier`.

    Why this needs issuer-side construction. The complementary case MD-5a (a verbatim
    repeat) duplicates `digestID` *and* `elementIdentifier` at once, so it cannot say which
    invariant a verifier enforces. Separating them is not possible by mutating a finished
    credential: to satisfy ISO §9.3 step 3 a presented item's digest must equal the
    corresponding MSO digest, so any edit that changes the identifier also breaks the
    digest — and a duplicate that still matches must be byte-identical, which repeats the
    identifier too. The only way to get two digest-valid items sharing an identifier is for
    the ISSUER to commit to both, so we drive `MsoIssuer` directly.

    This replicates `MdocCborIssuer.new()` exactly (same document shape, same signing
    call), with one addition: a second `disclosure_map`/`hash_map` entry under a fresh
    `digestID` carrying `dup_element` again with a different value. Both items then verify
    against the MSO, so the credential can only be rejected by an explicit
    identifier-uniqueness check — which is precisely the invariant under test.
    """
    from pymdoccbor.mso.issuer import MsoIssuer
    from pymdoccbor.tools import thaw_cbor
    from pymdoccbor import settings
    import hashlib
    import secrets

    msoi = MsoIssuer(
        data={DOCTYPE: claims},
        private_key=cose_key,
        alg="ES256",
        validity=validity,
        x509_chain=[ds_cert.public_bytes(serialization.Encoding.DER)],
    )

    # Append a second, independently digest-valid item for the same elementIdentifier.
    dup_id = max(msoi.disclosure_map[DOCTYPE].keys()) + 1
    item = cbor2.CBORTag(24, value=cbor2.dumps({
        "digestID": dup_id,
        "random": secrets.token_bytes(settings.DIGEST_SALT_LENGTH),
        "elementIdentifier": dup_element,
        "elementValue": dup_value,
    }, canonical=True))
    msoi.disclosure_map[DOCTYPE][dup_id] = item
    msoi.hash_map[DOCTYPE][dup_id] = hashlib.sha256(
        cbor2.dumps(item, canonical=True)).digest()

    # The device key must be converted to a COSE_Key MAP exactly as MdocCborIssuer.new()
    # does ({1: kty, -1: crv, -2: x, -3: y}); passing the raw PKEY dict straight through
    # produces an MSO whose deviceKey cannot be decoded. That is not a cosmetic detail:
    # @owf/mdoc refuses such a document outright ("Error decoding DeviceKey"), which looked
    # exactly like identifier-uniqueness enforcement and would have been reported as one.
    from pycose.keys import CoseKey as _CoseKey
    _ck = _CoseKey.from_dict(cose_key)
    device_key_map = {1: _ck.kty.identifier, -1: _ck.crv.identifier,
                      -2: _ck.x, -3: _ck.y}

    mso = msoi.sign(doctype=DOCTYPE, device_key=device_key_map,
                    valid_from=datetime.datetime.now(datetime.timezone.utc))
    mso_cbor = mso.encode(tag=False)

    return cbor2.dumps({
        "version": "1.0",
        "documents": [{
            "docType": DOCTYPE,
            "issuerSigned": {
                "nameSpaces": {
                    ns: [v for _k, v in dgst.items()]
                    for ns, dgst in msoi.disclosure_map.items()
                },
                "issuerAuth": thaw_cbor(cbor2.loads(mso_cbor)),
            },
        }],
        "status": 0,
    })


@dataclass
class MdocBaseline:
    encoded_b64: str            # valid mdoc from the legitimate issuer
    attacker_b64: str           # self-signed attacker issuer minting forged claims
    expired_b64: str            # legit issuer, MSO validUntil in the past
    trust_anchor_b64: str       # legitimate IACA ROOT CA certificate (DER)
    dup_identifier_b64: str = ""  # MD-5c: two digest-valid items, one elementIdentifier
    doctype: str = DOCTYPE


def make_mdoc_baseline() -> MdocBaseline:
    ca_legit, ds_legit = build_chain(PKEY, "Test IACA Root")
    _ca_att, ds_att = build_chain(ATTACKER_KEY, "Attacker Root")
    return MdocBaseline(
        encoded_b64=b64e(issue_mdoc(PKEY, ds_legit, LEGIT_CLAIMS, VALID)),
        attacker_b64=b64e(issue_mdoc(ATTACKER_KEY, ds_att, FORGED_CLAIMS, VALID)),
        expired_b64=b64e(issue_mdoc(PKEY, ds_legit, LEGIT_CLAIMS, EXPIRED)),
        trust_anchor_b64=b64e(ca_legit.public_bytes(serialization.Encoding.DER)),
        # MD-5c: legitimately issued, but carrying `given_name` twice under distinct
        # digestIDs — both digest-valid, so only an identifier-uniqueness check rejects it.
        dup_identifier_b64=b64e(issue_mdoc_duplicate_identifier(
            PKEY, ds_legit, LEGIT_CLAIMS, VALID,
            dup_element="given_name", dup_value="Mallory")),
    )
