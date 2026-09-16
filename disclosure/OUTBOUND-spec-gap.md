# Specification gap — ISO/IEC 18013-5 states no uniqueness requirement for presented `IssuerSignedItem`s

**Status: DRAFT — NOT SENT.**
Prepared 2026-09-17. All measurements re-verified against current releases on 2026-09-16
and 2026-09-17.

- **Covers:** the specification-level finding that replaced the withdrawn D-9 / D-10 / D-12 /
  D-14 defect reports. This is **not** a defect report against any library: the behaviour it
  describes appears to be *conformant*, which is precisely the problem.
- **ISO SC17/WG10 is not directly reachable by an individual.** The two venues that are
  reachable, and that normatively reference ISO/IEC 18013-5, are the EUDI ARF and the
  OpenID4VC High Assurance Interoperability Profile.

## Routing — established from each venue's own published policy

**A. EUDI ARF → email `EC-VULNERABILITY-DISCLOSURE@ec.europa.eu`.**
`eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework` publishes a
Vulnerability Disclosure Policy (`SECURITY.md`) whose **Scope explicitly names the
"Architecture and Reference Framework"**, not merely source code. It asks that findings be
emailed to the address above, **PGP-encrypted** with the key at
`https://ec.europa.eu/assets/digit/pgpkey/ec-vulnerability-disclosure-pgp.txt`, and that the
reporter state whether they consent to being named publicly as the discoverer.

> **Not the `arf-alignment-finding` issue template.** That template exists and its name is a
> tempting fit, but reading it rules it out: it is scoped to *ARF 3.0.0 alignment with
> amending EU instruments*, with required fields Epic (CIR 2024/2977, CIR 2025/848, FCAF),
> Driver ("amending instrument and article"), and Source ("ARF file(s), sections, and HLR
> identifiers"). This finding has no amending instrument, belongs to no epic, and maps to no
> ARF HLR — it concerns an external standard the ARF references. Filing it there would
> require inventing values for required fields.

> **Blocker: PGP.** The policy requests encryption and this cannot be done from the research
> environment. A judgement is needed: the content here is **not** a secret exploit — it
> describes an absence of a requirement in a published standard, and the underlying CDDL is
> public — so unencrypted transmission leaks nothing an attacker could not derive from the
> specification itself. Encrypting is still the courteous default where feasible.

> **Open decision: naming consent.** The VDP asks explicitly. Left blank deliberately —
> the reporter must choose.

**B. OpenID HAIP → public issue at `openid/OpenID4VC-HAIP`.**
`CONTRIBUTING.md` directs bugs to the issue tracker. HAIP 1.1 is the active version
(cf. issues #376, #377). The venue fits the content precisely: issue **#374**, *"mdoc &
SD-JWT VC 'must' requirements for status list are very different"*, is the same shape of
finding — a normative asymmetry between the two credential formats.

> **Blocker: IPR.** `CONTRIBUTING.md` states *"You have to sign IPR Contribution Agreement
> to file issues"* (https://openid.net/intellectual-property/). This is a legal act the
> reporter must complete personally; it cannot be delegated.

---

## The finding

ISO/IEC 18013-5's §9.3 validation procedure enumerates five steps for a verifier:

1. validate the DS certificate per 9.3.3;
2. verify the `IssuerAuth` signature per 9.1.2.4;
3. calculate the digest of every returned `IssuerSignedItem` per 9.1.2.5 and verify equality
   against the corresponding `valueDigests` entry in the MSO;
4. verify the MSO `DocType` matches the `Documents` structure;
5. validate the `ValidityInfo` elements.

**No step constrains repetition.** A byte-identical repeated `IssuerSignedItem` *satisfies*
step 3, because its digest does equal the corresponding MSO digest. A verifier that accepts
it therefore appears to be conformant.

The CDDL corroborates the mechanism rather than contradicting it:
`DigestIDs = { + DigestID => Digest }` is a **map** on the MSO side, so uniqueness holds
there structurally — but the presented side is an **array**, which permits repeats exactly
where the verifier must decide what to do with them.

### The asymmetry with the other EU-mandated format

RFC 9901 §7.3 states that a digest **"MUST match at most one disclosure"**. The requirement
is explicit, and in testing **all three** SD-JWT implementations enforced it, rejecting a
repeated Disclosure with messages such as *"Duplicate disclosure hash"*.

ISO/IEC 18013-5 states no equivalent. As measured on 2026-09-16, **none of four mdoc
implementations across three independent lineages** rejected a repeat — pyMDOC-CBOR (Python),
the `@auth0/mdl` → `@owf/mdoc` line (TypeScript), and SpruceID's `isomdl` (Rust), in three
languages, by three teams. Uniform behaviour that tracks the specification rather than the
codebase is what distinguishes a specification gap from a coding slip.

### What resolution actually happens, and why it matters

A complementary issuer-side case was constructed in which two *digest-valid* items share an
`elementIdentifier` under distinct `digestID`s — both individually satisfying step 3. Every
implementation that returns a payload surfaced the **second** value rather than the first.
Resolution is last-wins, and the later commitment is what reaches the relying party.

That is the security-relevant consequence. Two conformant verifiers may hand their
applications **different values for the same attribute** from the **same signed credential**,
with no signature failure and no error anywhere in the chain.

### The gap is already fragmenting — which is the argument for acting

On **2026-09-16, during this study**, `@owf/mdoc` published 0.8.0, which rejects duplicates
(`DATA_INTEGRITY: Namespace … must not include multiple elements with the same element
identifier`) where 0.7.0 accepted them. Verified against the released bundle with a
valid-baseline control.

Two observations follow, and the second is the point of this report:

- The check was added **voluntarily**. ISO mandates nothing here, so an implementer chose to
  enforce a requirement the standard does not state.
- It keys on **`elementIdentifier`**, not `digestID`. A different implementer closing the
  same gap might reasonably key on `digestID`, or on the item bytes, and reach different
  accept/reject decisions for the same credential.

This is the fragmentation a normative statement prevents. One lineage now enforces
uniqueness; two do not; and the one that does has chosen one of several defensible
interpretations. Interoperability between conformant wallets and conformant verifiers is
exactly what both the ARF and HAIP exist to secure.

### Corroboration that §9.3 reads as described

The standard is paywalled, so the procedure was confirmed from three independent public
sources that reproduce it: pyMDOC-CBOR's `docs/DIAGN-VALIDATE.md` (quotes the numbered
procedure verbatim), walt.id's verifier documentation (enumerates the same steps), and
UIDAI's Aadhaar mdoc specification. None mentions duplicates.

### Recommendation

State a uniqueness requirement for presented `IssuerSignedItem`s as explicitly as RFC 9901
§7.3 does for Disclosures — and say **which** key it applies to (`digestID`,
`elementIdentifier`, or both), because implementations are already diverging on that choice.

---

## Submission A — email to `EC-VULNERABILITY-DISCLOSURE@ec.europa.eu`

**Subject:** Specification gap in ISO/IEC 18013-5 §9.3 referenced by the ARF — no uniqueness requirement for presented IssuerSignedItems

Dear Vulnerability Disclosure team,

I am reporting a specification-level finding rather than an exploitable vulnerability in a
deployed system. I am sending it here because your Vulnerability Disclosure Policy names the
Architecture and Reference Framework explicitly in its Scope. If another team owns this, I
would be grateful if you could redirect it, and I am happy to resubmit anywhere you prefer.

**Summary.** ISO/IEC 18013-5 — referenced normatively by the ARF at
`docs/main/10-references.md` and used throughout `docs/main/06-trust-model.md` — specifies a
five-step verifier procedure in §9.3 that imposes no uniqueness requirement on presented
`IssuerSignedItem`s. A byte-identical repeat satisfies step 3, so a verifier that accepts it
appears conformant. Where two digest-valid items share an `elementIdentifier`, every
implementation tested resolves last-wins, so two conformant verifiers can deliver different
values for the same attribute from the same signed credential, with no signature failure.

SD-JWT VC, the other format the ARF mandates, does not have this gap: RFC 9901 §7.3 requires
that a digest match at most one disclosure, and all three implementations tested enforce it.

**Evidence.** Measured by differential testing across four mdoc implementations in three
independent lineages and three languages — pyMDOC-CBOR (Python), the `@auth0/mdl` →
`@owf/mdoc` line (TypeScript), and SpruceID's `isomdl` (Rust). As of 2026-09-16 none
rejected a repeat. On that same day `@owf/mdoc` 0.8.0 shipped a check voluntarily, keyed on
`elementIdentifier` — evidence that implementers recognise the gap and are closing it
unilaterally, in one of several defensible ways.

**Why it matters for the ARF.** Wallet/verifier interoperability is an ARF objective. An
invariant left unstated, which implementers are now filling in differently, is a direct
interoperability and security risk for the ecosystem the ARF governs.

**Recommendation.** That the ARF raise this with ISO SC17/WG10, and in the interim consider
stating the expected verifier behaviour itself, specifying which key the uniqueness applies
to.

I can supply a reproducible test corpus and proofs of concept on request. This work will be
described in an academic paper; I am glad to share the relevant text in advance and to
correct anything you consider inaccurate.

**Naming consent:** [TO BE COMPLETED BY THE REPORTER — the VDP asks whether you agree to be
named publicly as the discoverer.]

Aditya Rekhe — adityarekhe1030@gmail.com

---

## Submission B — issue for `openid/OpenID4VC-HAIP`

**Title:** ISO 18013-5 states no uniqueness requirement for presented IssuerSignedItems, while RFC 9901 §7.3 does — HAIP could close the asymmetry

HAIP profiles both SD-JWT VC and ISO mdoc (§"ISO Mobile Documents or mdocs (ISO/IEC 18013
and ISO/IEC 23220 series)"), and already constrains mdoc presentation behaviour — for
example, requiring that each ISO mdoc be returned in a separate `DeviceResponse`. This is a
case where a similar profile-level statement would resolve a normative asymmetry between the
two formats. It is the same genre as #374.

**The asymmetry.** RFC 9901 §7.3 requires that a digest "MUST match at most one disclosure",
and all three SD-JWT implementations tested enforce it. ISO/IEC 18013-5's §9.3 procedure has
five steps — DS certificate, `IssuerAuth` signature, per-item digest equality, `DocType`
match, `ValidityInfo` — and none constrains repetition. A byte-identical repeated
`IssuerSignedItem` *satisfies* step 3, since its digest does equal the MSO digest. The CDDL
matches: `DigestIDs = { + DigestID => Digest }` is a map on the MSO side, while the presented
side is an array.

**Measured consequence.** Across four mdoc implementations in three independent lineages
(pyMDOC-CBOR, the `@auth0/mdl`→`@owf/mdoc` line, SpruceID's `isomdl`), none rejected a
repeat as of 2026-09-16. Where two digest-valid items share an `elementIdentifier` under
distinct `digestID`s, resolution is **last-wins** in every implementation that returns a
payload — so two conformant verifiers can surface different values for the same attribute
from the same signed credential, with no signature failure.

**Why now.** On 2026-09-16 `@owf/mdoc` 0.8.0 began rejecting duplicates, keyed on
`elementIdentifier`. The check was added voluntarily, absent any ISO requirement. That is
the fragmentation worth pre-empting: another implementer could as reasonably key on
`digestID` or on the item bytes, and reach a different decision on the same credential.

**Suggested change.** A normative statement in the mdoc section that a verifier MUST reject
a `DeviceResponse` in which two `IssuerSignedItem`s within a namespace share a `digestID` or
an `elementIdentifier` — mirroring RFC 9901 §7.3 — and explicitly naming which key applies,
since implementations are already diverging on that choice.

Happy to supply the test corpus. (Filed after signing the IPR Contribution Agreement.)
