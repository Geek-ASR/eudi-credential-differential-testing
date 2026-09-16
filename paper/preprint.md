# Do Verifiers Agree? A Differential Security Analysis of EU Digital Identity Credential Libraries

**Independent research · preprint · version 1.0.0 · 2026-09-17**

> **Status.** This is independent research released as a preprint and research artifact. It
> has **not** been peer-reviewed, and has **not** been submitted to or accepted at any
> academic venue. **No CVE identifiers have been assigned** to any finding described here.
>
> **Coordinated vulnerability disclosure is ongoing.** Advisories were sent privately to the
> affected maintainers before this release. Several of the defects below remain unfixed in
> the latest published version of the affected library. This public version therefore
> presents methodology, aggregate results and high-level descriptions of findings, and
> **withholds proof-of-concept code, archived attack artifacts, and the implementation
> detail that would materially enable exploitation of an unfixed release** (§11).
>
> No finding, severity, figure or conclusion has been altered, softened or omitted for this
> version. What is withheld is construction detail, not evidence.
>
> All figures are regenerated from the archived run artifacts by `make reproduce`.

---

## Abstract (draft)

The EU Digital Identity Wallet will place verifiable credentials on hundreds of millions
of devices, secured by two mandated formats: SD-JWT-VC (JSON/JOSE) and ISO/IEC 18013-5
mdoc (CBOR/COSE). Their security rests almost entirely on *verifiers* enforcing a long
list of subtle validation rules. We present the first systematic differential and
adversarial security evaluation of the open-source libraries implementing these formats.
We contribute (i) a systematisation of 30 security-relevant validation rules across both
formats, (ii) a reproducible, containerisable differential-testing harness with a labelled
adversarial corpus of 40 cases spanning issuance artifacts and device-signed
presentations, (iii) an *enforcement taxonomy* that diagnoses **why** a
verifier failed to reject rather than merely scoring pass/fail, and (iv) twelve
evidence-backed defects across five libraries — two of which deliver attacker-controlled
claims to the relying party (a complete issuer-authenticity bypass, and a released crate
performing no data-element digest binding at all) — together with a **specification-level
asymmetry** between the two EU-mandated formats: RFC 9901 requires that a digest match at
most one disclosure and every SD-JWT library enforces it, whereas ISO 18013-5 states no
equivalent requirement and, at the time of measurement, no mdoc implementation across three
independent lineages enforced one — a uniformity broken mid-study, on 2026-09-16, when one
maintainer added the check *voluntarily*, absent any ISO requirement (§7.5). We find that neither
securing stack is uniformly safer: weaknesses cluster in *different* rule families, and
the decisive factor is API design rather than format choice.

## 1. Introduction

eIDAS 2.0 [eIDAS] obliges every member state to offer a digital identity wallet in 2026, and
Commission Implementing Regulation (EU) 2026/1731 [CIR2026-1731] fixes what those wallets
carry. It amends the four core EUDI Wallet implementing acts — (EU) 2024/2977, 2024/2979,
2024/2980 and 2024/2982 — and makes IETF SD-JWT VC [RFC9901, SD-JWT-VC] and ISO/IEC 18013-5
mdoc [ISO18013-5] the **two mandatory credential formats**, with technical specifications in
a new Annex II. These are not two options among many. They are the formats every European
wallet issues and every relying party must verify, which means a verifier that accepts a
forged credential is not an isolated application bug but an identity-fraud primitive at
population scale.

Security in these systems lives almost entirely in the verifier. A credential is a signed
object handed to the relying party by the very party with an incentive to alter it, so every
guarantee the format offers — that disclosed values are the issued ones, that the holder
possesses the bound key, that the algorithm was not downgraded, that the credential has not
expired, that the issuer is trusted, that unsigned envelope fields cannot contradict signed
ones — is realised only if the verifier performs the corresponding check. The specifications
say so. Whether implementations do is an empirical question, and it is the one this paper
asks.

It is not answered by conformance testing. The OpenID Foundation's own HAIP conformance
suite [HAIP] states that the credential formats are *"not exhaustively tested"*. Every
library we examine is, so far as we can determine, conformance-passing; twelve of the
behaviours we report are nonetheless failures to perform checks the specifications require.
Conformance establishes that an implementation can handle well-formed input correctly. It
does not establish that it rejects hostile input, and the gap between those two properties
is where credential-verification security actually lives.

**Contributions.** We contribute (i) a systematisation of 30 security-relevant validation
rules across both mandated formats, each anchored to a specific normative clause (§4);
(ii) a differential harness and an adversarial corpus of 40 cases spanning issuance
artifacts and device-signed presentations, run against seven independent library
implementations in three languages (§5, §6); (iii) an *enforcement taxonomy* that diagnoses
**why** a verifier failed to reject rather than merely scoring pass/fail, distinguishing a
missing mechanism from a mechanism left off by default (§5.3); and (iv) twelve
evidence-backed defects across five libraries, two of which deliver attacker-controlled
claims to the relying party, together with a specification-level asymmetry between the two
formats that we report to the standards bodies rather than to maintainers (§7.5). The
harness, corpus, oracle and proofs-of-concept are available as an artifact (§11).

## 2. Background

SD-JWT [RFC9901] layers selective disclosure over a JSON Web Signature [RFC7515] carrying a
JSON payload [RFC8259]: salted claim values are hashed into `_sd` digests under a declared
`_sd_alg`, revealed as Disclosures, and optionally bound to a holder key via a KB-JWT and a
`cnf` claim. SD-JWT-VC [SD-JWT-VC] profiles this for verifiable credentials, adding the
credential-type claim `vct`. Algorithm-policy pitfalls inherited from the JOSE family — the
`none` algorithm, RS/HS confusion — are catalogued in the JWT best-current-practice
[RFC8725].

ISO mdoc [ISO18013-5] takes an entirely different encoding path: CBOR [RFC8949] serialised
data elements, each digested into a Mobile Security Object whose `valueDigests` map is
signed as a COSE_Sign1 `issuerAuth` [RFC9052], with the issuer's X.509 chain carried in the
COSE **unprotected** header. Device binding is asserted separately through `DeviceAuth` over
a `SessionTranscript`. The two formats therefore share no encoding, no signature envelope
and no library ecosystem — which is what makes a cross-format comparison informative rather
than a restatement of one stack's properties.

Both are mandated for the EUDI Wallet [eIDAS, CIR2026-1731] and profiled together by
[HAIP] and the [ARF].

## 3. Threat model

Adversary is a malicious holder/presenter (and, for trust-anchor cases, a rogue issuer)
who can craft arbitrary credential bytes and choose the target verifier. Goal: cause a
conformant verifier to **accept** a presentation it must reject. Cryptographic primitives
are assumed sound; we attack protocol-level validation logic. Out of scope: wallet-app
device security, transport security, side channels.

## 4. Systematisation of validation rules (Table 1)

A differential oracle needs a ground truth. Ours is not majority vote across
implementations — which would silently bless a uniform ecosystem-wide omission, and this
study contains exactly such a case (§7.5) — but a per-rule reading of the specifications.
Table 1 (`paper/validation-rules.md`) enumerates **18 SD-JWT-VC rules and 12 mdoc rules**.
Each row states the obligation in the verifier's voice, cites the clause imposing it, and
names the mutation operators that violate it. Every test case in the corpus descends from
exactly one row, so a failure identifies not merely that an implementation disagreed with
its peers but **which normative requirement went unenforced**.

Building the table this way makes coverage auditable in both directions. Reading down the
rules shows which obligations are exercised; reading across to the operator column shows
which are not, and why. **Four** entries are deliberately marked *n/a* rather than left open
as future work, and the distinction matters for how the results should be read. SD-8 (decoy
digests must not resolve to claims) is unreachable by testing: decoys are random values, so
resolving one requires a SHA-256 preimage. SD-15, MD-9 and MD-11 are encoding attacks —
non-canonical base64url, non-canonical CBOR, integer and length bounds — that these formats
neutralise by construction, because every Disclosure byte is covered by its `_sd` digest and
every `IssuerSignedItem` by an MSO `valueDigest`. Any re-encoding therefore changes a digest
and collapses into SD-5 or MD-4 rather than forming a distinct attack. Their absence is a
property of the formats, not a gap in our coverage, and we mark them explicitly so that a
reader can tell the two apart.

The rules divide into six families that recur across both formats despite their disjoint
encodings: signature and algorithm policy, digest binding, holder binding and freshness,
issuer trust anchoring, validity windows, and the treatment of unsigned data. That
recurrence is what makes a cross-format comparison meaningful rather than a restatement of
one stack's idiosyncrasies, and §7.5 uses it to ask where the two specifications impose
genuinely different obligations.

## 5. Methodology

### 5.1 Harness
Python orchestrator; each library behind a uniform adapter contract (in-process or
subprocess). Every adapter reports accept / reject / error plus evidence and, on accept,
the claims delivered to the relying party.

### 5.2 Oracle and content assertions
Each case carries a ground-truth label anchored to a spec clause. A **content oracle**
asserts on *attacker-controlled* values only: this distinguishes real claim forgery from
lenient parsing where the bad disclosure is merely dropped. Asserting on legitimate values
mislabels leniency as forgery — a mistake we made and corrected.

### 5.3 Enforcement taxonomy
CLAIM-FORGERY › MISSED-CHECK › DEFAULT-OFF › NO-MECHANISM, with **realized impact
outranking cause**. Two strictness figures are reported (default-config and
mechanism-adjusted) because one number cannot be fair across APIs of different surface
area. A check computable **from the token alone** (`exp`, `sd_hash`, `typ`, `_sd_alg`,
digests) needs no API surface, so skipping it is a defect; a check needing
**caller-supplied** values (`aud`, `nonce`, max-age) is a capability gap when
unparameterised.

### 5.4 Validity safeguards
- **Provenance/lineage check:** `@animo-id/mdoc` is *"based on"* auth0/mdl, so it is a
  derivative and excluded from agreement statistics — otherwise a shared-ancestry bug
  would masquerade as independent confirmation.
- **Valid-baseline gate:** no conclusion is drawn from an adapter until it accepts the
  valid baseline. This caught three separate harness defects.
- **Lifecycle mismatch:** pyMDOC-CBOR verifies an issuer-signed document while
  @auth0/mdl verifies a DeviceResponse; we compare only the ISSUER_AUTH and
  DATA_INTEGRITY assessment categories.
- **Unrepresentable configurations** are skipped, not scored (@auth0/mdl cannot verify
  without trust anchors).

## 6. Implementations under test

| Library | Format | Language | Independent? |
|---|---|---|---|
| `@sd-jwt/core` 0.20.1 | SD-JWT-VC | TS | yes |
| `sd-jwt-python` 0.10.4 | SD-JWT-VC | Python | yes |
| `@meeco/sd-jwt` 1.2.4 | SD-JWT-VC | TS | yes (distinct from @sd-jwt/*) |
| `pymdoccbor` 1.4.0 | mdoc | Python | yes |
| `@auth0/mdl` 3.0.1 | mdoc | TS | yes — but **archived/deprecated** |
| `@owf/mdoc` 0.7.0 | mdoc | TS | successor to `@auth0/mdl` (shared lineage) |
| `isomdl` 0.2.0 | mdoc | Rust | **yes — independent third lineage (SpruceID)** |
| ~~`@animo-id/mdoc`~~ | mdoc | TS | **no — derivative of @auth0/mdl** |

`auth0-lab/mdl` is archived; its README directs users to
`openwallet-foundation-labs/mdoc-ts` (npm `@owf/mdoc`). We therefore test the successor as
well, so the mdoc findings cannot be dismissed as artifacts of an abandoned codebase.
Because the successor descends from `@auth0/mdl`, we do **not** count it as independent
confirmation of auth0's behaviour; it is included to establish *currency* and to track
remediation, and the independent-implementation pair for mdoc remains
pyMDOC-CBOR vs the auth0/owf lineage.

We evaluated and **rejected** Authlete's Java `sd-jwt` as a fourth SD-JWT data point: it
is a building-block library that delegates JWS verification to Nimbus, so wrapping it
would measure our own integration rather than the library's enforcement policy. A Go or
Rust verifier remains the right fourth implementation — it would also test the
duplicate-JSON-key result against a different parser convention — but no such toolchain
was available. **Stated as a limitation, not omitted.**

## 7. Results

### 7.1 Strictness (40 cases)

| Adapter | Default config | Mechanism-adjusted |
|---|---|---|
| `@auth0/mdl` 3.0.1 | **10/10 (100%)** | **10/10 (100%)** |
| `@sd-jwt/core` 0.20.1 | 19/21 (90%) | **19/19 (100%)** |
| `@owf/mdoc` 0.7.0 | 7/8 (88%) | 7/8 (88%) |
| `sd-jwt-python` 0.10.4 | 16/21 (76%) | 16/19 (84%) |
| `pymdoccbor` 1.4.0 | 6/9 (67%) | 6/7 (86%) |
| `@meeco/sd-jwt` 1.2.4 | 13/21 (62%) | 13/17 (76%) |
| `isomdl` 0.2.0 | 2/6 (33%) | 2/6 (33%) |

Both columns are computed from the archived run artifacts (`results/results.json` against
`results/cases.json`), not maintained by hand. **Two implementations reach 100% when
adjusted**: `@auth0/mdl`, which has no capability gaps at all, and `@sd-jwt/core`, which
enforces every check its API can express. That pairing is the clearest statement of this
paper's central claim — neither format is inherently safer, and the libraries that score
best are the ones whose APIs force the security decision rather than offer it.

Denominators differ by adapter for two reasons, both deliberate. Cases whose expectation is
**AMBIGUOUS are reported but never scored** (4 of 40), so the duplicate-`digestID` case
scores against nobody once it is reclassified as a specification gap (§7.5) — which is why
every mdoc denominator is one lower than an earlier draft of this table reported. And
operators a library's API cannot express are **skipped rather than failed**, so an adapter
is never penalised for a check no implementation in its ecosystem offers.

The two columns diverge most where an API simply cannot express a check. Adding one case
that no SD-JWT library can perform (credential-type enforcement, §7.5) lowers every
default-config score while leaving the mechanism-adjusted scores untouched — which is the
intended behaviour, since a library should not be penalised for lacking an API that no
implementation in the ecosystem offers.

### 7.2 Twelve evidence-backed defects
Numbering follows `disclosure/REPORTS.md`, which is the authoritative record because the
advisories are written against those IDs. IDs are **retired in place, never renumbered**, so
a withdrawn ID is struck rather than reused and every cross-reference stays valid. Six
reports are drafted and routed by each project's own published security policy; delivery
status is tracked per report in `disclosure/`, and is reported in §11 rather than here,
since disclosure outcomes are not results.

| ID | Library | Defect | Class |
|---|---|---|---|
| D-1 | pyMDOC-CBOR | no issuer trust-anchor validation by default | **CLAIM-FORGERY** |
| D-2 | pyMDOC-CBOR | MSO `validityInfo` never checked | MISSED-CHECK |
| D-3 | sd-jwt-python | unreferenced disclosures silently dropped (no KB) | MISSED-CHECK |
| D-4 | @meeco/sd-jwt | KB-JWT `typ` never validated | MISSED-CHECK |
| D-5 | @meeco/sd-jwt | unregistered `_sd_alg` accepted | MISSED-CHECK |
| D-6 | sd-jwt-python | `exp`/`nbf` never enforced (acknowledged by a `TODO` in the source) | MISSED-CHECK |
| D-7 | @meeco/sd-jwt | KB-JWT `sd_hash` never validated | MISSED-CHECK |
| D-8 | @meeco/sd-jwt | `exp` never enforced | MISSED-CHECK |
| ~~D-9~~ | pyMDOC-CBOR | ~~duplicate `digestID` accepted~~ — **withdrawn** (§7.5) | — |
| ~~D-10~~ | @auth0/mdl | ~~duplicate `digestID` accepted~~ — **withdrawn** (§7.5) | — |
| D-11 | pyMDOC-CBOR | unsigned-envelope `docType` contradicting the signed MSO | MISSED-CHECK |
| ~~D-12~~ | @owf/mdoc | ~~duplicate `digestID` accepted~~ — **withdrawn** (§7.5) | — |
| D-13 | @owf/mdoc | unsigned-envelope `docType` contradicting the signed MSO | MISSED-CHECK |
| D-15 | isomdl | released crate performs no value-digest binding | **CLAIM-FORGERY** |
| D-16 | isomdl | MSO `validityInfo` never checked | MISSED-CHECK |
| ~~D-9/D-10/D-12/D-14~~ | *(four libraries)* | ~~duplicate `digestID`~~ — **withdrawn**, reclassified as a specification gap (§7.5) | — |

IDs count (library, defect) pairs and are **retired in place, never renumbered**, so
cross-references in earlier advisories stay valid. Four IDs were withdrawn during review:
duplicate-`digestID` acceptance turns out to be *conformant* under ISO 18013-5 §9.3, so it
is a specification gap rather than four library defects (§7.5). One consequence is worth
stating plainly: **`@auth0/mdl` ends the study with no defects at all** — the archived
library is the strictest mdoc implementation we tested.

D-11/D-13 are rejected only by that same archived `@auth0/mdl`: on the envelope-`docType`
check the deprecated library is stricter than its maintained replacement.

**D-1 is the clearest case the taxonomy exists to describe.** Presented with an mdoc minted
by an entirely unrelated, self-signed issuer, `pymdoccbor` reports the credential as verified
— and hands the caller the attacker's chosen claim values, including an age assertion.
The verifier's own word and its payload contradict each other, which is precisely what a
decision-only oracle cannot see. The same library rejects the same document when trust
anchors are supplied, so the mechanism is present and correct;
what fails is the default. Under the taxonomy this is DEFAULT-OFF as *cause* and
CLAIM-FORGERY as *realized impact*, and impact outranks cause: a caller who invokes
`verify()` without reading the signature of its optional parameter receives forged claims
with no error and no warning. `classify()` labels it CLAIM-FORGERY; every other defect below
is MISSED-CHECK.

**D-3 shows why the corpus splits KB-present from KB-absent variants**, and it is the
methodological point §5.2 argues for, borne out. On `sdjwt/unmatched-disclosure/nokb`,
`@sd-jwt/core` rejects (*"Unreferenced disclosure(s) detected"*) and the independently
authored `@meeco/sd-jwt` rejects (*"One or more Disclosures were not referenced by
digest"*), while `sd-jwt-python` accepts with `reason: "verified"`. On the **`/kb` variant of
the same attack**, sd-jwt-python rejects — but with *"Invalid digest in KB-JWT"*, not a
disclosure error. The key-binding hash catches the tampering incidentally, masking a broken
`_sd` path that is still broken. A corpus testing only KB-present presentations would have
scored this library as correct. We therefore report D-3 at medium severity and explicitly
**not** as forgery: the content oracle confirms the attacker's value never enters the
verified payload, which contains only legitimate claims.

**D-2, D-6 and D-8 are the same omission in three libraries**, and each is computable from
the credential alone. `pymdoccbor` accepts an mdoc whose MSO `validityInfo.validUntil` lies
in 2021; `sd-jwt-python` and `@meeco/sd-jwt` both accept a credential whose `exp` passed 24
hours earlier — visible in the returned payload, which carries `exp` as a claim the verifier
read and disregarded. No caller-supplied value is needed to make this decision, so under
§5.3 these are defects rather than capability gaps. sd-jwt-python's source states the
position outright: a `TODO` comment on the verification path records the omission as known.

**D-4, D-5 and D-7 concentrate in `@meeco/sd-jwt`** and, with the `aud` and `nonce` results
of §7.3, form the key-binding cluster described there. D-7 is the most consequential: the
KB-JWT is verified as a signature but never checked against the content it is supposed to
bind, so altering which disclosures are presented after the KB-JWT was signed does not cause
rejection. D-4 is a defined-but-unused constant: the published package exports the required
`typ` header value and never consults it on the verification path — the library knows the
value, ships it, and does not use it. D-5 accepts an unregistered `_sd_alg` identifier by
silently falling back to SHA-256 rather than rejecting it.

*(Per-symbol and per-file detail for D-4, D-5 and D-7 is withheld from this public version
pending completion of coordinated disclosure; see §11.)*

A pattern worth stating plainly: **in every one of these eight cases the issuer signature
verified correctly.** None of these libraries has a cryptographic flaw. What they omit are
the obligations layered around the signature — what it covers, who it was issued to, when it
expires, whether the issuer is trusted at all. §7.3 shows the same division quantitatively:
issuer-signature verification diverges in 0 of 6 cases across both formats.

D-15 is the study's second claim-forgery. `isomdl` 0.2.0 — the only crate ever published,
from 2025-10-09 — verifies the COSE_Sign1 over the MSO and performs no binding between the
signed digests and the data elements actually presented, so altered element values and
elements that were never issued are both accepted and delivered to the relying party.
Upstream repaired this on `main` in July 2026 ("Fix digest verification") and has **not
released it**; a build pinned to that commit rejects the same inputs. The defect is
therefore not a design disagreement but an unshipped fix, and the remediation is publication
rather than engineering.

*(The specific construction is withheld from this public version: at the time of writing the
affected release remains the only one available, and the fix is unpublished. See §11.)*

**Released code, not `main`.** Reading `mdoc-ts`'s `main` branch suggested both defects
were already fixed. They were not: at the time of measurement those changes sat beside 20
unreleased `.changeset` files and appeared in no published version, and `@owf/mdoc` 0.7.0
(then npm `latest`) accepted both inputs. The alpha rejected the duplicate
("Namespace … must not include multiple elements with the same element identifier") but
still accepted the envelope mismatch, because its new docType check sits on the
device-response verification path behind a device-authentication step that an issuer-signed
artifact cannot reach.

**That prediction was then tested by events.** `@owf/mdoc` **0.8.0 was published on
2026-09-16**, during the study, and we re-ran both cases against the *released* bundle with
a valid-baseline control that both versions accept, so neither configuration is degenerate.
The alpha's behaviour carried into the release exactly as predicted: 0.8.0 now **rejects**
the duplicate `elementIdentifier` (`DATA_INTEGRITY: Namespace … must not include multiple
elements with the same element identifier`) and still **accepts** the envelope `docType`
mismatch. The structural cause is confirmed in the published artifact: the check is placed
inside the device-response verification routine, *after* device authentication, while the
issuer-signed verification routine — the one an issuer-signed presentation actually executes
— performs no `docType` comparison at all. D-13 thus survives its own
remediation: the fix shipped and the defect remained, because the check was placed on a
path that issuer-signed presentations never reach. We report status against published
artifacts and treat source reading as a hypothesis to be tested, never as evidence of
remediation — a discipline that here produced a falsifiable prediction which the vendor's
own release confirmed.

### 7.3 Cross-implementation divergence (RQ1)

Divergence is the differential signal: where implementations of the same specification
disagree about the same bytes, at least one is wrong. Across 122 (case, adapter) pairs we
observe three distinct shapes of disagreement, and they carry different evidential weight.

**Lone outliers** are the strongest signal, because two independent implementations agreeing
against a third is hard to explain except as a defect in the third. `sd-jwt-python` is the
lone outlier (1 of 3) on unreferenced disclosures: both `@sd-jwt/core` (*"Unreferenced
disclosure(s) detected"*) and the independently developed `@meeco/sd-jwt` (*"One or more
Disclosures were not referenced by digest"*) reject them as RFC 9901 §7.3 requires, while
sd-jwt-python silently drops them and accepts. The two rejecting libraries share no code and
no authorship, so the agreement is not a common-ancestor artifact — a property we checked
explicitly, and the reason `@animo-id/mdoc` was excluded from the study as a derivative of
`@auth0/mdl` (§6).

Counting lone-accepts per implementation orders the three SD-JWT libraries cleanly:
`@sd-jwt/core` **0**, `sd-jwt-python` **2**, `@meeco/sd-jwt` **5**. Meeco accepts eight
reject-expected cases in all, but only five of those are divergences; the other three are
cases its peers also accept, and we separate them deliberately, because a shared acceptance
is evidence about the ecosystem rather than about the library.

The five are `sdjwt/drop-disclosure-after-kb`, `sdjwt/kb-wrong-aud`, `sdjwt/kb-wrong-nonce`,
`sdjwt/kb-wrong-typ` and `sdjwt/sd-alg-unregistered`. **Four of the five fall in a single
rule family, key-binding**, which is a more specific claim than a general thinness: the
KB-JWT is accepted as proof of possession without checking what it is bound to (`sd_hash`),
who it was issued for (`aud`), whether it is fresh (`nonce`), or what type it claims to be
(`typ`). Signature verification is performed; the surrounding obligations are not.

Divergence also runs the other way, and that case is the more uncomfortable one.
`@auth0/mdl` is the lone *rejecter* on the envelope-`docType` check: of the three mdoc
implementations that can express the test — `isomdl`'s `IssuerSigned` carries no envelope
`docType`, so for it the comparison is structurally unrepresentable rather than skipped —
the archived, deprecated library rejects while both maintained ones accept (D-11, D-13).
Being in the majority is therefore not evidence of correctness, which is exactly why the
oracle is anchored to specification clauses rather than to peer agreement.

**Uniform behaviour** is the third shape, and it is the one a differential method is worst
at interpreting on its own. Where every implementation agrees, a majority-vote oracle
reports nothing — yet uniformity can mean the specification is silent rather than that the
behaviour is right. Meeco's three *shared* acceptances are precisely these: `kb-stale-iat`
and `vct-mismatch`, where no SD-JWT library offers the parameter the check would need, and
`expired-credential`, which sd-jwt-python also accepts. All three SD-JWT libraries accept a
credential asserting an unexpected `vct` because none exposes an expected-`vct` parameter at
all — a uniform *capability* gap, which the mechanism-adjusted column of §7.1 exists to
separate from a uniform failure. And no mdoc implementation rejected a duplicate
`IssuerSignedItem`, which turned out to track the specification rather than the code, and
became the specification-level finding of §7.5 only once we read the clause instead of the
consensus.

Divergence by rule family is uneven, and the pattern bears directly on RQ1. Counting cases
in which at least two implementations disagree:

| Format | Rule family | Diverged |
|---|---|---|
| SD-JWT-VC | key-binding | 4 / 7 |
| SD-JWT-VC | disclosure-digest | 2 / 6 |
| SD-JWT-VC | `_sd_alg` | 1 / 1 |
| SD-JWT-VC | validity | 1 / 1 |
| SD-JWT-VC | issuer-signature | 0 / 5 |
| SD-JWT-VC | credential-type | 0 / 1 |
| mdoc | value-digest | 3 / 3 |
| mdoc | envelope | 1 / 1 |
| mdoc | validity | 1 / 1 |
| mdoc | trust-anchor | 0 / 3 |
| mdoc | issuer-signature | 0 / 1 |
| mdoc | device-auth | 0 / 2 |

Two observations follow. First, **issuer-signature verification is where everyone agrees** —
0/5 for SD-JWT and 0/1 for mdoc. The cryptographic core is not where these libraries fail;
the obligations layered around it are. Second, each format's disagreements concentrate in a
*different* family: SD-JWT within key-binding, mdoc within value-digest. That mdoc figure is
the consequential one, because value-digest binding is what makes a disclosed element
attributable to the issuer at all — it is the family containing D-15, the study's second
claim forgery, where a released crate performs no such binding whatsoever.

Notably, **mdoc trust-anchoring shows no divergence (0/3)** despite containing D-1, the
other claim forgery. All the mdoc implementations behave alike there; what differs is
whether the safe behaviour is the *default*, which a decision-only oracle cannot see and
which the enforcement taxonomy of §5.3 exists to capture. Neither format produces a broad
spread of disagreement across all families, which argues against the intuition that one
stack is simply less mature, and for the reading developed in §7.5: the failure modes each
format *permits* differ structurally, and API design decides which of them occur.

### 7.4 Negative results (they bound the claims)

A differential study that reports only failures invites the suspicion that it found what it
went looking for. These are the cases where implementations behaved correctly, and they
constrain how far the positive results generalise.

**Encoding attacks are neutralised by construction, not by diligence.** Every Disclosure
byte is covered by its `_sd` digest and every `IssuerSignedItem` by an MSO `valueDigest`, so
re-encoding changes a digest and collapses into SD-5 or MD-4 rather than forming a distinct
attack. This is a property of the formats; a verifier earns no credit for it, which is why
SD-15, MD-9 and MD-11 are marked *n/a* in Table 1 rather than counted as passes.

**The unsigned COSE `x5chain` header is the one genuinely unsigned region of an mdoc, and
all four mdoc implementations reject its removal** — `@auth0/mdl`
(`ISSUER_CERTIFICATE_VALIDITY: no applicable certificate`), `isomdl` (*"no x5chain in
issuerAuth unprotected header"*), `@owf/mdoc` (`CoseCertificateNotFoundError`) and
`pymdoccbor` (`verify() returned False`). Four independent implementations, four distinct
error paths, one correct outcome. This is the ecosystem's clearest unanimous success, and it
matters for interpreting D-11/D-13: these libraries do not ignore unsigned data as a class.
They reject a *missing* certificate chain while accepting a *contradictory* envelope
`docType`, which locates the gap in the specific cross-check rather than in general
carelessness about unsigned fields.

**Device authentication behaves correctly.** A device-signed `DeviceResponse` verifies; one
replayed against a different `SessionTranscript` (MD-7) and one signed by a different device
key (MD-6) are both rejected. The verifier reports the *same* assessment for both
(`DEVICE_AUTH/DEVICE_SIGNATURE_VALIDITY`), because the `SessionTranscript` is an input to
the device signature — one check covers both attack shapes. We report this as a
single-implementation result: only `@auth0/mdl` exercises this family, since `pymdoccbor`
performs no device authentication at all (§9), so it bounds nothing about the other three.

**The duplicate-JSON-key case is a genuine ambiguity, not a defect.** All three SD-JWT
libraries accept it, and all three return the *identical* payload — `address: {city:
"Munich"}`, the last-wins resolution — so there is no divergence to adjudicate. RFC 8259
permits but does not define behaviour for duplicate names, and the case is labelled
AMBIGUOUS: reported, never scored. Its value is as a negative control on our own method. A
majority-vote oracle would report nothing here and be right; it would also report nothing on
the duplicate-`digestID` case of §7.5 and be wrong. Only the specification-anchored oracle
distinguishes the two, which is the argument of §4 stated as a result.

### 7.5 RQ4 — JOSE vs COSE
SD-JWT-VC forces the verifier to supply the issuer key out-of-band, so trust is
structurally unavoidable. mdoc carries the DS certificate in-band, which *permits*
anchor-less verification — pyMDOC-CBOR takes that option by default (yielding D-1), while
@auth0/mdl makes anchors mandatory and chain validation opt-*out*. **The format enables
the failure mode; the API decides whether it occurs.**

A second, sharper asymmetry concerns **duplicate detection**, and it is the clearest
*specification-level* result in this study. RFC 9901 §7.3 states that a digest "MUST match
at most one disclosure", and **all three** SD-JWT libraries enforce it. ISO 18013-5 states
no equivalent: its §9.3 validation procedure enumerates five steps — validate the DS
certificate, verify the `IssuerAuth` signature, recompute each returned item's digest and
check equality against the MSO, verify the MSO `DocType` matches the `Documents` structure,
and validate `ValidityInfo` — none of which constrains repetition. A byte-identical
duplicate **satisfies step 3**, because its digest does equal the corresponding MSO digest.
And **no mdoc implementation we tested rejected one** — a statement that must now carry its
date.

**The uniformity broke during the study, and the manner of its breaking strengthens the
finding.** On 2026-09-16 `@owf/mdoc` published 0.8.0, which rejects the byte-identical
duplicate (`DATA_INTEGRITY: Namespace … must not include multiple elements with the same
element identifier`) where 0.7.0 accepted it; we verified this against the released bundle
with a valid-baseline control that both versions accept. Two things follow. First, the
empirical claim is now dated: as of 2026-09-16 one of the three lineages does enforce
duplicate detection in its current release. Second, and more importantly, it was added
**voluntarily** — ISO 18013-5 still mandates no such check, so a maintainer implemented a
requirement the standard does not state. That is not a counter-example to the specification
gap; it is independent evidence that implementers recognise the gap and are closing it
unilaterally, which is precisely the fragmentation a normative statement would prevent.
Note also what the fix keys on: `elementIdentifier`, not `digestID`. A digest-valid repeat
under a *distinct* identifier remains unaddressed in every implementation tested.

We report this as a specification gap rather than as four library defects, and the
correction is worth stating because we initially got it wrong. Our oracle labelled the case
MUST-REJECT citing a clause we had never verified, and filed four advisories against
maintainers who were in fact behaving conformantly; those IDs (D-9/D-10/D-12/D-14) are
withdrawn. Three independent sources that enumerate the ISO procedure — pyMDOC-CBOR's
`docs/DIAGN-VALIDATE.md`, which reproduces it verbatim; walt.id's verifier documentation;
and UIDAI's Aadhaar mdoc specification — contain no uniqueness step between them.

The evidential force comes from *where* the uniformity sits. `@owf/mdoc` descends from
`@auth0/mdl`, so those two alone would evidence currency rather than independence; adding
SpruceID's Rust `isomdl` gives a genuinely independent third lineage, and the behaviour is
identical across all three, in three languages, by three teams.

The decisive observation is that isomdl accepts it *even where the rest of its checking is
sound*. At a pinned `main` commit (post-"Fix digest verification"), isomdl correctly
rejects forged element values, injected elements, conflicting `digestID`s and expired
MSOs — 7 of 8 scored cases — and still admits the byte-identical duplicate. Its digest
verification looks each presented item up against the MSO's committed digests but keeps
**no record of which `digestID`s have already been consumed**, and the presented-side
structure is a sequence rather than a map, so repeats are structurally permitted. The same
omission thus arises independently in three codebases, in three languages, written by three
teams — behaviour tracking the *specification* rather than any codebase, which is what
distinguishes a specification-level gap from a coding slip, and makes the case that ISO
18013-5 should state the uniqueness requirement as explicitly as RFC 9901 §7.3 does for
disclosures. The CDDL corroborates the mechanism: `DigestIDs = { + DigestID => Digest }` is
a map on the MSO side, so uniqueness holds there structurally, whereas the presented side
is an array, permitting repeats exactly where the verifier must decide.

One construct-validity limit bounds the claim. Our repeat duplicates `digestID` **and**
`elementIdentifier` simultaneously, so it cannot alone say which invariant a library fails
to enforce; and a pure `digestID`-only duplicate that still passes digest binding is
impossible by construction, since matching the MSO digest requires identical bytes. We
therefore added a complementary issuer-side case (MD-5c) in which two *digest-valid* items
share an `elementIdentifier` under distinct `digestID`s, which separates the two
invariants. **All four mdoc implementations accept it** at the versions under study, and
each that reports a payload surfaces the *second* value — `given_name: "Mallory"` rather
than the legitimate `"Alice"` — so resolution is last-wins and the later commitment reaches
the relying party. The gap therefore spans both invariants, not merely the conflated
repeat: at the time of measurement neither `digestID` nor `elementIdentifier` uniqueness
was enforced anywhere in the released ecosystem.

That last clause is dated deliberately, because it stopped being true during the study.
`@owf/mdoc` **0.8.0, published 2026-09-16**, adds an `elementIdentifier`-uniqueness check
on the issuer-signed path and rejects MD-5c — verified against the released bundle with a
control. The counter-example therefore moved from unreleased to released while we watched,
which is precisely the point: the gap between the two ecosystems is one of release
engineering as much as of specification, and it closes one library at a time. `digestID`
uniqueness remains unenforced everywhere.

A third asymmetry follows from where each format puts *unsigned* data. mdoc's response
envelope repeats `docType` outside the signed MSO, creating the classic "unsigned field
contradicts signed field" shape: @auth0/mdl cross-checks the two and refuses a mismatch,
while pyMDOC-CBOR accepts it (D-11). SD-JWT-VC has no comparable duplicated-unsigned
surface — its compact serialisation places everything security-relevant under either the
issuer signature or a digest. Structurally, the COSE encoding's richer envelope buys
flexibility at the cost of more unsigned territory that every verifier must remember to
reconcile.

That structural difference does not make SD-JWT-VC safe on credential type; it relocates
the risk, and we measured this rather than inferring it. `vct` sits inside the signed
payload, so no signed/unsigned contradiction is possible — but **no SD-JWT library we
tested offers an expected-`vct` parameter at all** (`@sd-jwt/core`'s `VerifierOptions`
contains no type field; `@meeco/sd-jwt` never mentions `vct`; `sd-jwt-python` has no
handling), and all three accept a validly-signed credential asserting an unrelated type,
surfacing `vct` for the caller to inspect. The failure modes are therefore complementary:
mdoc risks a verifier **trusting the wrong copy** of a duplicated field, while SD-JWT-VC
risks a verifier **checking no copy at all**. Both ultimately delegate credential-type
enforcement to the relying party — something profile authors (HAIP, the eIDAS ARF) should
state explicitly rather than leave implicit.

## 8. Discussion and recommendations

**For implementers.** Fail closed when trust anchors are absent rather than warning and
proceeding (D-1). Enforce `exp`/`nbf` and MSO `validityInfo` unconditionally — both are
computable from the credential alone and need no caller input (D-2, D-6, D-8). Bind the
key-binding proof to the content actually presented by recomputing `sd_hash` (D-7). Reject
unreferenced disclosures (D-3/D-4) and repeated ones. On the mdoc side, note that the
corresponding uniqueness check is **not** currently required of you: ISO 18013-5 mandates
nothing equivalent to RFC 9901 §7.3, so omitting it is conformant and we report it as a
specification gap rather than as a defect (§7.5). We nonetheless recommend it as
defence-in-depth, and `@owf/mdoc` 0.8.0 added exactly such a check voluntarily during this
study — keyed on `elementIdentifier`. If you implement it, state which key you enforce,
because implementations are already diverging on that choice. Where a field appears both
signed and unsigned, either reconcile the two or
expose only the signed copy (D-11). Prefer mandatory parameters over optional ones: the
single strongest predictor of correct behaviour in our data is whether the API *forces* a
security decision, as `@auth0/mdl` does by requiring trust anchors in its constructor.

**For profile authors ([HAIP], eIDAS [ARF]).** Two obligations are currently left implicit and
are met by no library we tested: credential-type enforcement (`vct` / `docType`) and
key-binding freshness. Both require a caller-supplied expected value, so no library can
reasonably default them — which is precisely why a profile, rather than a library, must
mandate them. Stating them explicitly would close the largest remaining gap between what
the specifications assume a verifier does and what deployed verifiers actually do.

## 9. Limitations
Open-source libraries only; oracle labels encode our reading of the specs (AMBIGUOUS cases
reported separately); the paywalled ISO 18013-5 Annex D vectors were not used.

**The ISO §9.3 procedure is quoted second-hand.** ISO/IEC 18013-5 is paywalled, and the
specification-level finding of §7.5 turns on what its five-step validation procedure does
*not* say. We therefore reconstructed the procedure from three independent public sources
that reproduce it — pyMDOC-CBOR's `docs/DIAGN-VALIDATE.md`, walt.id's verifier
documentation, and UIDAI's Aadhaar mdoc specification — corroborated by `@owf/mdoc`'s own
source citing "18013-5 9.3.1 step 4" at the equivalent check. Three independent
reproductions agreeing is strong evidence, but it is not the standard itself, and a reader
with access should verify the negative directly. We flag this rather than cite the standard
as if consulted, because an argument from silence deserves a visible provenance.

**Decision-stability does not imply classification-stability.** Our reproducibility check
compared accept/reject decisions only, and reported 0 differing of 118 pairs — the corpus
size at that time, before it reached the 40 cases and 122 pairs reported here — while a latent
defect in one mutation operator was live: `forge_data_element` altered the element at list
position 0, but issuance does not preserve element order, so the case's content oracle —
which names a specific claim — matched only when the two coincided. The *decision* was
always stable; the *severity label* oscillated between CLAIM-FORGERY and MISSED-CHECK. It
stayed invisible because every other mdoc library rejects that input and therefore returns
no payload to assert on; isomdl 0.2.0 was the first to accept it. Fixed by targeting the
element by name. We report it because it bounds what our stability check certifies, and
because a harness that grades other implementations should disclose its own defects.

**isomdl caveats.** Its X.509 chain validation lives in a separate asynchronous
`ValidationRuleset` API that our adapter does not drive, so trust-anchor cases are skipped
rather than scored — wiring it would measure our integration rather than the library.
Its `IssuerSigned` carries no envelope `docType`, so the credential-type-confusion case is
structurally unrepresentable at that layer rather than failed. Device
authentication and SessionTranscript replay (MD-6/MD-7) are **single-implementation**
coverage: pyMDOC-CBOR performs no device authentication at all (the string `deviceAuth`
appears in none of its sources), which we treat as a scope property of a library aimed at
issuance artifacts rather than as a defect. The duplicate-key negative may not hold for
parsers with different conventions, and we could not obtain a fourth independent SD-JWT
verifier that owns its full validation chain.

**Results are a snapshot of a moving ecosystem, and it moved during the study.** Every
finding is pinned to the versions in §6, and that pinning is not a formality: `@owf/mdoc`
published 0.8.0 on 2026-09-16, mid-study, and it changed two results in opposite directions
— closing the duplicate-`elementIdentifier` gap while leaving D-13 live, because the shipped
check sits on a path issuer-signed presentations never reach (§7.2). Two consequences bound
what this paper claims. Any statement of the form "no implementation enforces X" is true as
measured and dated accordingly, never asserted as a standing property of the ecosystem. And
a reader reproducing this work against current releases should expect divergence from our
tables; `make reproduce` regenerates them, which is the intended way to check what has since
changed.

**Our own tables drifted before we caught them.** The strictness table of §7.1 was
hand-maintained, and after four defect withdrawals reclassified a case from REJECT to
AMBIGUOUS it continued to report the old denominators — contradicting this paper's own
prose, which stated that `@auth0/mdl` finishes with no defects while the table showed it at
10/11. No published number now depends on transcription: §7.1 and §7.3's tables are computed
from the archived run artifacts and diffed programmatically against the text, and the
divergence table was verified that way at twelve rows with zero mismatches. We record this
for the same reason we record the operator defect above — a study that grades other
implementations should disclose the failures of its own analysis, not only of its harness.

## 10. Related work

**Differential testing of security-critical parsers.** Frankencerts [Frankencerts]
establishes the method we inherit: synthesise structurally valid but semantically hostile
inputs, present them to independent implementations, and treat disagreement as a bug
oracle. NEZHA [NEZHA] generalises it beyond any single domain, and Nie et al. [transcert]
direct mutation by code coverage, reporting 71 unique X.509 validation differences. HTTP
Garden [HTTPGarden] applies differential fuzzing to HTTP/1.1 request streams, and
Cryptofuzz [Cryptofuzz] — a tool rather than a study — compares primitive implementations
operation by operation.

We inherit the differential oracle and extend it in two ways the X.509 setting does not
require. A **content oracle** inspects what the verifier hands its caller rather than only
its accept/reject verdict; and an **enforcement taxonomy** distinguishes a missing mechanism
from a mechanism left off by default (§5.3). The first is what separates claim forgery from
lenient parsing in our results — a distinction a verdict-only oracle cannot draw, and one
that decided the severity of two findings here. It also matters in the opposite direction:
it is what let us establish that a library's lenient acceptance does *not* deliver
attacker-chosen values (D-3), which we report as medium rather than as forgery.

**Verified implementations as an alternative oracle.** ARMOR [ARMOR] takes the complementary
route for X.509: a machine-checked implementation of RFC 5280 chain validation, against
which eleven implementations are then differentially tested. Where a verified reference
exists, disagreement has a ground truth rather than a majority vote. No such artifact exists
for SD-JWT-VC or mdoc, which is why our oracle is anchored to per-clause specification
citations (§4) instead — and why we must report AMBIGUOUS cases separately rather than
resolving them.

**Formal verification of the encoding layer.** Ramananandro et al. [EverCBOR] apply
separation logic to CBOR, CDDL and COSE, producing verified parsers and serialisers. That
work is adjacent to our mdoc track but sits one layer below it: it establishes that bytes
are parsed correctly, whereas we test whether a correctly parsed structure is *validated*.
The two are complementary, and the boundary is visible in our Table 1 — MD-9 and MD-11 are
marked *n/a* precisely because encoding attacks collapse into digest-coverage failures for
these formats, so the encoding layer is not where mdoc verifiers fail.

**Protocol-level formal analysis.** Hauck [HauckWIM] analyses OID4VCI and OID4VP in the Web
Infrastructure Model, and Zischg [Zischg] proves two core properties of OID4VCI in Tamarin.
Both are theses rather than peer-reviewed publications; the OpenID Foundation describes the
former as preliminary and based on the May 2023 protocol versions, and it identified no new
vulnerabilities. Such analyses prove properties of protocols **on the assumption that
implementations enforce what the specifications require**. Our results measure that
assumption directly and find it false in twelve places across five libraries. The
relationship is complementary, not competitive: a protocol proof is only as strong as the
verifier behaviour it presumes.

**Agentic vulnerability discovery.** `Chai` [Chai] harnesses X.509, JWT and SAML libraries
and uses an LLM agent to propagate library-level flaws across a cryptographic dependency
graph. It overlaps our JOSE surface and reports JWT fail-open and algorithm-confusion
issues, but does not address selective disclosure or mdoc. Its method is orthogonal to ours:
it scales breadth across a dependency graph, where we trade breadth for clause-level
attribution.

**Closest prior work: JWT implementation testing.** *Token Time Bomb: Evaluating JWT
Implementations for Vulnerability Discovery* [TokenTimeBomb] is the nearest neighbour and the
strongest demonstration that implementation-level testing finds what conformance suites
miss. Its JWTeemo builds an FBNF grammar of JWT structure and searches it with MCTS/UCT-Rand,
running ~100,000 cases against 43 implementations across 10 languages, yielding 9,383
inconsistent responses, 442 distinct behaviours, 31 vulnerabilities, 20 CVEs and an adopted
IETF BCP erratum. We differ in target, in method, and in what the results are for.

*Target.* JWTeemo tests JWT itself. We test the **selective-disclosure and device-binding
layers built above it** — `_sd` digest binding, Disclosure resolution, KB-JWT `sd_hash`
coverage — and the entirely separate CBOR/COSE mdoc stack, which shares no code, no
encoding and no library ecosystem with JOSE. Neither SD-JWT-VC nor ISO 18013-5 appears in
that study. Our strongest findings are unreachable from a JWT corpus by construction: a
value-digest binding that is never performed (D-15) has no JWT analogue, and neither does
an envelope field duplicated outside the signed object (D-11/D-13).

*Method.* JWTeemo maximises volume through grammar-guided search. We deliberately do the
opposite: 40 cases, each derived from a specific normative clause and each carrying its own
spec citation (§4), because our research question is not "how many disagreements exist" but
"**which required check is absent, and why**". Grammar fuzzing cannot answer the second
question — a mutation that triggers divergence does not say which clause went unenforced.
Our per-clause construction also lets us report *negative* results with meaning (§7.4): we
can state that an attack class is neutralised by construction rather than merely unsampled.

*Purpose.* JWTeemo's output is vulnerabilities in implementations. Ours includes a
**specification-level** result — that ISO 18013-5 states no uniqueness requirement where
RFC 9901 does — which required withdrawing four of our own defect reports once we verified
the clause (§7.5). A fuzzer that finds divergence between two conformant verifiers has
found a specification gap without being able to say so.

**Protocol-level analysis.** Formal analyses of OpenID4VP and OID4VCI (Stuttgart/ETH) prove
properties of the protocols; they assume implementations enforce what the specifications
require. Our results measure that assumption directly, and find it false in twelve places
across five libraries. The two lines of work are complementary: a protocol proof is only as
strong as the verifier behaviour it presumes.

**Conformance testing.** The OpenID Foundation's HAIP conformance suite states that the
credential formats themselves are *"not exhaustively tested"*. Our findings are consistent
with that caveat rather than a contradiction of it: every library we tested is, so far as
we can determine, conformance-passing, and twelve of them nonetheless fail checks their
specifications require.

## 11. Artifact availability

**What this public release contains.** The harness, the mutation operators that generate the
corpus, the oracle and the enforcement taxonomy, the systematisation of Table 1, and this
paper. `make reproduce` regenerates every table in §7 from source; `make verify-stability`
substantiates the reproducibility claim below. A reader can rebuild the corpus, re-run every
case against every implementation, and check each published figure.

**What is withheld, and why.** Coordinated disclosure is ongoing at the time of this release.
Advisories were sent privately to the affected maintainers before publication, and several
of the defects described in §7.2 remain unfixed in the latest published version of the
affected library. This release therefore omits, deliberately:

- proof-of-concept code for any defect;
- the archived adversarial presentations themselves, which are serialised attack artifacts
  rather than data;
- exact source offsets, symbol names and per-file evidence that would reduce exploitation of
  an unfixed release to a mechanical exercise.

Every finding, severity classification, aggregate result and conclusion in this paper is
stated in full. What is removed is construction detail, not evidence: the defect counts,
strictness figures, divergence analysis, taxonomy labels and the specification-level result
of §7.5 are identical to the complete internal version. Nothing has been weakened or
qualified to make it publishable.

The withheld material will be released once the relevant embargoes expire and fixes are
published. Researchers with a need for it before then may contact the author; requests will
be honoured where the affected maintainers do not object.

We distinguish two senses of reproducibility. The corpus is **not byte-reproducible**:
each run mints fresh keys, salts and certificates, so all 40 presentations differ between
runs (0/40 byte-identical). Every **conclusion** is reproducible: running the suite twice
yields identical accept/reject decisions **and identical severity classifications** on all
122 (case, adapter) pairs. We report the
weaker byte-level property honestly rather than forcing determinism by overriding the RNG
of three cryptographic libraries, and provide `make verify-stability` so reviewers can
check the stronger claim themselves.

This has been checked across a gap rather than back-to-back, which is the stronger test. The
artifacts underlying every table in §7 were regenerated four days after the run that
produced them, on a corpus that had gained a case (MD-5c) in the interim: the regenerated
set matched on all 122 (case, adapter) keys, with **0 decisions differing, 0 classifications
differing, and 0 of 40 presentations byte-identical**. Conclusions survived; bytes did not,
by design. **TODO:** Dockerfile once a Docker host is available; Zenodo DOI.

---
### Outstanding before submission
1. ~~MD-6/MD-7 device-auth + SessionTranscript replay corpus~~ — **done**.
2. Fourth SD-JWT implementation owning its full validation chain (a Go or Rust verifier;
   would also retest the duplicate-JSON-key result under a different parser convention).
3. Coordinated disclosure outcomes. Six reports are routed by each project's own published
   security policy. **Three were sent on 2026-09-17**: isomdl (embargo expires
   **2026-10-17** — 30 days, since the fix is merged upstream and needs only publishing),
   `@meeco/sd-jwt` and `@owf/mdoc` (90 days from acknowledgement, expiring late December
   2026). **This paper cannot be submitted or circulated before the latest expiry**, as
   §7.2 and §7.5 both rest on embargoed material. Outstanding: maintainer responses, the
   two GitHub private-advisory filings (pyMDOC-CBOR, sd-jwt-python), and the
   specification-gap submissions to the EUDI ARF and OpenID HAIP.
4. Docker + DOI; refresh all numbers via `make reproduce`.
