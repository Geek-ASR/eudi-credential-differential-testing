# Sources and provenance

Every external claim in `main.tex` traces to one of the sources below. This file records
*how each was verified*, not merely that it was cited, because two of the paper's central
arguments — the candidate specification gap of §VII-G and the version pinning of §VI — are
arguments about what a document does **not** say and about what a package manager
**actually ships**. Both fail silently if a source is taken on trust.

Two verification passes have been run: an initial pass on **2026-09-17**, and a full
publication audit on the same date that re-checked all 23 entries against authoritative
sources. **Seven entries were corrected in the audit**; they are listed in §6 below.

---

## 1. Normative specifications

| Key | Verified against | Result |
|---|---|---|
| `RFC9901` | rfc-editor.org | ✅ confirmed: *Selective Disclosure for JSON Web Tokens*, Fett/Yasuda/Campbell, Proposed Standard, 2025 |
| `SDJWTVC` | IETF Datatracker | ✅ confirmed: revision **19**, dated **2026-08-31**, IESG state "Waiting for AD Go-Ahead" |
| `RFC7515` | rfc-editor.org | ✅ Proposed Standard |
| `RFC8259` | rfc-editor.org | ✅ Internet Standard, STD 90 |
| `RFC8725` | rfc-editor.org | ✅ BCP 225 |
| `RFC8949` | rfc-editor.org | ✅ Internet Standard, STD 94 |
| `RFC9052` | rfc-editor.org | ✅ Internet Standard, STD 96 |
| `ISO180135` | ISO catalogue records (iso.org itself returns HTTP 403) | ⚠️ **corrected** — see below |

### RFC 9901 clause numbering — corrected in the audit

An earlier draft cited "RFC 9901 §7.3" for the rule that a digest must match at most one
disclosure. That is wrong twice over. The published RFC's structure is:

- **§4.1** *Issuer-Signed JWT* — contains the normative prohibition, verbatim:
  > "The same digest value MUST NOT appear more than once in the SD-JWT."
- **§7** *Verification and Processing*; **§7.1** *Verification of the SD-JWT* — step 4 is the
  corresponding verification check:
  > "If any digest value is encountered more than once in the Issuer-signed JWT payload
  > (directly or recursively via other Disclosures), the SD-JWT MUST be rejected."
- **§7.2** *Processing by the Holder*; **§7.3** *Verification by the Verifier*.

So §7.3 is a different section entirely, and the wording previously quoted was a paraphrase,
not the RFC's text. `main.tex` and `validation-rules.md` now cite **§4.1** for the
prohibition and **§7.1 step 4** for its enforcement. This matters because the whole
cross-format asymmetry rests on contrasting this requirement with ISO's silence.

### ISO/IEC 18013-5 document type — corrected in the audit

Previously entered as a technical report, which rendered in the bibliography as
"Tech. Rep." It is an **International Standard**, first edition, approved 2021-08-18 and
published **2021-09-30**. The entry now uses the `manual` type so IEEEtran renders it
correctly. The paper consistently identifies **ISO/IEC 18013-5:2021** as the edition
evaluated; a second edition was reported to be in preparation at the time of writing, which
is now noted as a limitation.

## 2. EU legal instruments

`CIR20261731` was confirmed on EUR-Lex at
`https://eur-lex.europa.eu/eli/reg_impl/2026/1731/oj`: it amends (EU) 2024/2977, 2024/2979,
2024/2980 and 2024/2982, and its new Annex II applies Annex C of ISO/IEC 18013-7:2025 with
clauses 4.1, 4.2, 5 and 6 of ETSI TS 119 472-2 V1.2.1 (2026-03). This is the citation the
paper's motivation rests on — it is what makes the two formats *mandatory* rather than
merely popular — so it was checked against the primary text, not secondary reporting.

`eIDAS` now carries its Official Journal citation (OJ L 257, 28.8.2014, p. 73) and names
the amending instrument, Regulation (EU) 2024/1183 of 11 April 2024.

## 3. HAIP and the conformance quotation — corrected in the audit

Two distinct errors were found here, and the second was the more serious.

**Version.** The entry cited "Version 1.1, 2026". No such version could be found. The
OpenID Foundation records the **OpenID4VC High Assurance Interoperability Profile 1.0** as
an approved **Final Specification**, dated **2025-12-24**, from the **Digital Credentials
Protocols** working group. Corrected.

**Attribution of the quotation.** The paper stated that the HAIP *specification* says the
credential formats are "not exhaustively tested". Fetching the HAIP 1.0 final specification
shows it contains **no such phrase**. The statement comes from the OpenID Foundation's
**conformance-testing documentation**, which says the formats are not exhaustively tested
and that certification means only that the provisions contained within OID4VP and HAIP are
correctly implemented, leaving other requirements for the implementer to test. A separate
reference (`OIDConformance`) was added and the sentence re-attributed.

**Consequence for a claim that was removed.** The paper previously asserted that every
library examined is "conformance-passing". The repository contains **no evidence of
certification for any of the seven libraries** — the only occurrences of "conformance" in
the lab notebook are the author's own descriptive labels for findings. The claim has been
removed rather than weakened, since no supporting evidence exists.

## 4. The ISO Clause 9.3 problem — read this before §VII-G

ISO/IEC 18013-5:2021 is **paywalled and was not purchased**, and `iso.org` returns HTTP 403
to automated retrieval, so the clause could not be verified directly even during the audit.
This matters more than a usual access caveat, because §VII-G's finding is an **argument
from silence**: that Clause 9.3 states no uniqueness requirement where RFC 9901 §4.1 does.

The procedure was reconstructed from **three independent public sources that reproduce its
five numbered steps**, cross-checked against a fourth, implicit one:

1. pyMDOC-CBOR's `docs/DIAGN-VALIDATE.md`, which reproduces it verbatim
2. walt.id's verifier documentation
3. UIDAI's Aadhaar mdoc specification
4. `@owf/mdoc`'s own source, citing "18013-5 9.3.1 step 4" at the equivalent check —
   independent corroboration that step 4 is the DocType comparison, and therefore that the
   step numbering used in the paper is right

None contains a uniqueness step. Three independent reproductions agreeing is meaningful but
is **not the standard**. Following the audit, the paper now words this throughout as *what
we could not find* rather than *what the standard does not contain*, and labels the result a
**candidate** specification gap. The same limitation was extended to the mdoc encoding rows
of the rules table: we cannot verify what ISO requires to be hashed, so the paper no longer
claims those attacks are neutralised by construction. For SD-JWT the equivalent reasoning
*is* verifiable and was verified — RFC 9901 requires the digest be computed over the
US-ASCII bytes of the base64url-encoded Disclosure, explicitly not over the bytes it
encodes, so any re-encoding changes the digest.

## 5. Software under test

Versions are **measured facts**, read from the installed artifact as resolved by
`make setup`, not from a README.

| Package | Version | Ecosystem | Role |
|---|---|---|---|
| `@sd-jwt/core` | 0.20.1 | npm | benchmark |
| `sd-jwt` (sd-jwt-python) | 0.10.4 | PyPI | benchmark |
| `@meeco/sd-jwt` | 1.2.4 | npm | benchmark |
| `pymdoccbor` | 1.4.0 | PyPI | benchmark |
| `@auth0/mdl` | 3.0.1 | npm | benchmark (archived upstream) |
| `@owf/mdoc` | 0.7.0 | npm | **benchmark** |
| `@owf/mdoc` | 0.8.0 | npm | **post-study verification only** — not in any aggregate |
| `@owf/mdoc` | 0.11.0 | npm | post-study verification only |
| `@meeco/sd-jwt` | 1.3.0, 1.3.1, 1.3.2 | npm | post-study verification only |
| `pymdoccbor` | 1.5.0 | PyPI | post-study verification only |
| `isomdl` | 0.2.0 | crates.io | benchmark; the latest release (0.1.0 dates from 2022) |

The archived run artifacts record the adapter identity as `owf-mdoc@0.7.0`, which is the
evidence that 0.8.0 is outside the 122-evaluation benchmark.

**Released artifacts, never `main`.** Every status claim is made against a *published*
artifact; reading a default branch is treated as a hypothesis about a future release. This
is load-bearing twice: `mdoc-ts`'s `main` suggested D-11/D-13 were fixed when no published
version contained the change (0.8.0 has since shipped the D-13 fix), and `isomdl`'s fix for D-15 exists on `main` and has never
been released.

## 6. Reference corrections made in the publication audit

Seven entries were wrong and are now fixed. Author-name errors are recorded in full because
they are the kind of error that survives review and propagates.

| Key | Was | Corrected to |
|---|---|---|
| `HAIP` | "Version 1.1, 2026" | **1.0**, Final Specification, 2025-12-24, Digital Credentials Protocols WG |
| `ISO180135` | technical report | **International Standard**, 1st ed., published 2021-09-30 |
| `transcert` | Pengyu Nie, Chengxu Wan, Jiaqi Zhu, Zhengkai Lin, Yifei Chen, Zhendong Su | **Pengbo Nie, Chengcheng Wan, Jiayu Zhu, Ziyi Lin, Yuting Chen, Zhendong Su**; TOSEM 32(1), **Article 3** |
| `TokenTimeBomb` | Jianjun Yang, Enze Wang, Jingyi Chen, Qian Wang, Yuan Zhang, … | **Jingcheng Yang, Enze Wang, Jianjun Chen, Qi Wang, Yuheng Zhang**, Haixin Duan, Wei Xie, Baosheng Wang |
| `Chai` | Cameron Villa, Sewon Kim, Andrew Chu, … | **Corban Villa, Sohee Kim, Austin Chu**, Alon Shakevsky, Raluca Ada Popa |
| `Zischg` | Marco Zischg | **Michael Zischg**; ETH Zurich, March 2025 |
| `HauckWIM` | "Formal Security Analysis of OpenID for Verifiable Credentials" (the OIDF article title) | **"OpenID for Verifiable Credentials: Formal Security Analysis Using the Web Infrastructure Model"** (the thesis title) |

Additional non-error improvements: `Frankencerts` gained pages 114–129 and its DOI;
`EverCBOR` gained DOI 10.1145/3719027.3765120 and **lost an unverifiable "Distinguished
Artifact Award" note**; `HTTPGarden` corrected to "Michael E. Locasto"; `ARF` replaced an
internal repository path with the official Commission repository; editorial commentary was
stripped from all note fields and the substantive comparisons moved into Related Work, where
they belong.

Entries confirmed correct and left unchanged: `RFC9901`, `SDJWTVC` (draft-19 verified — an
earlier concern that it should be -18 was checked and dismissed), `RFC7515`, `RFC8259`,
`RFC8725`, `RFC8949`, `RFC9052`, `CIR20261731`, `NEZHA` (pp. 615–632), `ARMOR` (author list
verified), `EverCBOR` (author list verified), `Cryptofuzz`.

## 7. The run artifacts

Every number in the Results section is computed from `results/results.json` and
`results/cases.json` by `benchmark/make_tables.py`, which imports the **same** classification
function and the **same** capability declarations that produced the run. No figure is
transcribed by hand.

This is not a stylistic preference. An earlier hand-maintained strictness table went stale
after four defect withdrawals reclassified a case, and contradicted the paper's own prose.
A second error of the same family — a denominator that excused the study's headline claim
forgery from its own score — was found by regeneration and is reported in the paper's
limitations rather than quietly repaired.
