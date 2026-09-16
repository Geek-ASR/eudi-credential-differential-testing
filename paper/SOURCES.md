# Sources and provenance

Every external claim in `main.tex` traces to one of the sources below. This file records
*how each was verified*, not merely that it was cited, because two of the paper's central
arguments — the specification-level asymmetry of §7.5 and the version pinning of §6 — are
arguments about what a document does **not** say and about what a package manager
**actually ships**. Both fail silently if a source is taken on trust.

Verification pass completed **2026-09-17**. Nothing in `references.bib` is reconstructed
from memory.

---

## 1. Normative specifications

| Key | Verified against | Status |
|---|---|---|
| `RFC9901` | `rfc-editor.org` | Proposed Standard, 2025. §7.3 is the clause the §7.5 asymmetry rests on |
| `SDJWTVC` | IETF datatracker | Active Internet-Draft, rev. **19**, revised 2026-08-31, "Waiting for AD Go-Ahead" |
| `RFC7515` | `rfc-editor.org` | Proposed Standard |
| `RFC8259` | `rfc-editor.org` | Internet Standard, **STD 90** |
| `RFC8725` | `rfc-editor.org` | BCP 225; updates RFC 7519 |
| `RFC8949` | `rfc-editor.org` | Internet Standard, **STD 94** |
| `RFC9052` | `rfc-editor.org` | Internet Standard, **STD 96**; updated by RFC 9338 |
| `ISO180135` | **not consulted directly — paywalled** | see §4 below |

**Draft-number discipline.** `SDJWTVC` is cited with its revision number in the entry
itself. Section numbering has moved across 19 revisions, so a bare citation to
"draft-ietf-oauth-sd-jwt-vc" would be unresolvable; Table 1's SD-18 row cites §3.2.2.2 of
that specific revision. Re-verify before submission — the draft is still in IESG
processing and may be published as an RFC, which would renumber everything.

## 2. EU legal instruments

`CIR20261731` was read on EUR-Lex at
`https://eur-lex.europa.eu/eli/reg_impl/2026/1731/oj`. The four amended implementing acts
— (EU) 2024/2977, 2024/2979, 2024/2980, 2024/2982 — are named in the instrument itself,
as is the new Annex II that applies Annex C of ISO/IEC 18013-7:2025 together with clauses
4.1, 4.2, 5 and 6 of ETSI TS 119 472-2 V1.2.1 (2026-03).

This is the citation the paper's motivation rests on: it is what makes SD-JWT VC and mdoc
*mandatory* rather than merely popular. It is stated in the introduction without
qualification, so it was checked against the primary text rather than against secondary
reporting.

## 3. Related work

Seven entries were **corrected during the citation pass** after an initial draft
mischaracterised them by method. The corrections are recorded here because the taxonomy in
§10 (differential testing vs. formal verification vs. agentic discovery) depends on
classifying each correctly, and a plausible-sounding mischaracterisation is exactly the
error a reviewer in this area will catch.

| Key | Initially described as | Actually |
|---|---|---|
| `ARMOR` | differential testing | **formal verification**; differential testing of 11 implementations is performed *against* the verified reference |
| `EverCBOR` | parsing-differential study | **separation-logic verification** of CBOR/CDDL/COSE |
| `transcert` | S&P-lineage paper | **TOSEM journal paper** |
| `Chai` | peer-reviewed | **preprint only**, submitted 2026-06-25; concurrent work |
| `Cryptofuzz` | a study | **a tool**; cited as software |
| `HTTPGarden` | peer-reviewed | **arXiv preprint**, not peer-reviewed at time of writing |
| `HauckWIM` / `Zischg` | one line of work | **two different formalisms** (WIM vs. Tamarin) and two different document types (Master's thesis vs. semester project) |

**Non-peer-reviewed sources are labelled as such in the `note` field of every affected
BibTeX entry**, so the status is visible in the bibliography itself and not only here.

`transcert` carries a year ambiguity that cannot be resolved by further lookup: Crossref
records the issue as **2023**, Semantic Scholar records **2022** (the online-first date).
2023 is cited, per issue placement. The author list was corroborated against two
independent authoritative records (Crossref and the Semantic Scholar API) after the ACM DL
page returned HTTP 403.

## 4. The ISO/IEC 18013-5 problem — read this before §7.5

ISO/IEC 18013-5:2021 is **paywalled and was not purchased**, because the project runs under
a hard zero-cost constraint. This matters more than a usual "could not access" caveat,
because §7.5's central finding is an **argument from silence**: that the standard's Clause
9.3 validation procedure states no uniqueness requirement where RFC 9901 §7.3 does.

An argument from silence cannot rest on a second-hand summary. The procedure was therefore
reconstructed from **three independent public sources that reproduce its five numbered
steps**, and cross-checked against a fourth, implicit one:

1. pyMDOC-CBOR's `docs/DIAGN-VALIDATE.md`, which reproduces the procedure verbatim
2. walt.id's verifier documentation
3. UIDAI's Aadhaar mdoc specification
4. `@owf/mdoc`'s own source, which cites "18013-5 9.3.1 step 4" at the equivalent check —
   independent corroboration that step 4 is the DocType comparison, and therefore that the
   step numbering used in the paper is right

None of the three contains a uniqueness step between them. Three independent
reproductions agreeing is strong evidence but is **not the standard itself**, and the paper
says so in §9 rather than citing ISO as if consulted directly. A reviewer with access
should verify the negative directly. This is stated as a limitation in the paper, in the
BibTeX `note` field, and here — deliberately, in all three places.

## 5. Software under test

Versions are **measured facts**, not documentation claims: each was read from the installed
artifact (npm/PyPI/crates.io metadata as resolved by `make setup`), not from a README.

| Package | Version | Ecosystem | Provenance note |
|---|---|---|---|
| `@sd-jwt/core` | 0.20.1 | npm | |
| `sd-jwt` (sd-jwt-python) | 0.10.4 | PyPI | published 2024-02-16 |
| `@meeco/sd-jwt` | 1.2.4 | npm | published 2026-08-24 |
| `pymdoccbor` | 1.4.0 | PyPI | published 2026-07-21 |
| `@auth0/mdl` | 3.0.1 | npm | **archived/deprecated** upstream |
| `@owf/mdoc` | 0.7.0, 0.8.0 | npm | 0.8.0 published **2026-09-16, during the study** |
| `isomdl` | 0.2.0 | crates.io | published 2025-10-09; **the only release ever made** |

**Released artifacts, never `main`.** Every status claim in the paper is made against a
*published* artifact. Reading a default branch is treated as a hypothesis about a future
release, never as evidence about a shipped one. This discipline is load-bearing twice:

- `mdoc-ts`'s `main` suggested D-11/D-13 were fixed. They were not: the changes sat beside
  20 unreleased `.changeset` files and appeared in no published version. The prediction
  that the alpha's behaviour would carry into the release was then confirmed when 0.8.0
  shipped mid-study — one defect closed, one still live.
- `isomdl`'s fix for D-15 exists on `main` ("Fix digest verification") and **has never been
  released**. `cargo add isomdl` still yields the vulnerable code. The remediation is
  publication, not engineering.

`@animo-id/mdoc` was evaluated and **excluded**: it is documented as "based on" auth0/mdl,
so counting it would let a shared-ancestry bug masquerade as independent confirmation.
Authlete's Java `sd-jwt` was evaluated and **rejected** as a fourth SD-JWT data point: it
delegates JWS verification to Nimbus, so wrapping it would measure our integration rather
than the library's enforcement policy.

## 6. The run artifacts

Every number in §7 is computed from `results/results.json` and `results/cases.json` by
`benchmark/make_tables.py`, which imports the **same** `classify()` and the **same**
`mechanism_gaps` (via `run_demo.build_adapters()`) that produced the run. No figure in the
paper is transcribed by hand.

This is not a stylistic preference. An earlier hand-maintained strictness table went stale
after four defect withdrawals reclassified a case, and contradicted the paper's own prose.
That failure is reported in §9 rather than quietly repaired.
