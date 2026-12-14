# Paper status

**Title.** Differential Security Analysis of EU Digital Identity Credential Libraries
**Author.** Aditya Rekhe (sole author)
**Version.** 1.3.0 — disclosure update and D-13 correction, 2026-12-15
**Class.** `IEEEtran`, conference option. Bibliography via BibTeX (`IEEEtran.bst`).

---

## What state is this in?

**A complete, compilable preprint that has been through a full publication audit.** Not
peer-reviewed, not submitted, not accepted anywhere. No CVEs assigned. The paper says all
of this on its own first page.

The research itself is finished: the corpus is frozen at 40 cases, the run is archived, and
every benchmark table and figure is generated from those archived artifacts. What is *not*
finished is coordinated disclosure, which gates submission — see the embargo section.

**A reduced Version 1 is already public** on Zenodo since 2026-09-22
([10.5281/zenodo.22884803](https://doi.org/10.5281/zenodo.22884803); all versions:
10.5281/zenodo.22884802). It carries the method, aggregate results and the specification
finding, and no per-library findings. `main.tex` is the full paper and is not public.

## Build

```bash
make paper        # from the repository root
```

Regenerates tables and figures from `results/*.json`, then runs
pdflatex → bibtex → pdflatex → pdflatex. Products: `main.pdf`, plus `main.log` and
`main.blg`.

Requires a TeX distribution providing `IEEEtran.cls`, `pgfplots` and `bibtex`. All
free/open-source, consistent with the project's zero-cost constraint.

**Current build:** clean. BibTeX reports no errors over 24 entries; 0 undefined citations,
0 undefined cross-references, 0 overfull boxes. PDF metadata (title, author, subject,
keywords) is set.

## Layout

| Path | What it is |
|---|---|
| `main.tex` | the manuscript |
| `references.bib` | 24 entries, each verified against an authoritative source |
| `benchmark/make_tables.py` | regenerates every table and figure from the archived run |
| `benchmark/*.tex` | generated LaTeX table bodies — **do not edit** |
| `benchmark/summary.json` | machine-readable figures, for diffing prose against data |
| `figures/*.tex` | generated pgfplots/TikZ sources — **do not edit** |
| `SOURCES.md` | provenance of every external claim; read §4 before reviewing §VII-G |
| `preprint.md`, `draft.md` | the prose the manuscript was built from |
| `validation-rules.md` | the full 30-rule systematisation |

`main.tex` is built from the sanitized `preprint.md`. Every finding, classification, table
and conclusion is identical to the internal `draft.md`; what differs is construction detail
withheld during disclosure.

> **Note:** `preprint.md` and `draft.md` have **not** been back-ported with the audit
> corrections below. `main.tex` is now the authoritative text and the two Markdown sources
> are stale with respect to it.

## Numbers are generated, never typed

No result is transcribed by hand. `make_tables.py` imports the same classification function
and the same per-adapter capability declarations that produced the run, so the paper and
the harness cannot drift apart.

Frozen figures, re-verified in this build: **40 cases · 7 implementations · 6 lineages ·
122 evaluations · 23 flagged outcomes** (4 claim-forgery, 10 missed-check, 1 default-off,
8 no-mechanism) · 73 correct rejections · 11 correct acceptances · 15 ambiguous ·
**0 ERROR outcomes** · 12 active defects · 4 withdrawn IDs.

## Disclosure update — what changed in v1.3.0

No benchmark number, generated table or figure changed. The frozen run is untouched.

- **D-13 corrected.** The paper said `@owf/mdoc` 0.8.0 still accepted a contradictory envelope
  `docType`. That came from testing a function that never receives the envelope value. On a
  device-signed response, 0.7.0 accepts it and 0.8.0 and 0.11.0 reject it. D-13 is now
  reported as a 0.7.0 defect fixed in 0.8.0, and the paper says the earlier conclusion was ours.
- **Remediation table added** (Table VII): eight of twelve defects fixed in released versions —
  D-13 in `@owf/mdoc` 0.8.0, D-4/D-5/D-7/D-8 in `@meeco/sd-jwt` 1.3.0, D-1/D-2/D-11 in
  `pymdoccbor` 1.5.0. D-3, D-6 (`sd-jwt-python`) and D-15, D-16 (`isomdl`) are not fixed.
- **"Four advisories were filed" was false** and now says the four withdrawn reports were
  drafted and never sent. The lab notebook shows the withdrawal on 2026-09-16 and the first
  delivery on 2026-09-17. "Six reports were routed" is now five; the sixth is unsent.
- **"No error and no warning" for D-1 was false.** `pymdoccbor` 1.4.0 logs that chain validation
  was skipped. The verdict is still positive, so the classification stands.
- **"Only `@auth0/mdl` performs device authentication" was false.** `@owf/mdoc` does too; our
  adapter does not drive it. Now worded as a limit of the adapters.
- **`isomdl` 0.2.0 is not "the only crate ever published"**: 0.1.0 exists (2022-03-29). Now
  "the latest published crate".
- **The harness is no longer described as released.** It stays private until D-3, D-6, D-15 and
  D-16 are fixed; the Artifact section now says so.
- **Public Version 1 carries three of these errors:** "four advisories were filed", the device
  authentication note, and 0.8.0 changing two results "in opposite directions". Version 2
  corrects them.

## Typography pass — what changed in v1.2.0

Presentation only. No technical claim, number, result, table, figure, citation or
reference was altered.

- **Title** is now *Differential Security Analysis of EU Digital Identity Credential
  Libraries* (also updated in the PDF metadata).
- **The boxed "Status and Disclosure Notice" was removed from page 1.** The
  responsible-disclosure information is now a short paragraph closing the Introduction,
  carrying only the two permitted sentences. The preprint / not-peer-reviewed / no-CVE
  wording is no longer in the paper; it remains recorded in this file, `CITATION.cff` and
  `.zenodo.json`, so nothing misrepresents the work's status.
- **71 inline bold spans removed** from body text. Bold is now confined to table header
  rows, the `RQ1`–`RQ3` list labels, and run-in paragraph labels that open a paragraph and
  end in a period. No bold remains on individual technical terms mid-paragraph.
- **Four run-in labels restored** in §VII-B and §VII-E, where the strip had left an
  arbitrary 3-of-5 and 2-of-4 split within a parallel series. Sentence-boundary splits
  only.
- **Font sizes normalised**: all tables at `\footnotesize`, with the sole exception of
  Table III, which is set at `\scriptsize` because its four columns exceed the column
  measure at body size. IEEE permits reduced type for a wide table; this is a width
  constraint, not a stylistic variation. The `\small` in the taxonomy display was removed.
- **Not changed: the abstract is bold because `IEEEtran.cls` sets it that way** in
  conference mode (`\@IEEEabskeysecsize\bfseries` at line 5277 of the class). It is the
  IEEE house style, not markup in this manuscript — the abstract contains zero `\textbf`.
  Overriding it would require patching the class and would make the paper deviate from the
  template. Say the word if you want it overridden anyway.
- Small caps (`\textsc`) is retained for the four enforcement-taxonomy labels only. It is
  one uniform treatment for one defined class of term, applied consistently throughout.

## Publication audit — what changed in v1.1.0

Corrections that alter substance, all verified against primary sources before being made:

- **HAIP is 1.0, not 1.1**, and the "not exhaustively tested" quotation belongs to the
  OpenID *conformance-testing documentation*, not the HAIP specification. Re-attributed,
  with a new reference.
- **ISO/IEC 18013-5:2021 is an International Standard**, not a technical report. Entry type
  corrected so IEEEtran no longer renders "Tech. Rep."
- **RFC 9901's duplicate-digest rule is §4.1, enforced at §7.1 step 4** — not §7.3, which
  is a different section. Corrected in the paper and in `validation-rules.md`.
- **Five reference entries carried wrong author names** (transcert, Token Time Bomb, Chai,
  Zischg, Hauck). All corrected; details in `SOURCES.md` §6.
- **"Seven independent implementations" was false** by the paper's own lineage analysis.
  Now "seven implementations across six independent lineages" throughout.
- **"Conformance-passing" removed** — no certification evidence exists for any library.
- **Priority, prediction and causality claims softened**: "first systematic" is now
  hedged; "strongest predictor" and "decisive factor" are replaced with association
  language and an explicit confound list (language, maturity, maintainership, lineage,
  architecture, age, abstraction level).
- **"Strictest" ranking removed**; replaced with "rejected all 10 applicable cases", plus a
  caveat that the strictness percentages run over different denominators and are not a
  ranking.
- **The reproducibility claim was split three ways**: byte-reproducibility (not achieved,
  by design), run-to-run repeatability (demonstrated), independent reproduction (**not**
  demonstrated, and now stated as such).
- **The "four days later / gained a case" paragraph was removed** — it was not supported by
  the artifacts (see REVIEW REQUIRED).
- **The ISO specification-gap claim is now worded as what we could not find**, not as what
  the standard does not say, and labelled a *candidate* gap.
- **Additions:** three research questions; an attacker-capability table; a full 30-rule
  coverage table; a reproducible capability-gap table; quantified negative results; an
  explicit statement that the taxonomy is an impact classification and not a severity
  framework (no CVSS was used); explicit separation of benchmark versions from post-study
  verification.

## REVIEW REQUIRED

Four items could not be resolved from the paper, source, artifacts, git history or
authoritative documentation, and must not be guessed at.

1. **The interval between the archived run and its re-run.** The paper claimed
   "regenerated four days after". The repository's entire history spans ~31 hours
   (first commit 2026-09-15 22:04, last 2026-09-17 05:04), so four days is impossible. The
   artifacts record no timestamp for the two compared runs, so the true interval is
   unrecoverable. The claim has been removed and replaced with the verifiable one
   (run-to-run repeatability over 122 pairs). **If you know the real interval, restore it.**
2. **Whether ISO/IEC 18013-5 requires hashing the originally transmitted bytes.** Needed to
   justify marking the mdoc encoding rules *n/a by construction*. The standard is paywalled
   and `iso.org` refuses automated retrieval. The paper now says those rules are *not
   exercised by this corpus* instead. **Resolvable only with a copy of the standard.**
3. **The exact ARF version consulted.** The repository records no version. The reference
   now cites the official Commission repository without pinning a version; ARF was at
   v2.8.0 as of April 2026. **Pin it if you know which you read.**
4. **Certification status of the seven libraries.** No evidence exists in the repository,
   and the claim was removed rather than weakened. **If any library is in fact certified,
   that is worth stating with a source.**

## Known issue: length

The manuscript is **14 pages**. Typical IEEE conference limits are 8–10 pages plus
references. No content was cut to fit a limit that has not been chosen, because the venue
is undecided. Once a venue is selected, the obvious candidates for compression are the
30-rule table (movable to an appendix or the artifact), the per-defect narrative of §VII-B,
and Related Work.

## Embargo — read before circulating

**This paper must not be submitted or publicly circulated before 2026-12-16, 04:00 IST**, when
the last disclosure window closes (`sd-jwt-python`, filed 2026-09-17 03:57 IST, plus 90 days). §VII-B and §VII-G both rest on embargoed material.

| Report | Sent | Fixed in | Embargo ends |
|---|---|---|---|
| `pymdoccbor` (D-1, D-2, D-11) | 2026-09-17, `GHSA-727q-666m-px67` | **1.5.0** (2026-12-01) | **over** — advisory public 2026-12-14 |
| `@meeco/sd-jwt` (D-4, D-5, D-7, D-8) | 2026-09-17, ack same day | **1.3.0** (2026-09-29) | **2026-12-16** |
| `@owf/mdoc` (D-13) | 2026-09-17 to `support@` (`security@` bounced), no ack on file | **0.8.0** (2026-09-16) | **2026-12-16** |
| `sd-jwt-python` (D-3, D-6) | 2026-09-17, `GHSA-p48h-6ffm-w9jx`, no response | not fixed | **2026-12-16** |
| `isomdl` (D-15, D-16) | 2026-09-17 | not fixed in any release | **expired 2026-10-17** |
| specification gap (EUDI ARF, OpenID HAIP) | **not sent** | — | blocked |

The earlier floor, "late December 2026", assumed Meeco would acknowledge on 2026-09-22. They
acknowledged on 2026-09-17, so their 90 days end on 2026-12-16. Where no acknowledgement is
on file, the 90 days run from the day the report was sent.

Re-check `sd-jwt-python` and `isomdl` on the day of release: the paper states that both are
still unfixed as of 2026-12-15.

The compiled PDF is safe to send to an individual reader (a prospective supervisor) as it
stands: it is built from the sanitized source and withholds exploitation-enabling detail.
"Do not circulate publicly" means do not post, submit, or index it.

## Outstanding

**Blocking submission**
1. Embargo expiry on 2026-12-16. The D-13 correction to the OpenWallet Foundation and the notice
   to the `sd-jwt-python` author were emailed on 2026-12-15; check for replies before release.
2. The specification-gap report is unsent: blocked on PGP for the Commission's disclosure
   address, a naming-consent decision (the file still carries a
   `[TO BE COMPLETED BY THE REPORTER]` placeholder), and an OpenID IPR Contribution
   Agreement for the HAIP issue.

**Would strengthen the paper**
3. A fourth independent SD-JWT verifier owning its full validation chain.
4. An independent reproduction by another researcher — currently the weakest claim.
5. Dockerfile. Zenodo Version 2 (package in `zenodo-v2/`; upload needs the author's login, not
   before 2026-12-16, 04:00 IST). It holds the paper only: the `sd-jwt-python` report promised that
   no public version would include what is needed to exploit an unfixed release, and the harness
   can recreate those attacks.

**Before submitting, re-verify**
6. The `draft-ietf-oauth-sd-jwt-vc` revision (at 19, still in IESG processing).
7. Every package version in Tables I and VII. Two moved during the study, four more since.
8. ISO/IEC 18013-5 second edition status — it was in preparation and may change the clause
   §VII-G turns on.
9. Re-run `make reproduce` and `make paper`.
