# Paper status

**Title.** Do Verifiers Agree? A Differential Security Analysis of EU Digital Identity
Credential Libraries
**Author.** Aditya Rekhe (sole author)
**Version.** 1.0.0 — build of 2026-09-17
**Class.** `IEEEtran`, conference option. Bibliography via BibTeX (`IEEEtran.bst`).

---

## What state is this in?

**A complete, compilable preprint.** Not peer-reviewed, not submitted, not accepted
anywhere. No CVEs assigned. The paper says all of this on its own first page rather than
leaving a reader to infer it.

The research itself is finished: the corpus is frozen at 40 cases, the run is archived, and
every table and figure is generated from those archived artifacts. What is *not* finished
is coordinated disclosure, and that is what gates submission — see the embargo section
below.

## Build

```bash
make paper        # from the repository root
```

That regenerates the tables and figures from `results/*.json`, then runs
pdflatex → bibtex → pdflatex → pdflatex. Products: `main.pdf`, plus `main.log` and
`main.blg` for diagnosing a failed run.

Requires a TeX distribution providing `IEEEtran.cls`, `pgfplots` and `bibtex`. Everything
is free/open-source, consistent with the project's zero-cost constraint.

## Layout

| Path | What it is |
|---|---|
| `main.tex` | the manuscript |
| `references.bib` | 23 entries, each verified against an authoritative source on 2026-09-17 |
| `benchmark/make_tables.py` | regenerates every table and figure from the archived run |
| `benchmark/*.tex` | generated LaTeX table bodies — **do not edit** |
| `benchmark/summary.json` | machine-readable figures, for diffing prose against data |
| `figures/*.tex` | generated pgfplots/TikZ sources — **do not edit** |
| `SOURCES.md` | provenance of every external claim; read §4 before reviewing §7.5 |
| `preprint.md`, `draft.md` | the prose the manuscript was built from |
| `validation-rules.md` | Table 1, the rule systematisation |

`draft.md` is the complete internal record and `preprint.md` the sanitized public one.
**`main.tex` is built from `preprint.md`.** Every finding, severity, table and conclusion
is identical between the two; what differs is construction detail withheld during
disclosure.

## Numbers are generated, never typed

No result in §VII is transcribed by hand. `make_tables.py` imports the same `classify()`
and the same per-adapter capability declarations (`run_demo.build_adapters()`) that
produced the run, so the paper and the harness cannot drift apart.

This is a response to two real failures, both now reported in the paper's own limitations
section rather than quietly fixed:

1. A hand-maintained strictness table went stale after four defect withdrawals
   reclassified a case, and ended up contradicting the paper's own prose.
2. The mechanism-adjusted denominator had been computed by excluding every case with a
   *declared* capability gap. That excused `pymdoccbor`'s untrusted-issuer case — the
   study's headline claim forgery — from its own score, contradicting the taxonomy's rule
   that realized impact outranks cause. **Corrected: that figure is 6/8, not 6/7.**

Regenerating also re-derived the divergence table on an explicit rule (a case evaluated by
fewer than two implementations cannot diverge and is excluded from the ratio; ambiguous
cases are kept, because divergence is about agreement, not correctness). Four of its twelve
rows changed as a result, and the table now carries that rule as a footnote.

## Embargo — read before circulating

**This paper must not be submitted or publicly circulated before the latest embargo
expires.** §VII-B and §VII-G both rest on embargoed material.

| Report | Sent | Embargo expires |
|---|---|---|
| `isomdl` (D-15, D-16) | 2026-09-17 | **2026-10-17** (30 days — the fix is merged upstream and needs only publishing) |
| `@meeco/sd-jwt` (D-4, D-5, D-7, D-8) | 2026-09-17 | ~late December 2026 (90 days from acknowledgement) |
| `@owf/mdoc` (D-13) | 2026-09-17 | ~2026-12-16 |
| `pymdoccbor` (D-1, D-2, D-11) | GHSA filed | `GHSA-727q-666m-px67` |
| `sd-jwt-python` (D-3, D-6) | GHSA filed | `GHSA-p48h-6ffm-w9jx` |
| specification gap (EUDI ARF, OpenID HAIP) | **not sent** | blocked — see below |

Effective publication floor: **late December 2026**.

The compiled PDF is safe to send to an individual reader (a prospective supervisor, say) as
it stands: it is built from the sanitized source and withholds exploitation-enabling detail.
"Do not circulate publicly" means do not post it, submit it, or index it.

## Outstanding

**Blocking submission**
1. Embargo expiry (above), and maintainer responses.
2. The specification-gap report is still unsent. It is blocked on three things: PGP
   encryption for the Commission's disclosure address, a naming-consent decision by the
   author (the file still carries a `[TO BE COMPLETED BY THE REPORTER]` placeholder), and
   an OpenID IPR Contribution Agreement signature for the HAIP issue.

**Would strengthen the paper, not blocking**
3. A fourth independent SD-JWT verifier owning its full validation chain (a Go or Rust
   implementation). Would also retest the duplicate-JSON-key result under a different
   parser convention. Currently stated as a limitation.
4. Dockerfile, once a Docker host is available.
5. Zenodo DOI — the deposit bundle is built and staged; upload requires the author's
   credentials.

**Before submitting, re-verify**
6. The `draft-ietf-oauth-sd-jwt-vc` revision number (at 19, still in IESG processing — may
   become an RFC and renumber).
7. Every package version in Table I. Two moved during the study.
8. Re-run `make reproduce` and `make paper`; the ecosystem moves faster than the write-up.

## Venue

Not yet chosen, which is why the manuscript is in a generic IEEE conference format rather
than a venue-specific one. The `transcert` entry carries a year ambiguity (Crossref 2023 by
issue, Semantic Scholar 2022 online-first) to be resolved per the target venue's
convention.
