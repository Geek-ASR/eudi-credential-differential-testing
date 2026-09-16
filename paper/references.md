# References

Every entry below was verified against an authoritative source (rfc-editor.org, the
publisher's page, or the venue's proceedings listing) on **2026-09-17**. Nothing here is
reconstructed from memory. Where a work is *not* peer-reviewed, that is stated in the
entry rather than left for a reviewer to discover.

Citation keys are format-agnostic markdown, pending the venue decision. Converting to
BibTeX or a numbered style is mechanical once a target is chosen.

---

## Normative specifications

**[RFC9901]** D. Fett, K. Yasuda, B. Campbell. *Selective Disclosure for JSON Web Tokens.*
RFC 9901, IETF, 2025. Proposed Standard.
→ The central SD-JWT reference. §7.3 (a digest MUST match at most one disclosure) is the
clause the cross-format asymmetry in §7.5 rests on.

**[SD-JWT-VC]** O. Terbu (MATTR), D. Fett (Authlete), B. Campbell (Ping Identity).
*SD-JWT-based Verifiable Digital Credentials (SD-JWT VC).*
Internet-Draft `draft-ietf-oauth-sd-jwt-vc-19`, IETF OAuth WG, revised 2026-08-31.
Status: Active Internet-Draft, "Waiting for AD Go-Ahead".
→ **Cite the version explicitly.** Section numbers have moved across 19 revisions;
`validation-rules.md` SD-18 cites "§3.2.2.2" and must be pinned to a stated draft number.

**[RFC7515]** M. Jones, J. Bradley, N. Sakimura. *JSON Web Signature (JWS).* RFC 7515,
IETF, May 2015. Proposed Standard.

**[RFC8259]** T. Bray, Ed. *The JavaScript Object Notation (JSON) Data Interchange Format.*
RFC 8259, IETF, December 2017. Internet Standard, **STD 90**.

**[RFC8725]** Y. Sheffer, D. Hardt, M. Jones. *JSON Web Token Best Current Practices.*
RFC 8725, IETF, 2020. Best Current Practice, **BCP 225**. Updates RFC 7519.

**[RFC8949]** C. Bormann, P. Hoffman. *Concise Binary Object Representation (CBOR).*
RFC 8949, IETF, 2020. Internet Standard, **STD 94**.

**[RFC9052]** J. Schaad. *CBOR Object Signing and Encryption (COSE): Structures and
Process.* RFC 9052, IETF, 2022. Internet Standard, **STD 96**. Updated by RFC 9338;
obsoletes RFC 8152 together with RFC 9053.

**[ISO18013-5]** ISO/IEC 18013-5:2021. *Personal identification — ISO-compliant driving
licence — Part 5: Mobile driving licence (mDL) application.*
→ Paywalled. The §9.3 validation procedure is quoted in this paper from three independent
public sources that reproduce it verbatim; see §7.5 and the corroboration note.

## EU legal instruments

**[eIDAS]** Regulation (EU) No 910/2014 of the European Parliament and of the Council on
electronic identification and trust services for electronic transactions in the internal
market ("eIDAS"), as amended.

**[CIR2026-1731]** Commission Implementing Regulation (EU) 2026/1731.
→ Amends the four core EUDI Wallet implementing acts — (EU) 2024/2977, 2024/2979,
2024/2980 and 2024/2982 — to align them with updated standards. **Makes IETF SD-JWT VC and
ISO/IEC 18013-5 mdoc the two mandatory credential formats**, with technical specifications
in a new Annex II, which applies Annex C of ISO/IEC 18013-7:2025 together with clauses 4.1,
4.2, 5 and 6 of ETSI TS 119 472-2 V1.2.1 (2026-03). W3C VCDM remains on the roadmap.
EUR-Lex: `https://eur-lex.europa.eu/eli/reg_impl/2026/1731/oj`

## Profiles

**[HAIP]** OpenID Foundation, Digital Credentials Protocols WG. *OpenID4VC High Assurance
Interoperability Profile*, version 1.1.
→ Profiles OpenID4VC with **both** SD-JWT VC and ISO mdoc. States that the credential
formats are *"not exhaustively tested"* by its conformance suite — the observation §1 and
§10 build on.

**[ARF]** European Commission. *EU Digital Identity Wallet Architecture and Reference
Framework.*
→ References ISO/IEC 18013-5 normatively (`docs/main/10-references.md`; used throughout
`docs/main/06-trust-model.md`).

---

## Differential testing of security-critical parsers

**[Frankencerts]** C. Brubaker, S. Jana, B. Ray, S. Khurshid, V. Shmatikov. *Using
Frankencerts for Automated Adversarial Testing of Certificate Validation in SSL/TLS
Implementations.* IEEE Symposium on Security and Privacy (S&P), 2014.
→ Establishes the method we inherit: synthesise structurally valid but semantically
hostile inputs, present to independent implementations, treat disagreement as a bug oracle.

**[NEZHA]** T. Petsios, A. Tang, S. J. Stolfo, A. D. Keromytis, S. Jana. *NEZHA: Efficient
Domain-Independent Differential Testing.* IEEE Symposium on Security and Privacy (S&P),
2017, pp. 615–632.

**[transcert]** P. Nie, C. Wan, J. Zhu, Z. Lin, Y. Chen, Z. Su. *Coverage-directed
Differential Testing of X.509 Certificate Validation in SSL/TLS Implementations.* ACM
Transactions on Software Engineering and Methodology (TOSEM), vol. 32, no. 1, pp. 1–32,
2023. DOI 10.1145/3510416.
→ Year note: Crossref records the issue as **2023**; Semantic Scholar records **2022**,
the online-first date. Cite 2023 (issue placement) unless the target venue prefers
online-first dating. Author list corroborated by two independent authoritative records
(Crossref and the Semantic Scholar API) after the ACM DL page returned HTTP 403.
→ **A journal paper, not S&P-lineage.** Coverage-directed mutation seeded from real
Internet certificates. Reports 71 unique validation differences — by its own comparison,
12× frankencert, 1.4× NEZHA, 7× RFCcert.

**[HTTPGarden]** B. Kallus, P. Anantharaman, M. Locasto, S. W. Smith. *The HTTP Garden:
Discovering Parsing Vulnerabilities in HTTP/1.1 Implementations by Differential Fuzzing of
Request Streams.* arXiv:2405.17737, May 2024.
→ **Preprint; not peer-reviewed at time of writing.** Over 100 parsing bugs reported, 68
fixed, 39 designated exploitable.

**[Cryptofuzz]** G. Vranken. *Cryptofuzz — differential fuzzing of cryptographic libraries.*
Software. Now maintained as a fork at `github.com/MozillaSecurity/cryptofuzz`.
→ **A tool, not a paper.** Cite as software. Runs identical operations across libraries and
compares results.

## Formal verification and analysis

**[ARMOR]** J. Debnath, C. Jenkins, Y. Sun, S. Y. Chau, O. Chowdhury. *ARMOR: A Formally
Verified Implementation of X.509 Certificate Chain Validation.* IEEE Symposium on Security
and Privacy (S&P), 2024.
→ **Formal verification, not differential testing as such.** Machine-checked correctness
for a large portion of RFC 5280; differential testing of 11 implementations is performed
*against* the verified reference. Relevant to us as the "verified oracle" alternative to a
majority-vote oracle.

**[EverCBOR]** T. Ramananandro, G. Ebner, G. Martínez, N. Swamy. *Secure Parsing and
Serializing with Separation Logic Applied to CBOR, CDDL, and COSE.* ACM CCS 2025;
arXiv:2505.17335. CCS 2025 Distinguished Artifact Award.
→ **Separation-logic verification, not a parsing-differential study.** "EverCBOR" is the
artifact name; cite by title. Adjacent to our mdoc track at the *encoding* layer — which is
why our MD-9/MD-11 entries are marked *n/a*: encoding attacks collapse into digest coverage
for these formats.

**[HauckWIM]** F. Hauck. *Formal Security Analysis of OpenID for Verifiable Credentials.*
**Master's thesis, University of Stuttgart**, Institute of Information Security, completed
**2023** (released by the OpenID Foundation 2024-01-18). Supervisors D. Fett and
P. Hosseyni; examiner R. Küsters; supported by Verimi GmbH through the IDunion project.
Uses the Web Infrastructure Model (WIM).
→ **Preliminary and explicitly not peer-reviewed**, by the OIDF's own description; based on
the **May 2023** versions of OID4VP and OID4VCI. No new vulnerabilities identified.

**[Zischg]** M. Zischg. *Formal Analysis of the OpenID for Verifiable Credential Issuance
Protocol.* **Semester project, ETH Zurich**, Information Security Group, **2025**. Uses the
**Tamarin** prover to prove two core security properties of OID4VCI.
→ A **semester project, not a thesis or peer-reviewed paper** — state the document type
when citing. Uses a **different formalism** from [HauckWIM]; the two should not be
conflated into a single "Stuttgart/ETH" line of work.

## Implementation-level testing of token formats

**[TokenTimeBomb]** J. Yang, E. Wang, J. Chen, Q. Wang, Y. Zhang, H. Duan (Tsinghua
University), W. Xie, B. Wang (National University of Defense Technology). *Token Time Bomb:
Evaluating JWT Implementations for Vulnerability Discovery.* NDSS 2026.
→ **The nearest neighbour.** JWTeemo: FBNF grammar of JWT structure searched with
MCTS/UCT-Rand; 43 implementations across 10 languages; 31 previously unknown
vulnerabilities, 20 assigned CVEs. Covers **neither SD-JWT-VC nor ISO 18013-5**. See §10
for the target/method/purpose differentiation.

**[Chai]** C. Villa, S. Kim, A. Chu, A. Shakevsky, R. A. Popa. *Chai: Agentic Discovery of
Cryptographic Misuse Vulnerabilities.* arXiv:2606.26933, submitted **2026-06-25**.
→ **Preprint only — no peer-reviewed venue listed**, and three months old at the time of
writing. Weight it accordingly: it is concurrent work rather than established prior art.
→ **An LLM-agent system, not conventional differential testing.** Its differential stage
harnesses X.509, JWT and SAML libraries seeded with high-severity CVEs, then propagates
library-level flaws across a dependency graph. Reports 100+ vulnerabilities including
chain-validation bypasses and JWT fail-open/algorithm-confusion issues. Overlaps our JOSE
surface; does not cover SD-JWT selective disclosure or mdoc.

---

## Software under test

Versions are measured facts, pinned as tested (§6). Where a version changed during the
study it is dated explicitly.

| Package | Version | Ecosystem | Note |
|---|---|---|---|
| `@sd-jwt/core` | 0.20.1 | npm | |
| `sd-jwt` (sd-jwt-python) | 0.10.4 | PyPI | published 2024-02-16 |
| `@meeco/sd-jwt` | 1.2.4 | npm | published 2026-08-24 |
| `pymdoccbor` | 1.4.0 | PyPI | published 2026-07-21 |
| `@auth0/mdl` | 3.0.1 | npm | archived/deprecated |
| `@owf/mdoc` | 0.7.0, 0.8.0 | npm | 0.8.0 published **2026-09-16**, during the study |
| `isomdl` | 0.2.0 | crates.io | published 2025-10-09; only release |

---

## Residual caveats

All bibliographic gaps identified during the citation pass are now closed. Two caveats
remain, and neither is closeable by further lookup:

- **[ISO18013-5] is quoted second-hand, by necessity.** The standard is paywalled, so §9.3's
  numbered procedure is reproduced here from three independent public sources that quote it
  (pyMDOC-CBOR's `docs/DIAGN-VALIDATE.md`, walt.id's verifier documentation, and UIDAI's
  Aadhaar mdoc specification), corroborated by `@owf/mdoc`'s own source citing "18013-5
  9.3.1 step 4" at the equivalent check. **Keep that provenance visible in §7.5** rather
  than citing the standard as if consulted directly — a reviewer with access will check,
  and the honest framing is stronger than the alternative. Purchasing the standard would
  close this, at a cost the project's ₹0 constraint excludes.
- **[transcert] year ambiguity** — Crossref 2023 (issue), Semantic Scholar 2022
  (online-first). Noted in the entry; pick per the target venue's convention.

**Pre-submission check:** re-verify the [SD-JWT-VC] draft revision and every package version
in the table below immediately before submission. Both moved during this study —
`draft-ietf-oauth-sd-jwt-vc` is at revision 19 and still in IESG processing, and `@owf/mdoc`
published 0.8.0 mid-study, changing two results.
