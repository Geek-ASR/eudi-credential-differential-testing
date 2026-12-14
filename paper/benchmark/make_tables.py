#!/usr/bin/env python3
"""Regenerate every table and figure dataset in the paper from the archived run.

No number in main.tex is typed by hand. This script reads results/results.json and
results/cases.json and classifies each (case, adapter) pair with exactly the
classify() that produced the report -- and with the same mechanism_gaps, taken from
run_demo.build_adapters() rather than re-listed here, so the paper and the harness
cannot drift apart. It then writes LaTeX table bodies and pgfplots data files into
paper/benchmark/.

This exists because the strictness table was once hand-maintained and silently went
stale: after four defect withdrawals reclassified a case from REJECT to AMBIGUOUS,
the table kept reporting the old denominators and contradicted the paper's own prose
(see paper section 9, "Our own tables drifted before we caught them").

Run:  ./.venv/bin/python paper/benchmark/make_tables.py
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from harness.analysis import classify  # noqa: E402
from harness.model import AdapterResult, Decision, Expectation, TestCase  # noqa: E402
from run_demo import build_adapters  # noqa: E402

RESULTS = ROOT / "results" / "results.json"
CASES = ROOT / "results" / "cases.json"
if not CASES.exists():
    # Public releases withhold cases.json because it embeds the adversarial presentations.
    # They ship this index instead: the same cases without presentation or verify_params,
    # neither of which rehydrate() uses.
    CASES = ROOT / "results" / "cases-index.json"

# Internal adapter name -> (display name, version, format, language) as printed in the
# paper. Keyed on the adapter's own self-reported name so a version bump shows up here
# as a KeyError rather than as a silently mislabelled row.
DISPLAY = {
    "auth0-mdl@3.0.1":                ("@auth0/mdl",    "3.0.1",  "mdoc",       "TS"),
    "sd-jwt-js(@sd-jwt/core)@0.20.1": ("@sd-jwt/core",  "0.20.1", "SD-JWT-VC",  "TS"),
    "owf-mdoc@0.7.0":                 ("@owf/mdoc",     "0.7.0",  "mdoc",       "TS"),
    "sd-jwt-python@0.10.4":           ("sd-jwt-python", "0.10.4", "SD-JWT-VC",  "Python"),
    "pymdoccbor@1.4.0":               ("pymdoccbor",    "1.4.0",  "mdoc",       "Python"),
    "sd-jwt-meeco@1.2.4":             ("@meeco/sd-jwt", "1.2.4",  "SD-JWT-VC",  "TS"),
    "isomdl@0.2.0":                   ("isomdl",        "0.2.0",  "mdoc",       "Rust"),
}

FMT_LABEL = {"sd-jwt-vc": "SD-JWT-VC", "mdoc": "mdoc"}


def rehydrate(case_json: dict, result_json: dict) -> tuple[TestCase, AdapterResult]:
    """Rebuild the minimum objects classify() needs. Mirrors tools/check_stability.py."""
    case = TestCase(
        id=case_json["id"],
        fmt=case_json["fmt"],
        rule_family=case_json["rule_family"],
        operator=case_json["operator"],
        presentation="",
        verify_params={},
        expected=Expectation(case_json["expected"]),
        spec_ref=case_json.get("spec_ref", ""),
        rationale=case_json.get("rationale", ""),
        security_assert=case_json.get("security_assert"),
    )
    res = AdapterResult(
        case_id=result_json["case_id"],
        adapter=result_json["adapter"],
        decision=Decision(result_json["decision"]),
        reason=result_json.get("reason", ""),
        payload=result_json.get("payload"),
    )
    return case, res


def tex_escape_pkg(name: str) -> str:
    """Package names carry @ and / but no TeX specials; \\texttt handles them as-is."""
    return name


def main() -> int:
    results = json.loads(RESULTS.read_text())
    cases_list = json.loads(CASES.read_text())
    cases = {c["id"]: c for c in cases_list}
    gaps = {a.name: dict(getattr(a, "mechanism_gaps", {}) or {}) for a in build_adapters()}

    unknown = {r["adapter"] for r in results} - set(DISPLAY)
    if unknown:
        print(f"FAIL: adapters not in DISPLAY (version bump?): {sorted(unknown)}")
        return 1

    # ---- classify every pair ------------------------------------------------------
    cls_by_pair: dict[tuple[str, str], str] = {}
    for r in results:
        case, res = rehydrate(cases[r["case_id"]], r)
        cls_by_pair[(r["case_id"], r["adapter"])] = classify(case, res, gaps.get(r["adapter"], {}))

    # ---- strictness, computed two ways so the denominator question is explicit -----
    per_adapter: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        per_adapter[r["adapter"]].append(r)

    rows = []
    print("=" * 96)
    print("STRICTNESS  (recomputed from the archived run)")
    print("=" * 96)
    for adapter, rs in per_adapter.items():
        correct = total = no_mech = default_off = 0
        misses: list[tuple[str, str]] = []
        for r in rs:
            c = cases[r["case_id"]]
            if c["expected"] != "reject":
                continue
            total += 1
            cl = cls_by_pair[(r["case_id"], adapter)]
            if cl == "ok-reject":
                correct += 1
            else:
                misses.append((r["case_id"], cl))
                if cl == "NO-MECHANISM":
                    no_mech += 1
                elif cl == "DEFAULT-OFF":
                    default_off += 1

        den_a = total - no_mech                 # what harness/analysis.py reports
        den_b = total - no_mech - default_off   # what the paper's table reports
        disp, ver, fmt, lang = DISPLAY[adapter]
        rows.append({
            "adapter": adapter, "name": disp, "version": ver, "fmt": fmt, "lang": lang,
            "correct": correct, "total": total, "no_mech": no_mech,
            "default_off": default_off, "den_a": den_a, "den_b": den_b,
        })
        print(f"\n{disp} {ver}  [{fmt}]")
        print(f"    default-config   : {correct}/{total} "
              f"({100.0 * correct / total:.0f}%)" if total else "    (no must-reject cases)")
        print(f"    adjusted (-nomech)        : {correct}/{den_a}"
              f" ({100.0 * correct / den_a:.0f}%)" if den_a else "")
        print(f"    adjusted (-nomech -defoff): {correct}/{den_b}"
              f" ({100.0 * correct / den_b:.0f}%)" if den_b else "")
        print(f"    no-mechanism={no_mech}  default-off={default_off}")
        for cid, cl in sorted(misses, key=lambda m: m[1]):
            print(f"        NOT REJECTED  {cid:44} {cl}")

    # ---- divergence by (format, rule family) --------------------------------------
    #
    # Two accounting decisions are made explicitly here, because the denominator is not
    # self-evident and an earlier hand-maintained version of this table chose differently:
    #
    #   1. A case evaluated by fewer than two implementations CANNOT diverge, so it is
    #      excluded from the denominator rather than counted as a non-divergence. Counting
    #      it as 0-of-1 would report "no disagreement" about a question never put to a
    #      second implementation. Such cases are reported separately instead.
    #   2. AMBIGUOUS cases ARE included. Divergence is a statement about whether
    #      implementations agree, not about whether they are correct; the spec being silent
    #      is precisely when agreement is most interesting. (They remain unscored in the
    #      strictness table, which is a different question.)
    dec_by_case: dict[str, dict[str, str]] = defaultdict(dict)
    for r in results:
        dec_by_case[r["case_id"]][r["adapter"]] = r["decision"]

    fam: dict[tuple[str, str], dict[str, int]] = defaultdict(
        lambda: {"diverged": 0, "multi": 0, "all": 0, "ambig": 0})
    diverged_ids: dict[tuple[str, str], list[str]] = defaultdict(list)
    single_ids: dict[tuple[str, str], list[str]] = defaultdict(list)
    for cid, c in cases.items():
        key = (c["fmt"], c["rule_family"])
        decs = dec_by_case.get(cid, {})
        fam[key]["all"] += 1
        if c["expected"] == "ambiguous":
            fam[key]["ambig"] += 1
        if len(decs) < 2:
            single_ids[key].append(cid)
            continue
        fam[key]["multi"] += 1
        if len(set(decs.values())) > 1:
            fam[key]["diverged"] += 1
            diverged_ids[key].append(cid)

    print("\n" + "=" * 96)
    print("DIVERGENCE BY RULE FAMILY")
    print("  diverged / cases evaluated by >=2 implementations")
    print("  (single-implementation cases cannot diverge and are excluded; ambiguous are kept)")
    print("=" * 96)
    ordered = sorted(
        fam.items(),
        key=lambda kv: (kv[0][0] != "sd-jwt-vc",
                        -(kv[1]["diverged"] / kv[1]["multi"]) if kv[1]["multi"] else 1.0,
                        kv[0][1]))
    for (f, rf), v in ordered:
        ratio = f"{v['diverged']}/{v['multi']}" if v["multi"] else "n/a"
        extra = []
        if v["ambig"]:
            extra.append(f"{v['ambig']} ambiguous")
        if single_ids[(f, rf)]:
            extra.append(f"{len(single_ids[(f, rf)])} single-impl")
        print(f"  {FMT_LABEL.get(f, f):10} {rf:22} {ratio:>6} of {v['all']} cases"
              + (f"   [{'; '.join(extra)}]" if extra else "")
              + (f"\n{'':42}{', '.join(diverged_ids[(f, rf)])}" if v["diverged"] else ""))

    singles = [cid for cid, c in cases.items() if len(dec_by_case.get(cid, {})) < 2]
    print(f"\n  cases reaching <2 implementations ({len(singles)}): {', '.join(sorted(singles))}")

    # ---- flagged-outcome census ---------------------------------------------------
    census: dict[str, int] = defaultdict(int)
    for cl in cls_by_pair.values():
        census[cl] += 1
    print("\n" + "=" * 96)
    print("CLASSIFICATION CENSUS  (all 122 pairs)")
    print("=" * 96)
    for k in sorted(census, key=lambda k: -census[k]):
        print(f"  {k:20} {census[k]}")

    n_cases = len(cases)
    n_pairs = len(cls_by_pair)
    n_ambig = sum(1 for c in cases.values() if c["expected"] == "ambiguous")
    print(f"\n  cases={n_cases}  pairs={n_pairs}  adapters={len(per_adapter)}  ambiguous={n_ambig}")

    # ---- emit LaTeX + pgfplots ----------------------------------------------------
    rows.sort(key=lambda r: (-(r["correct"] / r["total"] if r["total"] else 0), r["name"]))

    strict_tex = []
    for r in rows:
        dpct = 100.0 * r["correct"] / r["total"] if r["total"] else float("nan")
        mpct = 100.0 * r["correct"] / r["den_b"] if r["den_b"] else float("nan")
        bold = r"\bfseries " if abs(mpct - 100.0) < 1e-9 else ""
        strict_tex.append(
            f"{bold}\\pkg{{{tex_escape_pkg(r['name'])}}} {r['version']} & {r['fmt']} & "
            f"{r['correct']}/{r['total']} ({dpct:.0f}\\%) & "
            f"{r['correct']}/{r['den_b']} ({mpct:.0f}\\%) \\\\"
        )
    # Each file carries its own complete tabular rather than a bare run of rows. A
    # fragment ending in "\\" that is \input *inside* a tabular fails with "Misplaced
    # \noalign" at the following \bottomrule, because TeX's lookahead after \\ (for the
    # optional [len] argument) runs past the end of the file. Emitting the whole
    # environment sidesteps the file boundary entirely.
    (HERE / "strictness.tex").write_text(
        "%% GENERATED by benchmark/make_tables.py -- do not edit by hand.\n"
        "\\begin{tabular}{@{}llrr@{}}\n"
        "\\toprule\n"
        "\\textbf{Implementation} & \\textbf{Format} & \\textbf{Default} & "
        "\\textbf{Adjusted} \\\\\n"
        "\\midrule\n"
        + "\n".join(strict_tex) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n")

    with (HERE / "strictness.dat").open("w") as fh:
        fh.write("label\tdefault\tadjusted\n")
        for r in rows:
            dpct = 100.0 * r["correct"] / r["total"] if r["total"] else 0.0
            mpct = 100.0 * r["correct"] / r["den_b"] if r["den_b"] else 0.0
            fh.write(f"{{{r['name']} {r['version']}}}\t{dpct:.1f}\t{mpct:.1f}\n")

    div_tex, div_dat = [], ["family\tdiverged\ttotal\tratio\tfmt\n"]
    for (f, rf), v in ordered:
        if rf == "baseline":
            continue  # valid-baseline controls are a gate, not a rule family under test
        d, t = v["diverged"], v["multi"]
        mark = r"$^{\dagger}$" if single_ids[(f, rf)] else ""
        cell = f"{d} / {t}" if t else r"\textemdash"
        div_tex.append(
            f"{FMT_LABEL.get(f, f)} & \\rulefam{{{rf}}}{mark} & {v['all']} & {cell} \\\\")
        if t:
            div_dat.append(f"{{{rf}}}\t{d}\t{t}\t{100.0 * d / t:.1f}\t{FMT_LABEL.get(f, f)}\n")
    (HERE / "divergence.tex").write_text(
        "%% GENERATED by benchmark/make_tables.py -- do not edit by hand.\n"
        "\\begin{tabular}{@{}llrr@{}}\n"
        "\\toprule\n"
        "\\textbf{Format} & \\textbf{Rule family} & \\textbf{Cases} & "
        "\\textbf{Diverged} \\\\\n"
        "\\midrule\n"
        + "\n".join(div_tex) + "\n"
        "\\bottomrule\n"
        "\\end{tabular}\n")
    (HERE / "divergence.dat").write_text("".join(div_dat))

    # ---- figures ------------------------------------------------------------------
    # Emitted as complete, ready-to-\input pgfplots/TikZ sources with the values baked
    # in, rather than as .dat files parsed at compile time. Package names carry @ and /
    # and rule families carry hyphens; baking the values in means the escaping is done
    # once, here, instead of depending on pgfplots' file parser.
    figdir = HERE.parent / "figures"
    figdir.mkdir(exist_ok=True)

    # Figure 1 -- validation strictness, two series per library.
    n = len(rows)
    lab, d_co, m_co = [], [], []
    for i, r in enumerate(rows):
        y = n - i                                  # best-scoring library at the top
        dpct = 100.0 * r["correct"] / r["total"] if r["total"] else 0.0
        mpct = 100.0 * r["correct"] / r["den_b"] if r["den_b"] else 0.0
        d_co.append(f"({dpct:.1f},{y})")
        m_co.append(f"({mpct:.1f},{y})")
    for r in reversed(rows):                       # yticklabels run bottom-to-top
        lab.append(f"{{\\texttt{{{r['name']}}} {r['version']}}}")

    (figdir / "fig-strictness.tex").write_text(r"""%% GENERATED by benchmark/make_tables.py -- do not edit by hand.
\begin{tikzpicture}
\begin{axis}[
    xbar, bar width=3.4pt, width=0.54\columnwidth, height=5.6cm,
    enlarge y limits={abs=0.42}, xmin=0, xmax=100,
    xtick={0,50,100}, xticklabel={\pgfmathprintnumber{\tick}\%},
    ytick={1,...,""" + str(n) + r"""}, yticklabels={""" + ",".join(lab) + r"""},
    ytick style={draw=none}, y tick label style={font=\scriptsize},
    x tick label style={font=\scriptsize},
    xlabel={\footnotesize validation strictness}, xmajorgrids,
    grid style={draw=black!12}, axis lines*=left, clip=false,
    legend style={font=\scriptsize, at={(0.5,1.07)}, anchor=south, draw=none,
                  legend columns=2, column sep=1ex},
]
\addplot[draw=none, fill=barmech] coordinates {""" + " ".join(m_co) + r"""};
\addplot[draw=none, fill=bardflt] coordinates {""" + " ".join(d_co) + r"""};
\legend{mechanism-adjusted, default configuration}
\end{axis}
\end{tikzpicture}
""")

    # Figure 2 -- divergence rate by rule family.
    dv = [(f, rf, v) for (f, rf), v in ordered if rf != "baseline" and v["multi"]]
    m = len(dv)
    dlab, dco = [], []
    for i, (f, rf, v) in enumerate(dv):
        dco.append((f"({100.0 * v['diverged'] / v['multi']:.1f},{m - i})", f,
                    f"{v['diverged']}/{v['multi']}"))
    # The format is carried by bar colour and the legend, so it is left out of the tick
    # label: repeating it there is what pushed this figure past the column width.
    for f, rf, v in reversed(dv):
        dlab.append(f"{{\\texttt{{{rf}}}}}")
    sd_co = " ".join(c for c, f, _ in dco if f == "sd-jwt-vc")
    md_co = " ".join(c for c, f, _ in dco if f == "mdoc")

    (figdir / "fig-divergence.tex").write_text(r"""%% GENERATED by benchmark/make_tables.py -- do not edit by hand.
\begin{tikzpicture}
\begin{axis}[
    xbar, bar width=4.4pt, width=0.58\columnwidth, height=6.0cm,
    enlarge y limits={abs=0.6}, xmin=0, xmax=100,
    xtick={0,50,100}, xticklabel={\pgfmathprintnumber{\tick}\%},
    ytick={1,...,""" + str(m) + r"""}, yticklabels={""" + ",".join(dlab) + r"""},
    ytick style={draw=none}, y tick label style={font=\scriptsize},
    x tick label style={font=\scriptsize},
    xlabel={\footnotesize cases in which implementations disagree}, xmajorgrids,
    grid style={draw=black!12}, axis lines*=left, clip=false,
    legend style={font=\scriptsize, at={(0.5,1.05)}, anchor=south, draw=none,
                  legend columns=2, column sep=1ex},
]
\addplot[draw=none, fill=fmtsd] coordinates {""" + sd_co + r"""};
\addplot[draw=none, fill=fmtmd] coordinates {""" + md_co + r"""};
\legend{SD-JWT-VC, ISO mdoc}
\end{axis}
\end{tikzpicture}
""")

    # Figure 3 -- the full (case x implementation) outcome matrix.
    fill = {
        "ok-reject": "clsok", "ok-accept": "clsok",
        "ambig-accept": "clsambig", "ambig-reject": "clsambig", "ambig-error": "clsambig",
        "MISSED-CHECK": "clsmissed", "NO-MECHANISM": "clsnomech",
        "DEFAULT-OFF": "clsdefoff", "CLAIM-FORGERY": "clsforge",
    }
    ad_order = [a for a in DISPLAY if DISPLAY[a][2] == "SD-JWT-VC"] + \
               [a for a in DISPLAY if DISPLAY[a][2] == "mdoc"]
    cs_order = sorted(cases.values(),
                      key=lambda c: (c["fmt"] != "sd-jwt-vc", c["rule_family"], c["id"]))

    # Sized for a two-column figure* float: the matrix was unreadable at
    # single-column scale, so cells and labels are enlarged rather than thinned.
    cw, ch = 0.78, 0.315           # cell width / height in cm
    body = []
    for ri, c in enumerate(cs_order):
        y = -ri * ch
        body.append(rf"\node[anchor=east, font=\tiny] at (-0.10,{y + ch / 2:.3f}) "
                    rf"{{\texttt{{{c['id'].replace('_', '-')}}}}};")
        for ci, a in enumerate(ad_order):
            cl = cls_by_pair.get((c["id"], a))
            x = ci * cw
            col = fill.get(cl, "white") if cl else "clsnone"
            body.append(rf"\fill[{col}, draw=black!22, line width=0.2pt] "
                        rf"({x:.3f},{y:.3f}) rectangle ({x + cw:.3f},{y + ch:.3f});")
    hdr = []
    for ci, a in enumerate(ad_order):
        disp, ver, _f, _l = DISPLAY[a]
        # 90 degrees, not an angle: at 7 columns of 0.5cm a slanted label overruns its
        # neighbour, which is what made the first render's header unreadable.
        hdr.append(rf"\node[rotate=90, anchor=west, font=\tiny] at "
                   rf"({ci * cw + cw / 2:.3f},0.06) {{\texttt{{{disp}}}}};")

    (figdir / "fig-matrix.tex").write_text(
        "%% GENERATED by benchmark/make_tables.py -- do not edit by hand.\n"
        "\\begin{tikzpicture}\n" + "\n".join(hdr) + "\n" + "\n".join(body) +
        "\n\\end{tikzpicture}\n")

    print(f"[written] figures/fig-strictness.tex fig-divergence.tex fig-matrix.tex "
          f"({len(cs_order)} rows x {len(ad_order)} cols)")

    # Machine-readable summary the prose can be diffed against.
    summary = {
        "n_cases": n_cases, "n_pairs": n_pairs, "n_adapters": len(per_adapter),
        "n_ambiguous": n_ambig,
        "census": dict(census),
        "strictness": rows,
        "divergence": [{"fmt": FMT_LABEL.get(f, f), "family": rf,
                        "diverged": v["diverged"], "evaluated_by_2plus": v["multi"],
                        "cases": v["all"], "ambiguous": v["ambig"],
                        "single_impl_cases": single_ids[(f, rf)]}
                       for (f, rf), v in ordered],
    }
    (HERE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    print("\n[written] strictness.tex strictness.dat divergence.tex divergence.dat summary.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
