#!/usr/bin/env bash
# Assemble the public Zenodo deposit bundle, deterministically and auditably.
#
# The deposit is the reproducible artifact plus the preprint. It deliberately
# omits everything that would (a) enable exploitation of a defect still under
# coordinated-disclosure embargo, (b) name a maintainer or the private working
# repo, or (c) expose internal project process. Exclusion is by allowlist: only
# the files named below are packed, so a new file cannot leak in by default.
#
# Usage:  bash tools/build_deposit.sh
# Output: eudi-credential-differential-testing-v<VER>.tar.gz  (+ .sha256)
set -euo pipefail
cd "$(dirname "$0")/.."

VER=2.0.0
STAGE="eudi-credential-differential-testing-v${VER}"
OUT="${STAGE}.tar.gz"

# ---- allowlist -------------------------------------------------------------
# Top-level files and whole directories that are safe to publish. Paper ships
# as LaTeX source + compiled PDF; the superseded Markdown drafts do not ship.
FILES=(
  README.md LICENSE CITATION.cff .zenodo.json
  Makefile requirements.txt run_demo.py
  tools/check_stability.py
  results/results.json
  paper/main.tex paper/main.pdf paper/references.bib
  paper/validation-rules.md paper/SOURCES.md
  paper/benchmark/make_tables.py
  paper/benchmark/strictness.tex paper/benchmark/divergence.tex
  paper/benchmark/strictness.dat paper/benchmark/divergence.dat
  paper/benchmark/summary.json
  paper/figures/fig-strictness.tex paper/figures/fig-divergence.tex
  paper/figures/fig-matrix.tex
)
# The whole harness ships, minus build products (node_modules, target, __pycache__),
# which are recreated by `make setup`. git ls-files gives exactly the tracked set.
# (portable read loop; bash 3.2 on macOS has no mapfile)
while IFS= read -r f; do FILES+=("$f"); done < <(git ls-files harness)

# ---- stage -----------------------------------------------------------------
rm -rf "$STAGE" "$OUT" "${OUT}.sha256"
for f in "${FILES[@]}"; do
  [ -f "$f" ] || { echo "MISSING: $f" >&2; exit 1; }
  mkdir -p "$STAGE/$(dirname "$f")"
  cp "$f" "$STAGE/$f"
done

# cases.json is withheld (it embeds the adversarial presentations), but make_tables.py
# needs the case metadata. Ship that alone, so `make tables` works from the archive.
python3 -I - results/cases.json "$STAGE/results/cases-index.json" <<'PY'
import json, sys
keep = ("id", "fmt", "rule_family", "operator", "expected", "spec_ref", "rationale",
        "security_assert")
cases = [{k: c.get(k) for k in keep} for c in json.load(open(sys.argv[1]))]
with open(sys.argv[2], "w") as f:
    json.dump(cases, f, indent=1, sort_keys=True)
    f.write("\n")
PY

# ---- exclusion audit, with positive controls -------------------------------
# Each check names a file/pattern that MUST be absent, and (where sensible) a
# control proving the check can fire, so an empty result means real absence.
fail=0
absent() { # <label> <path-under-stage>
  if [ -e "$STAGE/$2" ]; then echo "LEAK: $1 present ($2)" >&2; fail=1; fi
}
absent "disclosure dir"       "disclosure"
absent "weaponizable cases"   "results/cases.json"
absent "unredacted draft"     "paper/draft.md"
absent "internal status"      "paper/STATUS.md"
absent "stale preprint md"    "paper/preprint.md"
absent "lab notebook"         "lab-notebook.md"
absent "research design"      "research-design.md"

# No actual proof-of-concept FILE may be present (a filename string in the
# Makefile's guarded 'poc' target is fine -- it prints a withheld notice when the
# files are absent, as they are here).
if find "$STAGE" -name 'poc_*' | grep -q .; then
  echo "LEAK: proof-of-concept file present" >&2; fail=1; fi

# content greps over the staged tree: these tokens must not appear in any file
leak() { # <label> <regex>
  if grep -rIlE "$2" "$STAGE" >/dev/null 2>&1; then
    echo "LEAK: $1 -> $(grep -rIlE "$2" "$STAGE" | tr '\n' ' ')" >&2; fail=1; fi
}
leak "private repo name"      'Geek-ASR'
leak "maintainer handle"      '\bsbihel\b'
leak "AI attribution"         'Co-Authored-By|Anthropic'
leak "maintainer email"       '[a-z]+@(meeco\.me|openwallet)'
# attack payloads: only the results files can carry them; cases.json proves the check fires
PAYLOAD='"(presentation|verify_params)"[[:space:]]*:'
if grep -qE "$PAYLOAD" "$STAGE"/results/*.json; then echo "LEAK: attack payload in results/" >&2; fail=1; fi
grep -qE "$PAYLOAD" results/cases.json || { echo "CONTROL FAILED: payload check" >&2; fail=1; }
# positive control: the check engine works (author email IS expected in CITATION.cff)
grep -rIlE 'adityarekhe1030' "$STAGE" >/dev/null || { echo "CONTROL FAILED: author email not found" >&2; fail=1; }

[ "$fail" -eq 0 ] || { echo "ABORT: exclusion audit failed" >&2; rm -rf "$STAGE"; exit 1; }

# ---- archive ---------------------------------------------------------------
# Prefer GNU tar (gtar, or a GNU /usr/bin/tar on Linux) for a byte-stable archive
# with fixed mtime/owner and sorted names. On macOS's BSD tar, fall back to a
# plain archive with AppleDouble (._*) files suppressed. Either way the file SET
# is identical; only GNU tar additionally makes the bytes reproducible.
TAR=tar
command -v gtar >/dev/null 2>&1 && TAR=gtar
if "$TAR" --version 2>/dev/null | grep -qi gnu; then
  # gzip -n suppresses gzip's own embedded timestamp; without it the archive is
  # not byte-stable even with tar's --mtime fixed.
  "$TAR" --format=ustar --sort=name --mtime='2026-09-17 00:00:00Z' \
         --owner=0 --group=0 --numeric-owner \
         --use-compress-program='gzip -n' -cf "$OUT" "$STAGE"
else
  echo "note: GNU tar not found; archive is correct but not byte-reproducible" >&2
  COPYFILE_DISABLE=1 tar -czf "$OUT" "$STAGE"
fi

shasum -a 256 "$OUT" | tee "${OUT}.sha256"
echo "files: $(tar tzf "$OUT" | grep -vc '/$')   dirs: $(tar tzf "$OUT" | grep -c '/$')"
rm -rf "$STAGE"
echo "[built] $OUT"
