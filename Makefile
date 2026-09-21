# Reproducibility entry points. Everything is free/open-source and runs locally.
#
#   make setup             one-time: Python venv, Node deps, Rust adapters
#   make reproduce         re-run the full suite (OVERWRITES results/*.json)
#   make verify-stability  run the suite twice; compare decisions and classifications
#   make tables            regenerate the paper's tables and figures from results/
#   make paper             tables, then typeset paper/main.pdf (needs TeX Live)
#   make poc               disclosure proofs-of-concept (withheld from public releases)
#   make clean             drop results/*.json (DELETES the archived run)

VENV := ./.venv
PY   := $(VENV)/bin/python
PIP  := $(VENV)/bin/pip
NODE_DIR := harness/adapters/node
RUST_DIR := harness/adapters/rust

PAPER := paper

.PHONY: setup reproduce poc verify-stability paper tables clean clean-paper

# Regenerate every table and figure in the manuscript from the archived run, then
# typeset. The tables are never edited by hand: make_tables.py imports the same
# classify() and the same adapter capability declarations that produced the run, so
# the paper cannot drift away from the data (it did once; see paper/STATUS.md).
tables:
	$(PY) $(PAPER)/benchmark/make_tables.py

paper: tables
	cd $(PAPER) && pdflatex -interaction=nonstopmode -halt-on-error main.tex
	cd $(PAPER) && bibtex main
	cd $(PAPER) && pdflatex -interaction=nonstopmode -halt-on-error main.tex
	cd $(PAPER) && pdflatex -interaction=nonstopmode -halt-on-error main.tex
	@echo "[built] $(PAPER)/main.pdf"

setup:
	python3 -m venv $(VENV)
	$(PIP) install --quiet --upgrade pip
	$(PIP) install --quiet -r requirements.txt
	cd $(NODE_DIR) && npm install --no-fund --no-audit
	# Rust adapter (spruceid/isomdl, the third mdoc lineage). Both revisions are built:
	# the released crate (scored) and an immutable pinned commit (pre-release comparison).
	# Cargo.lock is committed, so dependency resolution is reproducible.
	cd $(RUST_DIR)/isomdl_released && cargo build --locked
	cd $(RUST_DIR)/isomdl_pinned   && cargo build --locked

reproduce:
	$(PY) run_demo.py

poc:
	@if [ -f disclosure/poc_pymdoccbor_untrusted_issuer.py ]; then \
	  echo "== D-1: pyMDOC-CBOR accepts an untrusted, self-signed issuer =="; \
	  $(PY) disclosure/poc_pymdoccbor_untrusted_issuer.py || true; \
	  echo; \
	  echo "== D-3: sd-jwt-python silently drops unreferenced disclosures =="; \
	  $(PY) disclosure/poc_sdjwt_python_unmatched_disclosure.py || true; \
	else \
	  echo "Proof-of-concept code is withheld from this release while coordinated"; \
	  echo "vulnerability disclosure is ongoing. See README.md."; \
	fi

verify-stability:
	@echo "Running the suite twice and comparing decisions..."
	$(PY) tools/check_stability.py

clean:
	rm -f results/*.json
