# ActionGuard developer commands. `make test` = lint + types + security scan + the full suite with coverage.
PY      ?= .venv/bin/python
PORT    ?= 8000

.PHONY: help install lint types security test test-fast e2e assets assets-check bench run demo clean

help:            ## list the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-13s %s\n", $$1, $$2}'

install:         ## Python + Node dev dependencies
	python3 -m venv .venv && $(PY) -m pip install -r requirements-dev.txt
	npm ci

lint:            ## ruff (E, F, I, B, UP, SIM, S, RUF)
	$(PY) -m ruff check actionguard scripts tests

types:           ## mypy --strict on the backend
	$(PY) -m mypy

security:        ## bandit (medium+) and pip-audit
	$(PY) -m bandit -q -c pyproject.toml -r actionguard/backend scripts -ll
	$(PY) -m pip_audit -r requirements.txt

test: lint types security assets-check  ## everything CI runs, with coverage (fails under 96%)
	$(PY) -m pytest -q --cov=actionguard/backend --cov-report=term-missing --cov-fail-under=96

test-fast:       ## the suite without lint/types (unit + api tiers only)
	$(PY) -m pytest -q -m "unit or api"

e2e:             ## real server + real dashboard in jsdom: axe-core and every Attack Lab scenario
	$(PY) -m pytest -q -m e2e

assets:          ## rebuild the minified Tailwind CSS and stamp content hashes into index.html
	npm run build:css
	$(PY) scripts/stamp_assets.py

assets-check:    ## fail if index.html's asset hashes are stale
	$(PY) scripts/stamp_assets.py --check

bench:           ## 1000 guarded tool calls: p50 / p95 / p99
	$(PY) scripts/bench.py --calls 1000

run:             ## serve the API and dashboard on http://localhost:$(PORT)/ui
	cd actionguard/backend && ../../$(PY) -m uvicorn main:app --port $(PORT)

demo:            ## the terminal demo against a running server
	$(PY) scripts/demo_cli.py http://localhost:$(PORT)

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage coverage.xml htmlcov
