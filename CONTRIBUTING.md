# Contributing to ActionGuard

## Setup

```bash
make install     # Python venv with requirements-dev.txt, plus npm ci (tailwindcss, jsdom, axe-core)
make run         # http://localhost:8000/ui
```

Python 3.12 or 3.13 and Node.js 20+ are needed. Node is only used for tooling and tests: the server is pure Python.

## Before you open a pull request

```bash
make test        # ruff, mypy --strict, bandit, pip-audit, asset-hash check, pytest with coverage >= 96%
make e2e         # real server + real dashboard: axe-core on every view and every Attack Lab scenario
```

CI runs the same checks on Python 3.12 and 3.13 and blocks the merge if any fails.

## Rules the code follows

1. **Every decision returns a reason.** Any function or endpoint that allows, blocks, escalates or contains returns a
   human-readable reason (tested by `tests/test_rbac_rule7.py`).
2. **Fail closed.** A call into a pluggable engine goes through `interception.call_teammate()`; an error, timeout or
   wrong return type means BLOCK.
3. **Fixed engine signatures.** `risk.py`, `chains.py`, `recovery.py` (M2) and `canary.py`, `containment.py` (M3)
   keep the signatures in [API_CONTRACT.md](API_CONTRACT.md); `tests/test_contracts.py` checks them.
4. **Static SQL only.** No f-strings or concatenation in SQL: use `?` parameters, `json_each(?)` for lists, and
   `? IS NULL OR col = ?` for optional filters.
5. **Logging, not print.** Use `logconfig.get_logger(__name__)`; pass structured data with `extra={"fields": {...}}`.
6. **Types and docs.** New backend code is fully typed (mypy strict) and has Google-style docstrings.
7. **Frontend.** One palette (tokens in `style.css`), no emoji, no `innerHTML` with server data (use `el()` /
   `textContent`), no inline `onclick` or `style=` attributes (the CSP forbids them), every control labelled,
   text contrast at least 4.5:1, nothing conveyed by colour alone, animations respect `prefers-reduced-motion`.
8. **Assets.** After changing `index.html`, `app.js` or `style.css`, run `make assets` (rebuilds the minified
   Tailwind CSS and stamps content hashes into `index.html`); CI fails if you forget.

## Tests

- Put a test next to the behaviour it checks; mark it `unit`, `api` or `e2e` (unmarked tests are classified
  automatically in `tests/conftest.py`).
- Each test gets a fresh SQLite database and outbox (`fresh_state` fixture); never depend on test order.
- Mock Google services: tests must never reach the network.

## Commits and pull requests

Small, focused commits with an imperative subject ("Add path-traversal scenario"). Describe in the pull request
what changed, why, and how you tested it.
