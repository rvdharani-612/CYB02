"""Stamp content hashes into the dashboard's asset URLs (cache busting for the one-year immutable cache).

index.html loads ``tailwind.min.css?v=<hash>``, ``style.css?v=<hash>`` and ``app.js?v=<hash>``. The server
caches ``/ui`` assets that carry ``v=`` for a year, so the hash must change whenever the file does.

Usage:
    python scripts/stamp_assets.py           # rewrite index.html
    python scripts/stamp_assets.py --check   # exit 1 if index.html is out of date (CI, tests)
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import re
import sys
from pathlib import Path

FRONTEND = Path(__file__).resolve().parent.parent / "actionguard" / "frontend"
ASSETS = ("tailwind.min.css", "style.css", "app.js")
log = logging.getLogger("stamp_assets")


def digest(name: str, frontend: Path = FRONTEND) -> str:
    """The first 10 hex characters of the file's SHA-256."""
    return hashlib.sha256((frontend / name).read_bytes()).hexdigest()[:10]


def stamp(html: str, frontend: Path = FRONTEND) -> str:
    """Return ``html`` with every asset reference carrying its current content hash."""
    for name in ASSETS:
        html = re.sub(rf'(["/]){re.escape(name)}\?v=[0-9a-z]+"', rf'\g<1>{name}?v={digest(name, frontend)}"', html)
    return html


def main(argv: list[str] | None = None) -> int:
    """Stamp (or, with --check, verify) index.html; returns the process exit code."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if index.html is not up to date")
    args = parser.parse_args(argv)
    index = FRONTEND / "index.html"
    html = index.read_text(encoding="utf-8")
    new = stamp(html)
    if args.check:
        if new != html:
            log.error("index.html asset hashes are stale: run `make assets`")
            return 1
        log.info("index.html asset hashes are current")
        return 0
    if new != html:
        index.write_text(new, encoding="utf-8")
    log.info("stamped %s", ", ".join(f"{n}?v={digest(n)}" for n in ASSETS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
