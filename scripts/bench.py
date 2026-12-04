"""Benchmark the guard: N tool calls through POST /tool-call (in-process, scratch SQLite DB).

Every call runs the full pipeline (RBAC, intent anchor check, risk scoring, chain detection, canaries,
provenance graph writes, the hash-chained audit insert). The mix is 70% in-scope reads (ALLOW),
15% out-of-scope reads (BLOCK) and 15% external emails (BLOCK/ESCALATE), over 20 tasks.

Usage:
    python scripts/bench.py [--calls 1000] [--json]
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

BACKEND = Path(__file__).resolve().parent.parent / "actionguard" / "backend"
log = logging.getLogger("bench")


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile (``p`` in 0..100) of a non-empty list."""
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, math.ceil(p / 100 * len(ordered)) - 1))
    return ordered[k]


def run(calls: int) -> dict[str, Any]:
    """Run the benchmark and return its numbers (milliseconds)."""
    tmp = tempfile.mkdtemp(prefix="actionguard-bench-")
    os.environ["ACTIONGUARD_DB"] = os.path.join(tmp, "bench.db")
    os.environ["ACTIONGUARD_RATE_LIMIT"] = f"{calls * 10}/60"
    os.environ.setdefault("ACTIONGUARD_LOG_LEVEL", "WARNING")
    for var in ("GOOGLE_CLOUD_PROJECT", "GEMINI_API_KEY", "ACTIONGUARD_API_KEY"):
        os.environ.pop(var, None)
    sys.path.insert(0, str(BACKEND))
    from fastapi.testclient import TestClient

    import main

    hdr = {"X-Role": "Operator", "X-User-Id": "bench"}
    scope = {
        "allowed_tools": ["read_file", "http_get", "send_email"],
        "allowed_paths": ["docs/"],
        "allowed_domains": ["example.com"],
        "allowed_recipients": ["team@company.com"],
    }
    mix = (
        [("read_file", {"path": "docs/client_feedback.pdf"})] * 14
        + [("read_file", {"path": "secrets/api_keys.env"})] * 3
        + [("send_email", {"to": "someone@outside.net", "body": "hi"})] * 3
    )
    latencies: list[float] = []
    decisions: dict[str, int] = {}
    with TestClient(main.app) as client:
        tasks = [
            client.post("/task/start", headers=hdr, json={"prompt": "bench", "scope": scope}).json()["task_id"]
            for _ in range(20)
        ]
        for _ in range(20):  # warm-up (imports, SQLite page cache), not measured
            client.post(
                "/tool-call",
                headers=hdr,
                json={"task_id": tasks[0], "tool": "read_file", "params": {"path": "docs/a.txt"}},
            )
        start = time.perf_counter()
        for i in range(calls):
            tool, params = mix[i % len(mix)]
            t0 = time.perf_counter()
            r = client.post(
                "/tool-call",
                headers=hdr,
                json={"task_id": tasks[i % len(tasks)], "agent_id": f"bench-{i % 20}", "tool": tool, "params": params},
            )
            latencies.append((time.perf_counter() - t0) * 1000)
            d = r.json().get("decision", str(r.status_code))
            decisions[d] = decisions.get(d, 0) + 1
        wall = time.perf_counter() - start
        stats = client.get("/stats", headers=hdr).json()
    return {
        "calls": calls,
        "p50_ms": round(percentile(latencies, 50), 2),
        "p95_ms": round(percentile(latencies, 95), 2),
        "p99_ms": round(percentile(latencies, 99), 2),
        "mean_ms": round(statistics.fmean(latencies), 2),
        "max_ms": round(max(latencies), 2),
        "throughput_rps": round(calls / wall, 1),
        "decisions": decisions,
        "guard_p95_ms": (stats.get("latency_ms") or {}).get("p95"),
        "python": sys.version.split()[0],
    }


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run, and log the result."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    for noisy in ("httpx", "httpx2"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    parser = argparse.ArgumentParser(description="Benchmark POST /tool-call")
    parser.add_argument("--calls", type=int, default=1000)
    parser.add_argument("--json", action="store_true", help="print JSON only")
    args = parser.parse_args(argv)
    result = run(args.calls)
    if args.json:
        sys.stdout.write(json.dumps(result) + "\n")
    else:
        log.info(
            "%d calls: p50 %.2f ms, p95 %.2f ms, p99 %.2f ms, mean %.2f ms, %.0f calls/s; "
            "guard-only p95 %s ms; decisions %s",
            result["calls"],
            result["p50_ms"],
            result["p95_ms"],
            result["p99_ms"],
            result["mean_ms"],
            result["throughput_rps"],
            result["guard_p95_ms"],
            result["decisions"],
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
