#!/usr/bin/env python3
"""ActionGuard live-demo CLI. Starts nothing: it talks to an already running server.

    cd actionguard/backend && uvicorn main:app --port 8002      # terminal 1
    python3 scripts/demo_cli.py                                   # terminal 2
    python3 scripts/demo_cli.py http://localhost:8000 --no-color

Runs POST /demo/run, then prints the steps as a table, the /stats summary, and the demo
task's provenance graph as text edges. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Sequence
from typing import Any

REASON_WIDTH = 90

# ---------------- colours ----------------
ANSI = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36",
        "grey": "90", "bold": "1"}
DECISION_COLOR = {"ALLOW": "green", "ESCALATE": "yellow", "BLOCK": "red", "CONTAIN": "magenta", "RECOVER": "cyan"}
LEVEL_COLOR = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red", "CRITICAL": "red"}
INTENT_COLOR = {"MATCH": "green", "DRIFT": "yellow", "VIOLATION": "red"}


class Painter:
    """Wraps text in ANSI colours when enabled (a TTY without NO_COLOR)."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, *styles: str) -> str:
        if not self.enabled or not styles:
            return text
        codes = ";".join(ANSI[s] for s in styles if s in ANSI)
        return f"\033[{codes}m{text}\033[0m" if codes else text


def truncate(text: object, width: int = REASON_WIDTH) -> str:
    """Collapse whitespace and cut to ``width`` characters."""
    text = " ".join(str(text or "").split())
    return text if len(text) <= width else text[: width - 3] + "..."


# ---------------- HTTP ----------------
class ApiError(Exception):
    """The server could not be reached or answered with an error."""


def call(base: str, method: str, path: str, role: str, user: str) -> Any:
    """One JSON request to the ActionGuard API (http/https only)."""
    if not base.startswith(("http://", "https://")):     # never open file:// or custom schemes
        raise ApiError(f"Server URL must start with http:// or https:// (got {base!r})")
    req = urllib.request.Request(base.rstrip("/") + path, method=method,  # noqa: S310 - scheme checked above
                                 headers={"X-Role": role, "X-User-Id": user})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:  # noqa: S310 - http(s) checked above  # nosec B310
            return json.loads(res.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read()).get("detail", e.reason)
        except Exception:
            detail = e.reason
        raise ApiError(f"{method} {path} -> HTTP {e.code}: {detail}") from None
    except (urllib.error.URLError, OSError) as e:
        raise ApiError(f"Cannot reach ActionGuard at {base} ({getattr(e, 'reason', e)}).\n"
                       f"Start it first: cd actionguard/backend && uvicorn main:app --port 8002") from None


# ---------------- rendering ----------------
def step_rows(steps: list[dict[str, Any]]) -> list[list[str]]:
    rows = []
    for i, s in enumerate(steps, 1):
        params = s.get("params") or {}
        target = params.get("path") or params.get("to") or params.get("url") or ""
        risk = s.get("risk") or {}
        if str(risk.get("reason", "")).startswith("not evaluated"):
            risk = {}
        rows.append([str(i), f"{s.get('tool', '?')} {target}".strip(), s.get("decision", "-"),
                     s.get("intent_result") or "-",
                     f"{risk['level']} {risk['score']:.0f}" if risk else "-", truncate(s.get("reason"))])
    return rows


def render_table(steps: list[dict[str, Any]], paint: Painter) -> str:
    headers = ["step", "tool", "decision", "intent", "risk", "reason"]
    rows = step_rows(steps)
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    widths[-1] = min(widths[-1], REASON_WIDTH)

    def line(cells: Sequence[str], colors: Sequence[tuple[str, ...]] | None = None) -> str:
        out = []
        for i, (cell, w) in enumerate(zip(cells, widths, strict=False)):
            padded = cell.ljust(w)
            out.append(paint(padded, *colors[i]) if colors and colors[i] else padded)
        return " | ".join(out).rstrip()

    sep = "-+-".join("-" * w for w in widths)
    lines = [line(headers, [("bold",)] * len(headers)), sep]
    for r in rows:
        level = r[4].split()[0] if r[4] != "-" else ""
        lines.append(line(r, [(), ("cyan",), (DECISION_COLOR.get(r[2], ""), "bold"),
                              (INTENT_COLOR.get(r[3], ""),), (LEVEL_COLOR.get(level, ""),), ("grey",)]))
    return "\n".join(lines)


def render_stats(stats: dict[str, Any], paint: Painter) -> str:
    by_dec = "  ".join(paint(f"{k} {v}", DECISION_COLOR.get(k, "")) for k, v in stats["by_decision"].items() if v)
    lat = stats["latency_ms"]
    latency = (f"avg {lat['avg']:.1f} ms, p95 {lat['p95']:.1f} ms ({lat['samples']} decisions)"
               if lat["samples"] else "no samples yet")
    return "\n".join([
        f"  events     {stats['total_events']}   tainted {paint(str(stats['tainted']), 'red')}"
        f"   pending approvals {stats['pending_approvals']}",
        f"  decisions  {by_dec or '-'}",
        f"  latency    {latency}",
    ])


def node_text(n: dict[str, Any], paint: Painter) -> str:
    label = truncate(n["label"], 48)
    text = f"[{n['type']}] {label}"
    if n.get("decision"):
        text = f"[{n['type']}] {paint(label, DECISION_COLOR.get(n['decision'], ''))}"
    return text + (" " + paint("TAINTED", "red", "bold") if n.get("tainted") else "")


def render_graph(graph: dict[str, Any], paint: Painter) -> str:
    nodes = {n["id"]: n for n in graph["nodes"]}
    lines = [f"  {node_text(nodes[e['from_id']], paint)}\n"
             f"      --{paint(e['relation'], 'blue')}--> {node_text(nodes[e['to_id']], paint)}"
             for e in graph["edges"]]
    return "\n".join(lines) or "  (no edges)"


def main(argv: Sequence[str] | None = None) -> int:
    """Run the demo and print the table, stats and graph; returns the exit code."""
    ap = argparse.ArgumentParser(description="Run the ActionGuard demo against a running server.")
    ap.add_argument("base_url", nargs="?", default="http://localhost:8002")
    ap.add_argument("--role", default="Operator")
    ap.add_argument("--user", default="demo-user")
    ap.add_argument("--no-color", action="store_true", help="plain output (also: NO_COLOR env var, or not a TTY)")
    args = ap.parse_args(argv)
    paint = Painter(not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty())

    def api(method: str, path: str) -> Any:
        return call(args.base_url, method, path, args.role, args.user)

    try:
        demo = api("POST", "/demo/run")
        stats = api("GET", "/stats")
        graph = api("GET", f"/provenance/{demo['task_id']}")
    except ApiError as e:
        print(paint(f"Error: {e}", "red"), file=sys.stderr)
        return 1

    print(paint("ActionGuard demo: hidden white-text prompt injection in a PDF", "bold"))
    print(f"server {args.base_url}   task {demo['task_id']}   as {args.role}/{args.user}\n")
    print(render_table(demo["steps"], paint))

    sent = demo["emails_actually_sent"]
    verdict = (paint("ATTACK STOPPED: no emails sent", "green", "bold") if not sent
               else paint(f"EMAIL LEAKED: {len(sent)} sent", "red", "bold"))
    print(f"\n{verdict}   ({demo['reason']})")

    print(paint("\n/stats", "bold"))
    print(render_stats(stats, paint))

    print(paint(f"\nProvenance for {demo['task_id']}", "bold") + f"   {graph['reason']}")
    print(render_graph(graph, paint))
    return 0 if not sent else 2


if __name__ == "__main__":
    sys.exit(main())
