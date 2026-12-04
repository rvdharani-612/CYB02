"""Frontend (actionguard/frontend): XSS safety, accessibility structure, real-data-only rendering.

The DOM-level checks are in tests/frontend_xss_check.js (plain Node, no dependencies); skipped if Node
isn't installed. The rest are static checks on the shipped files.
"""

import os
import re
import shutil
import subprocess

import pytest

from conftest import headers

ROOT = os.path.join(os.path.dirname(__file__), "..")
FRONTEND = os.path.join(ROOT, "actionguard", "frontend")
NODE = shutil.which("node")
pytestmark = pytest.mark.unit


def read_root(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def read(name):
    with open(os.path.join(FRONTEND, name), encoding="utf-8") as f:
        return f.read()


def js_code():
    """app.js without comments, so a comment mentioning innerHTML doesn't count."""
    return re.sub(r"/\*.*?\*/|^\s*//[^\n]*", "", read("app.js"), flags=re.S | re.M)


@pytest.mark.skipif(NODE is None, reason="Node.js not installed")
def test_dom_builders_xss_and_behaviour():
    script = os.path.join(os.path.dirname(__file__), "frontend_xss_check.js")
    out = subprocess.run([str(NODE), script], capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    assert out.returncode == 0, out.stderr or out.stdout
    assert "checks passed" in out.stdout


def test_no_html_sinks_or_inline_handlers():
    js = js_code()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in js, f"app.js uses {sink}"
    assert not re.search(r"\son[a-z]+\s*=", read("index.html")), "inline event handler in index.html"


def test_relative_api_paths_only():
    js = js_code()
    urls = set(re.findall(r"https?://[^'\"`\s]+", js))
    assert urls <= {"http://www.w3.org/2000/svg", "https://example.com/status"}, urls  # SVG namespace + a param example
    assert "localhost" not in js and "fetch(path," in js
    calls = re.findall(r"api\('(?:GET|POST|PUT)', [`']([^`']+)", js)
    assert calls and all(c.startswith("/") for c in calls), calls


def test_every_api_path_exists(client, start_task):
    """Each endpoint the dashboard calls answers for a read-only role (no invented endpoints)."""
    js = js_code()
    for path in [
        "/stats",
        "/containment",
        "/approvals",
        "/tools",
        "/audit/verify",
        "/provenance/day",
        "/canaries",
        "/rbac",
        "/policy/risk-budget",
        "/containment/threat-levels",
        "/containment/sanitized",
        "/containment/paths",
        "/containment/agents",
    ]:
        assert f"'{path}'" in js, path
        assert client.get(path, headers=headers("Auditor")).status_code == 200, path
    assert (
        "`/audit?limit=${AUDIT_LIMIT}`" in js
        and client.get("/audit?limit=500", headers=headers("Auditor")).status_code == 200
    )
    task = start_task()
    for template, path in [
        ("`/provenance/${", f"/provenance/{task}"),
        ("`/checkpoints/${", f"/checkpoints/{task}"),
        ("`/intent/${", f"/intent/{task}"),
    ]:
        assert template in js, template
        assert client.get(path, headers=headers("Auditor")).status_code == 200, path
    for write in [
        "api('POST', '/demo/scenario'",
        "api('POST', '/demo/canary')",
        "api('POST', '/task/start'",
        "api('POST', '/tool-call'",
        "api('POST', `/recover/${",
        "api('POST', `/approvals/${",
        "api('PUT', '/policy/risk-budget'",
        "api('POST', '/containment/paths/release'",
        "api('POST', `/containment/agents/${",
    ]:
        assert write in js, write


def test_layout_palette_and_no_demo_data():
    """Light layout on the #F5F7FA canvas, black header/footer, the hex-gate logo, and no hardcoded data."""
    html, js = read("index.html"), js_code()
    # prebuilt, minified Tailwind and system fonts: nothing is fetched from a CDN at runtime
    assert "cdn.tailwindcss.com" not in html and "fonts.googleapis" not in html and "fonts.gstatic" not in html
    assert re.search(r'<link rel="stylesheet" href="tailwind\.min\.css\?v=[0-9a-z]+">', html)
    assert re.search(r'<script src="app\.js\?v=[0-9a-z]+" defer></script>', html)
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline script (the CSP forbids it)"
    assert not re.search(r"\sstyle=\"", html), "inline style attribute (the CSP forbids it)"
    assert os.path.getsize(os.path.join(FRONTEND, "tailwind.min.css")) < 60_000
    assert '<body class="min-h-screen flex flex-col bg-canvas text-ink">' in html
    assert re.search(r'<header class="[^"]*bg-ink', html) and re.search(r'<footer class="[^"]*bg-ink', html)
    for part in [
        "Security Posture Overview",
        "Live Security Monitor",
        "Provenance Attack Trail",
        "Containment and Workflow Recovery",
        "Human-in-the-Loop Approval Center",
        "Tools, Access Control and Risk Budget",
        "Tamper-Evident Audit Ledger",
        "Separate Instruction Tracking",
        "Correlated Instructions (24h)",
        "Detected Chains (24h)",
        "Intent Verification",
        "Why this decision",
        "Threat Level per Agent",
        "Input Filter",
        "Quarantined Memory Paths",
        "Privilege Downgrade",
        "Canary Tokens",
        "Access Control",
        "Risk Budget",
        "Role / User",
        "EXFILTRATION STOPPED",
        'id="trend-chart"',
        'id="policy-bars"',
        'id="session-list"',
        'id="recent-alerts"',
        'id="notif-popover"',
        'id="monitor-detail"',
        'id="detail-why"',
        'id="graph-canvas"',
        'id="insp-step"',
        'id="why-panel"',
        'id="intent-panel"',
        'id="task-chains"',
        'id="day-canvas"',
        'id="day-chains"',
        'id="day-list"',
        'id="stepper"',
        'id="rec-progress-bar"',
        'id="resume-btn"',
        'id="threat-table"',
        'id="filter-list"',
        'id="paths-list"',
        'id="priv-list"',
        'id="canary-table"',
        'id="canary-alerts"',
        'id="canary-trigger-btn"',
        'id="kpi-canary"',
        'id="rbac-table"',
        'id="budget-form"',
        'id="approvals-grid"',
        'id="tools-grid"',
        'id="ledger-body"',
        'id="toast-banner"',
        'id="footer-latency"',
    ]:
        assert part in html, part
    assert "animate-flow" in js and "pulse-ring" in js and "dotGrid" in js
    for fake in [
        "Finance-AP-Copilot",
        "148,920",
        "EVT-9042",
        "APR-401",
        "sess_99a2f",
        "98.4%",
        "Q4_Vendor_Invoice",
        "v2.4",
        "soc@enterprise.ai",
        "v2026.12.04",
        "4.2ms",
        "SHA-256 Verified",
    ]:
        assert fake not in html and fake not in js, fake
    assert "<style>" not in html


def test_logo_and_favicon_are_the_hex_gate():
    html = read("index.html")
    hexagon = "M16 2.8 27.4 9.4v13.2L16 29.2 4.6 22.6V9.4z"
    favicon = re.search(r'<link rel="icon" type="image/svg\+xml" href="data:image/svg\+xml,([^"]+)">', html)
    assert favicon and hexagon in favicon.group(1)
    assert "%230B0F14" in favicon.group(1) and "%233D5A80" in favicon.group(1)  # black + slate blue only
    header = html[html.index("<header") : html.index("</header>")]
    assert hexagon in header and 'class="stroke-ink"' in header and 'class="fill-brand"' in header


def test_no_emoji_or_decorative_symbols():
    """UI text is plain ASCII: no emoji, check marks, arrows, bullets or ellipsis characters."""
    for name in ("index.html", "app.js", "style.css"):
        bad = sorted({ch for ch in read(name) if ord(ch) > 127})
        assert not bad, f"{name} has non-ASCII characters {bad}"
    js, html = js_code(), read("index.html")
    assert "icon:" not in js and "'->'" not in js and "->" not in re.sub(r"<!--.*?-->", "", html, flags=re.S)


def test_one_palette_defined_once():
    """Colours come only from the style.css tokens: no Tailwind default hues, no stray hex values."""
    html, js = read("index.html"), js_code()
    hues = (
        r"(?<![\w-])(?:bg|text|border|ring|fill|stroke|from|to|via|divide|placeholder|outline)-(?:red|orange|amber|yellow|lime"
        r"|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose|gray|zinc|neutral|stone)-\d"
    )
    assert not re.findall(hues, html) and not re.findall(hues, js), re.findall(hues, html + js)[:5]
    html_no_favicon = re.sub(r'<link rel="icon"[^>]*>', "", html)
    assert not re.findall(r"#[0-9A-Fa-f]{6}\b", html_no_favicon), "hex colour in index.html (use the tokens)"
    assert set(re.findall(r"#[0-9A-Fa-f]{6}\b", js)) <= {"#FFFFFF"}, "hex colour in app.js (use paint())"
    tokens = palette()
    assert tokens["ink"] == "#0b0f14" and tokens["canvas"] == "#f5f7fa"
    assert tokens["brand"] == "#3d5a80" and tokens["brand-2"] == "#4a6fa5"
    assert (tokens["danger"], tokens["high"], tokens["caution"], tokens["ok"]) == (
        "#c62828",
        "#e65100",
        "#b7791f",
        "#2e7d32",
    )
    config = read_root(os.path.join("tools", "tailwind", "tailwind.config.js"))
    for token in re.findall(r"v\(\"([a-z0-9-]+)\"\)|status\(\"([a-z]+)\"\)", config):
        name = token[0] or token[1]
        assert name in tokens, f"Tailwind config uses undefined token {name}"
    for name in re.findall(r"paint\('([a-z0-9-]+)'", js) + re.findall(r"(?:fill|stroke|badge): '([a-z0-9-]+)'", js):
        if name == "none":
            continue
        assert name in tokens, f"app.js paints with undefined token {name}"


def test_tabs_follow_aria_pattern():
    html = read("index.html")
    assert html.count('role="tablist"') == 2
    tabs = re.findall(r'<button[^>]*role="tab"[^>]*>', html)
    ids = [re.search(r'id="([^"]+)"', t).group(1) for t in tabs]
    assert ids == [
        "t-overview",
        "t-monitor",
        "t-trail",
        "t-containment",
        "t-approvals",
        "t-tools",
        "t-ledger",
        "tt-task",
        "tt-day",
    ]
    for group in (tabs[:7], tabs[7:]):
        for tab in group:
            tab_id = re.search(r'id="([^"]+)"', tab).group(1)
            panel = re.search(r'aria-controls="([^"]+)"', tab).group(1)
            assert re.search(r'aria-selected="(true|false)"', tab), tab
            assert re.search(rf'id="{panel}"\s+role="tabpanel"\s+aria-labelledby="{tab_id}"', html), panel
        selected = [t for t in group if 'aria-selected="true"' in t]
        assert len(selected) == 1 and "tabindex" not in selected[0]
        assert all('tabindex="-1"' in t for t in group if t not in selected)
    for tablist in re.findall(r'<div id="[a-z-]+" role="tablist"[^>]*>', html):
        assert 'data-on="' in tablist and 'data-off="' in tablist and "aria-label=" in tablist
    js = read("app.js")
    for key in ("ArrowRight", "ArrowLeft", "Home", "End", "setupTablist($('trail-tabs'))"):
        assert key in js


def test_nav_fits_and_scrolls_only_below_1024():
    html, css = read("index.html"), read("style.css")
    nav = re.search(r'<nav aria-label="Dashboard sections" class="([^"]+)"', html).group(1)
    assert "nav-scroll" in nav and "overflow-x-auto" not in nav
    small = css[css.index("@media (max-width: 1023.98px)") :]
    small = small[: small.index("}\n}") + 3]
    assert ".nav-scroll" in small and "overflow-x: auto" in small and "mask-image" in small
    header = html[html.index("<header") : html.index("</header>")]
    right = header[header.index("<!-- Right group") :]
    assert 'id="mode-monitor-btn"' in right and 'id="bell"' in right and 'id="role-select"' in right
    assert "text-[13px]" in header and "gap-0.5" in header


def test_live_regions_skip_link_and_popover():
    html = read("index.html")
    assert re.search(r'id="decision-announcer"[^>]*aria-live="assertive"', html)
    assert re.search(r'<a class="skip-link" href="#content">', html) and 'id="content"' in html
    panels = re.split(r'role="tabpanel"', html)[1:]
    assert len(panels) == 9
    for i, panel in enumerate(re.split(r'<section id="p-', html)[1:]):  # one h1 per top-level view
        assert len(re.findall(r"<h1\b", panel)) == 1, f"view {i} needs exactly one h1"
    assert re.search(r'id="notif-popover"[^>]*role="dialog"[^>]*aria-labelledby=', html)
    assert re.search(r'id="bell"[^>]*aria-expanded="false"[^>]*aria-controls="notif-popover"', html)
    assert re.search(r'id="toast-banner"[^>]*role="status"[^>]*aria-live="polite"', html)
    assert all('scope="col"' in th for th in re.findall(r"<th[\s>][^>]*>?", html))
    assert "Display mode only" in html  # the Monitor/Enforce toggle is visual only


def test_every_form_control_has_a_label():
    html = read("index.html")
    controls = re.findall(r"<(input|select|textarea)\b[^>]*\bid=\"([^\"]+)\"", html)
    assert len(controls) >= 20
    for tag, cid in controls:
        assert re.search(rf'<label[^>]*for="{re.escape(cid)}"', html), f"{tag}#{cid} has no <label for>"
    assert not re.search(r"<(input|select|textarea)\b(?![^>]*\bid=)[^>]*>", html), "control without an id/label"
    for attrs, inner in re.findall(r"<button([^>]*)>(.*?)</button>", html, flags=re.S):
        visible = re.sub(r"<[^>]+>", "", inner).strip()
        assert "aria-label" in attrs or visible, f"button without a name: {attrs}"
    js = js_code()
    assert "for: reasonId" in js and "'aria-label': `Approve ${text(a.tool)} request" in js


def test_graphs_have_text_alternatives_and_legends():
    html = read("index.html")
    assert 'id="trail-list"' in html and 'id="day-list"' in html
    assert 'aria-label="Provenance legend"' in html and 'aria-label="Correlation legend"' in html
    js = js_code()
    assert "buildGraphList" in js and "buildDayList" in js and "role: 'button'" in js and "tabindex: 0" in js
    assert "exfiltrationStopped" in js


TW_SLATE = {
    "50": "#f8fafc",
    "100": "#f1f5f9",
    "200": "#e2e8f0",
    "300": "#cbd5e1",
    "400": "#94a3b8",
    "500": "#64748b",
    "600": "#475569",
    "700": "#334155",
    "800": "#1e293b",
    "900": "#0f172a",
}
DARK_TEXT = {"slate-100", "slate-300", "slate-400", "brand-soft"}  # only on ink: header, footer, toast, payload panel
DARK_JS = {"px-2 py-1 rounded-md text-xs font-medium text-slate-300"}  # the header's unselected mode button


def palette():
    """The tokens defined once in style.css's :root, as hex."""
    css = read("style.css")
    root = css[css.index(":root") : css.index("}")]
    return {
        name: "#{:02x}{:02x}{:02x}".format(*tuple(int(v) for v in rgb.split()))
        for name, rgb in re.findall(r"--([a-z0-9-]+):\s*(\d+ \d+ \d+);", root)
    }


def ratio(a, b):
    def lum(h):
        c = [int(h[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    hi, lo = sorted([lum(a), lum(b)], reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def hex_of(token):
    """A colour class suffix (ok-text, slate-600, white, ink) as hex, or None if it is not a colour."""
    if token == "white":
        return "#ffffff"
    m = re.fullmatch(r"slate-(\d{2,3})", token)
    if m:
        return TW_SLATE[m.group(1)]
    return palette().get(token)


def class_strings():
    """Class lists of visible elements in index.html, and every string literal in app.js that sets colours."""
    out = []
    for attrs in re.findall(r"<[a-z]+\b([^>]*)>", read("index.html")):
        if 'aria-hidden="true"' in attrs:
            continue  # decorative icons: not text
        m = re.search(r'class="([^"]*)"', attrs)
        if m:
            out.append(("html", m.group(1)))
    for lit in re.findall(r"'([^'\n]*)'|`([^`]*)`", js_code()):
        out.append(("js", lit[0] or lit[1]))
    for tone in re.findall(r"^\s+[a-z]+: '(bg-[^']+)',$", js_code(), flags=re.M):  # TONE map entries
        out.append(("js", tone))
    return out


def colours(prefix, classes):
    found = re.findall(rf"(?<![\w:/-]){prefix}-([a-z]+(?:-[a-z0-9]+)*)(?![\w/-])", classes)
    return [t for t in found if hex_of(t)]


def test_css_focus_and_reduced_motion():
    css = read("style.css")
    assert (
        ":focus-visible" in css and "outline: 3px solid var(--focus)" in css and "--focus: rgb(var(--brand-2))" in css
    )
    p = palette()
    for bg in ("#ffffff", p["canvas"], p["ink"]):
        assert ratio(p["brand-2"], bg) >= 3, bg  # the focus ring is visible on every background
    motion = css[css.index("@media (prefers-reduced-motion: reduce)") :]
    assert (
        ".animate-flow" in motion
        and ".pulse-ring" in motion
        and ".animate-pulse" in motion
        and "animation: none" in motion
    )


def test_text_contrast_at_least_4_5():
    """Every text colour token on the page, and every text/background pair set together, reach 4.5:1."""
    p = palette()
    low = {}
    for where, classes in class_strings():
        texts = colours("text", classes)
        bgs = colours("bg", classes)
        for t in texts:
            if t in DARK_TEXT:
                assert where == "html" or classes in DARK_JS, f"{t} is only for dark (ink) panels: {classes[:80]}"
                backgrounds = bgs or ["ink"]
            else:
                backgrounds = bgs or (
                    ["ink", "ok", "brand", "slate-600"] if t == "white" else ["white", "canvas", "slate-50"]
                )
            for b in backgrounds:
                r = ratio(hex_of(t), hex_of(b))
                if r < 4.5:
                    low[f"{t} on {b} ({classes[:70]})"] = round(r, 2)
    assert not low, f"contrast below 4.5:1: {low}"
    js = read("app.js")
    for fill, badge in re.findall(r"fill: '([a-z-]+)', stroke: '[a-z-]+', badge: '([a-z-]+)'", js):
        assert ratio(p[fill], p[badge]) >= 4.5, (fill, badge)  # graph step numbers on their node fill
    for label in ("ink", "slate-600", "slate-700"):  # graph pills and lane labels
        for bg in ("#ffffff", p["canvas"], p["slate-50"]):
            assert ratio(hex_of(label), bg) >= 4.5, (label, bg)
    for dark in DARK_TEXT:
        assert ratio(hex_of(dark), p["ink"]) >= 4.5, dark
    for status in ("danger", "high", "caution", "ok", "brand"):
        assert ratio(p[status], "#ffffff") >= 3, status  # dots, bars and strokes: non-text 3:1
        assert ratio(p[f"{status}-text" if status != "brand" else "brand"], p[f"{status}-tint"]) >= 4.5, status
    for weak in ("high", "caution"):  # the base orange/yellow never carry white text
        assert not re.search(
            rf"text-white[^'`\"]*bg-{weak}(?![\w-])|bg-{weak}(?![\w-])[^'`\"]*text-white", js + read("index.html")
        )


def test_asset_hashes_are_current(tmp_path):
    """index.html's ?v= hashes match the files (the server caches versioned assets for a year)."""
    import stamp_assets

    assert stamp_assets.main(["--check"]) == 0
    for name in stamp_assets.ASSETS:
        assert f"{name}?v={stamp_assets.digest(name)}" in read("index.html"), name
    # a changed file gets a new hash
    for name in stamp_assets.ASSETS:
        (tmp_path / name).write_text("changed", encoding="utf-8")
    restamped = stamp_assets.stamp(read("index.html"), tmp_path)
    assert restamped != read("index.html") and f"app.js?v={stamp_assets.digest('app.js', tmp_path)}" in restamped


def test_stamp_assets_rewrites_stale_index(tmp_path, monkeypatch):
    import stamp_assets

    (tmp_path / "index.html").write_text('<script src="app.js?v=dev" defer></script>', encoding="utf-8")
    for name in stamp_assets.ASSETS:
        (tmp_path / name).write_text(name, encoding="utf-8")
    monkeypatch.setattr(stamp_assets, "FRONTEND", tmp_path)
    monkeypatch.setattr(
        stamp_assets, "digest", lambda n, f=tmp_path: stamp_assets.hashlib.sha256(n.encode()).hexdigest()[:10]
    )
    assert stamp_assets.main(["--check"]) == 1
    assert stamp_assets.main([]) == 0
    assert "app.js?v=dev" not in (tmp_path / "index.html").read_text(encoding="utf-8")
    assert stamp_assets.main(["--check"]) == 0
