"""Frontend (actionguard/frontend): XSS safety and accessibility structure.
The DOM-level XSS check is tests/frontend_xss_check.js (plain Node, no dependencies); it is skipped
if Node isn't installed. The rest are static checks on the shipped files."""
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
FRONTEND = os.path.join(ROOT, "actionguard", "frontend")


def read(name):
    with open(os.path.join(FRONTEND, name), encoding="utf-8") as f:
        return f.read()


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js not installed")
def test_xss_payloads_render_as_text_only():
    out = subprocess.run(["node", os.path.join(os.path.dirname(__file__), "frontend_xss_check.js")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr or out.stdout
    assert "checks passed" in out.stdout


def test_app_js_has_no_html_sinks_or_inline_handlers():
    js = re.sub(r"/\*.*?\*/|//[^\n]*", "", read("app.js"), flags=re.S)   # code only, not comments
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in js, f"app.js uses {sink}"
    assert not re.search(r"onclick\s*=\s*[`'\"]", js), "inline onclick in a string"


def test_html_has_no_inline_handlers():
    assert not re.search(r"\son[a-z]+\s*=", read("index.html")), "inline event handler attribute in index.html"


def test_tabs_follow_aria_pattern():
    html = read("index.html")
    assert html.count('role="tablist"') == 2
    tabs = re.findall(r'<button[^>]*role="tab"[^>]*>', html)
    assert len(tabs) == 8
    for tab in tabs:
        tab_id = re.search(r'id="([^"]+)"', tab).group(1)
        panel = re.search(r'aria-controls="([^"]+)"', tab).group(1)
        assert re.search(r'aria-selected="(true|false)"', tab), tab
        assert re.search(rf'id="{panel}"[^>]*role="tabpanel"[^>]*aria-labelledby="{tab_id}"', html), panel
    selected = [t for t in tabs if 'aria-selected="true"' in t]
    assert len(selected) == 2 and all("tabindex" not in t for t in selected)        # one per tablist
    assert all('tabindex="-1"' in t for t in tabs if t not in selected)             # roving tabindex
    js = read("app.js")
    for key in ("ArrowRight", "ArrowLeft", "Home", "End"):
        assert key in js


def test_live_regions_skip_link_and_decorative_emoji():
    html = read("index.html")
    assert re.search(r'id="decision-announcer"[^>]*aria-live="assertive"', html)
    assert re.search(r'role="status"[^>]*aria-live="polite"', html)
    assert re.search(r'<a class="skip-link" href="#content">', html) and 'id="content"' in html
    assert re.search(r'<h1><span aria-hidden="true">🛡️</span> ActionGuard</h1>', html)
    assert all('scope="col"' in th for th in re.findall(r"<th[\s>][^>]*>?", html))


def test_buttons_have_accessible_names():
    html = read("index.html")
    for button in re.findall(r"<button[^>]*>(.*?)</button>", html):
        assert button.strip(), "empty button"
    js = read("app.js")
    assert "'aria-label': `Approve ${tool} request" in js and "'aria-label': `Deny ${tool} request" in js


def test_css_focus_motion_and_contrast():
    css = read("style.css")
    assert ":focus-visible" in css and "outline" in css
    assert "@media (prefers-reduced-motion: reduce)" in css

    def lum(hex_):
        rgb = [int(hex_[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    def blend(fg, alpha, bg):
        f, b = ([int(h[i:i + 2], 16) for i in (1, 3, 5)] for h in (fg, bg))
        return "#" + "".join(f"{round(x * alpha + y * (1 - alpha)):02x}" for x, y in zip(f, b))

    def ratio(a, b):
        hi, lo = sorted([lum(a), lum(b)], reverse=True)
        return (hi + 0.05) / (lo + 0.05)

    var = dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6})", css))
    surface, bg = var["surface"], var["bg"]
    pairs = {
        "body text": (var["text"], bg), "muted on surface": (var["text-muted"], surface),
        "active tab": ("#ffffff", var["primary"]), "active sub-tab": (var["primary-text"], bg),
        "ALLOW badge": (var["success"], blend("#10b981", 0.2, surface)),
        "BLOCK badge": (var["danger-text"], blend("#ef4444", 0.2, surface)),
        "ESCALATE badge": (var["warning"], blend("#f59e0b", 0.2, surface)),
        "CONTAIN badge": (var["contain"], blend("#8b5cf6", 0.2, surface)),
        "deny button": ("#ffffff", var["danger-strong"]), "approve button": ("#000000", "#10b981"),
        "alert text": (var["danger-text"], blend("#ef4444", 0.1, bg)),
    }
    low = {k: round(ratio(*v), 2) for k, v in pairs.items() if ratio(*v) < 4.5}
    assert not low, f"contrast below 4.5:1: {low}"
