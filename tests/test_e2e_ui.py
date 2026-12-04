"""End to end: a real server on a scratch database, driven through the real dashboard (jsdom + axe-core).

tests/a11y_check.js clicks every tab and every Attack Lab scenario, and fails on any serious or critical
axe-core violation. Skipped when Node.js or the npm dev dependencies (``npm ci``) are missing.
"""

import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NODE = shutil.which("node")
HAS_DEPS = os.path.isdir(os.path.join(ROOT, "node_modules", "axe-core")) and os.path.isdir(
    os.path.join(ROOT, "node_modules", "jsdom")
)

pytestmark = [pytest.mark.e2e, pytest.mark.skipif(NODE is None or not HAS_DEPS, reason="needs Node.js and `npm ci`")]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def live_server(tmp_path):
    port = free_port()
    env = {
        **os.environ,
        "ACTIONGUARD_DB": str(tmp_path / "e2e.db"),
        "ACTIONGUARD_RATE_LIMIT": "1000/60",
        "ACTIONGUARD_LOG_LEVEL": "WARNING",
    }
    for var in ("GOOGLE_CLOUD_PROJECT", "GEMINI_API_KEY", "ACTIONGUARD_API_KEY", "ENV", "ACTIONGUARD_ENV"):
        env.pop(var, None)
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, our own interpreter
        [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=os.path.join(ROOT, "actionguard", "backend"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"{base}/health", timeout=1) as r:  # noqa: S310  # nosec B310
                    if r.status == 200:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("server did not start")
        yield base
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_dashboard_accessibility_and_attack_lab(live_server):
    out = subprocess.run(  # noqa: S603 - fixed argv: node + our own script
        [str(NODE), os.path.join(ROOT, "tests", "a11y_check.js"), live_server],
        capture_output=True,
        text=True,
        timeout=240,
        cwd=ROOT,
        check=False,
    )
    assert out.returncode == 0, out.stderr or out.stdout
    assert "0 serious/critical axe violations" in out.stdout
    assert "7 scenarios ran from the UI" in out.stdout
    for scenario in (
        "pdf_exfil",
        "web_injection",
        "canary_trip",
        "path_traversal",
        "plugin_hijack",
        "benign",
        "custom",
    ):
        assert f"scenario {scenario}:" in out.stdout
