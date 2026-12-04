"""HTTP hardening: security headers, cache policy, rate limit, body/param limits, optional API key."""
import pytest

from conftest import headers

pytestmark = pytest.mark.api

TOOL_CALL = {"task_id": "t", "tool": "read_file", "params": {"path": "docs/a.txt"}}


# ---------- headers ----------
@pytest.mark.parametrize("path", ["/health", "/stats", "/ui/", "/ui/app.js"])
def test_security_headers_on_every_response(client, path):
    r = client.get(path, headers=headers())
    h = r.headers
    csp = h["content-security-policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "script-src 'self'" in csp and "style-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer" and "camera=()" in h["permissions-policy"]
    assert h["cross-origin-opener-policy"] == "same-origin"
    assert "strict-transport-security" not in h


def test_hsts_only_behind_https(client):
    r = client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert r.headers["strict-transport-security"].startswith("max-age=31536000")


def test_cache_control(client):
    assert client.get("/stats", headers=headers()).headers["cache-control"] == "no-store"
    assert client.get("/ui/", headers=headers()).headers["cache-control"] == "no-cache"
    assert client.get("/ui/app.js?v=abc", headers=headers()).headers["cache-control"] == \
        "public, max-age=31536000, immutable"
    assert client.get("/ui/app.js", headers=headers()).headers["cache-control"] == "no-cache"


def test_gzip_for_large_responses(client, start_task, tool_call):
    for _ in range(5):
        tool_call(start_task(), "read_file", {"path": "docs/a.txt"})
    r = client.get("/audit", headers={**headers(), "Accept-Encoding": "gzip"})
    assert r.headers.get("content-encoding") == "gzip"


def test_no_cdn_docs_page(client):
    assert client.get("/docs").status_code == 404 and client.get("/redoc").status_code == 404


# ---------- rate limit ----------
def test_rate_limit_returns_429_with_reason(client, main, monkeypatch):
    monkeypatch.setattr(main.rate_limiter, "limit", 3)
    codes = [client.post("/tool-call", headers=headers(), json=TOOL_CALL).status_code for _ in range(4)]
    assert codes[:3] != [429] * 3 and codes[3] == 429
    r = client.post("/demo/scenario", headers=headers(), json={"scenario": "benign"})
    assert r.status_code == 429
    assert int(r.headers["retry-after"]) >= 1
    body = r.json()
    assert body["detail"].startswith("Rate limit: at most 3 requests per 60 s") and body["reason"] == body["detail"]
    assert r.headers["x-content-type-options"] == "nosniff"
    # reads are never rate limited
    assert client.get("/stats", headers=headers()).status_code == 200


@pytest.mark.unit
def test_sliding_window_limiter():
    from security import SlidingWindowLimiter
    lim = SlidingWindowLimiter(2, 10)
    assert lim.hit("a", 0) == (True, 0.0) and lim.hit("a", 1)[0]
    ok, retry = lim.hit("a", 2)
    assert not ok and retry == pytest.approx(8)
    assert lim.hit("b", 2)[0], "per-key windows"
    assert lim.hit("a", 10.5)[0], "the oldest hit slid out of the window"
    lim.reset()
    assert lim.hit("a", 10.6)[0] and lim.hit("a", 10.7)[0]


@pytest.mark.unit
def test_limiter_memory_is_bounded():
    from security import SlidingWindowLimiter
    lim = SlidingWindowLimiter(1, 1)
    for i in range(10_050):
        lim.hit(f"ip{i}", float(i))
    assert len(lim._hits) < 10_050


@pytest.mark.unit
def test_client_ip_trusts_proxy_only_when_told(monkeypatch):
    from security import client_ip
    scope = {"client": ("10.0.0.1", 1), "headers": [(b"x-forwarded-for", b"203.0.113.9, 10.0.0.1")]}
    assert client_ip(scope) == "10.0.0.1"
    monkeypatch.setenv("ACTIONGUARD_TRUST_PROXY", "1")
    assert client_ip(scope) == "203.0.113.9"
    assert client_ip({"headers": []}) == "unknown"


@pytest.mark.unit
@pytest.mark.parametrize(("raw", "expected"), [("120/60", (120, 60.0)), ("5/1", (5, 1.0)), ("junk", (120, 60.0)),
                                               ("0/0", (1, 1.0))])
def test_rate_limit_config(main, monkeypatch, raw, expected):
    monkeypatch.setenv("ACTIONGUARD_RATE_LIMIT", raw)
    assert main._rate_limit_from_env() == expected


# ---------- body and parameter limits ----------
def test_body_over_64kb_is_413(client):
    r = client.post("/tool-call", headers=headers(), content=b"x" * (64 * 1024 + 1))
    assert r.status_code == 413 and "limit is 65536 bytes" in r.json()["reason"]


def test_streamed_body_over_limit_is_413(client):
    def chunks():
        for _ in range(70):
            yield b"x" * 1024
    r = client.post("/tool-call", headers={**headers(), "Content-Type": "application/json"}, content=chunks())
    assert r.status_code == 413 and "exceeds the limit" in r.json()["detail"]


def test_small_streamed_body_is_replayed(client, start_task):
    import json
    tid = start_task()
    payload = json.dumps({**TOOL_CALL, "task_id": tid}).encode()
    r = client.post("/tool-call", headers={**headers(), "Content-Type": "application/json"},
                    content=iter([payload[:10], payload[10:]]))
    assert r.status_code == 200 and r.json()["decision"] == "ALLOW"


@pytest.mark.parametrize("params", [
    {f"k{i}": 1 for i in range(33)},              # too many keys
    {"path": "x" * 8193},                         # one value too long
    {f"k{i}": "y" * 8000 for i in range(3)},      # total too large
])
def test_param_limits(client, params):
    r = client.post("/tool-call", headers=headers(), json={**TOOL_CALL, "params": params})
    assert r.status_code == 422


@pytest.mark.parametrize("body", [
    {**TOOL_CALL, "task_id": "t" * 129},
    {**TOOL_CALL, "inputs": ["n"] * 65},
    {**TOOL_CALL, "tool": "x" * 129},
])
def test_id_and_list_limits(client, body):
    assert client.post("/tool-call", headers=headers(), json=body).status_code == 422


def test_identity_header_limits(client):
    assert client.get("/stats", headers={"X-Role": "Operator", "X-User-Id": "u" * 129}).status_code == 422


def test_task_scope_limits(client):
    too_many = {"allowed_paths": [f"docs/{i}" for i in range(51)]}
    assert client.post("/task/start", headers=headers(), json={"prompt": "p", "scope": too_many}).status_code == 422
    assert client.post("/task/start", headers=headers(), json={"prompt": "p" * 4001}).status_code == 422


# ---------- API key ----------
@pytest.fixture
def api_key(client, monkeypatch):
    import settings
    monkeypatch.setitem(settings._values, "ACTIONGUARD_API_KEY", "s3cret-key")
    return "s3cret-key"


def test_api_key_required_when_configured(client, api_key):
    r = client.get("/stats", headers=headers())
    assert r.status_code == 401 and r.json()["reason"] == "Missing or invalid X-API-Key header."
    assert r.headers["www-authenticate"].startswith("ApiKey")
    assert client.get("/stats", headers={**headers(), "X-API-Key": "wrong"}).status_code == 401
    assert client.get("/stats", headers={**headers(), "X-API-Key": api_key}).status_code == 200
    assert client.post("/tool-call", headers=headers(), json=TOOL_CALL).status_code == 401


def test_health_and_ui_stay_open_with_api_key(client, api_key):
    assert client.get("/health").status_code == 200
    assert client.get("/ui/").status_code == 200
    assert client.get("/ui/app.js").status_code == 200


def test_no_api_key_means_open(client):
    assert client.get("/stats", headers=headers()).status_code == 200


# ---------- ASGI edge cases ----------
@pytest.mark.unit
def test_middleware_passes_non_http_and_disconnects(main):
    import asyncio

    from security import SecurityMiddleware, SlidingWindowLimiter
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["type"])

    mw = SecurityMiddleware(app, SlidingWindowLimiter(5, 60))

    async def go():
        await mw({"type": "lifespan"}, None, None)

        async def disconnect():
            return {"type": "http.disconnect"}

        await mw({"type": "http", "path": "/tool-call", "method": "POST", "headers": []}, disconnect, None)
    asyncio.run(go())
    assert seen == ["lifespan"], "a client that disconnects mid-body never reaches the app"
