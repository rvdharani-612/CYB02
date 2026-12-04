"""HTTP hardening for ActionGuard. Owner: M1.

One pure-ASGI middleware (no per-request thread hop), applied to every request in this order:

1. **Body size limit**: request bodies over ``ACTIONGUARD_MAX_BODY`` bytes (default 64 KB) get 413, whether
   or not a Content-Length header is sent.
2. **API key** (optional): if ``ACTIONGUARD_API_KEY`` is set, every API route except ``/health`` and the
   static ``/ui`` needs a matching ``X-API-Key`` header (constant-time compare), else 401.
3. **Rate limit**: a per-IP sliding window on the state-changing routes (``/tool-call``, ``/demo/*``,
   ``/approvals/*``, ``/recover/*``): over the limit returns 429 with ``Retry-After`` and a reason.
4. **Response headers**: CSP without ``unsafe-inline``, nosniff, frame denial, no referrer, a locked-down
   Permissions-Policy, COOP/CORP, HSTS behind HTTPS, and Cache-Control (API: no-store; versioned UI
   assets: one year, immutable).

Every rejection is JSON ``{"detail": ..., "reason": ...}`` so callers always get a reason (Rule 7).
"""

from __future__ import annotations

import hmac
import json
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

import settings

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
]
HSTS = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
RATE_LIMITED_PREFIXES = ("/tool-call", "/demo/", "/approvals/", "/recover/")
OPEN_PATHS = ("/health",)          # never need the API key
UI_PREFIX = "/ui"
ASSET_SUFFIXES = (".css", ".js", ".svg", ".woff2")


class SlidingWindowLimiter:
    """At most ``limit`` hits per ``window_s`` seconds for each key (a sliding log, O(1) amortised)."""

    def __init__(self, limit: int, window_s: float) -> None:
        """Create a limiter allowing ``limit`` requests per ``window_s`` seconds per key."""
        self.limit, self.window_s = limit, window_s
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, now: float | None = None) -> tuple[bool, float]:
        """Record one request for ``key``.

        Returns:
            (allowed, retry_after_seconds); retry_after is 0 when allowed.
        """
        t = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= t - self.window_s:
                q.popleft()
            if len(q) >= self.limit:
                return False, max(0.0, q[0] + self.window_s - t)
            q.append(t)
            if len(self._hits) > 10_000:       # bound memory: drop keys whose windows have emptied
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= t - self.window_s]:
                    del self._hits[k]
            return True, 0.0

    def reset(self) -> None:
        """Forget every key (tests, and after a configuration change)."""
        with self._lock:
            self._hits.clear()


def _header(scope: Scope, name: bytes) -> str | None:
    for k, v in scope.get("headers") or []:
        if k == name:
            return bytes(v).decode("latin-1")
    return None


def client_ip(scope: Scope) -> str:
    """The caller's IP: the first X-Forwarded-For hop when ``ACTIONGUARD_TRUST_PROXY=1`` (Cloud Run), else
    the socket peer."""
    if settings.env_int("ACTIONGUARD_TRUST_PROXY", 0):
        fwd = _header(scope, b"x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
    client = scope.get("client")
    return str(client[0]) if client else "unknown"


async def _reject(send: Send, status: int, detail: str, extra: list[tuple[bytes, bytes]] | None = None) -> None:
    body = json.dumps({"detail": detail, "reason": detail}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
               (b"cache-control", b"no-store"), *SECURITY_HEADERS, *(extra or [])]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def cache_control(path: str, query: str) -> bytes:
    """Cache policy: versioned UI assets for a year, the UI page revalidated, API responses never stored."""
    if path.startswith(UI_PREFIX):
        if path.endswith(ASSET_SUFFIXES) and "v=" in query:
            return b"public, max-age=31536000, immutable"
        return b"no-cache"
    return b"no-store"


class SecurityMiddleware:
    """Body limit, optional API key, rate limit and security headers (see the module docstring)."""

    def __init__(self, app: ASGIApp, limiter: SlidingWindowLimiter, max_body: int = 64 * 1024) -> None:
        """Wrap ``app``; ``limiter`` is shared so tests and operators can reset it."""
        self.app, self.limiter, self.max_body = app, limiter, max_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI connection."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        method: str = scope["method"]

        # 1. body size: read the (small) body up front, bounded, then replay it to the app
        if method in ("POST", "PUT", "PATCH"):
            declared = _header(scope, b"content-length")
            if declared and declared.isdigit() and int(declared) > self.max_body:
                await _reject(send, 413, f"Request body is {declared} bytes; the limit is {self.max_body} bytes.")
                return
            chunks, size, more = [], 0, True
            while more:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                size += len(chunk)
                if size > self.max_body:
                    await _reject(send, 413, f"Request body exceeds the limit of {self.max_body} bytes.")
                    return
                chunks.append(chunk)
                more = message.get("more_body", False)
            body, sent = b"".join(chunks), False

            async def replay() -> Message:
                nonlocal sent
                if sent:
                    return await receive()
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}

            receive = replay

        # 2. optional API key (constant-time compare)
        key = settings.api_key()
        if key and not path.startswith(UI_PREFIX) and path not in OPEN_PATHS:
            given = _header(scope, b"x-api-key") or ""
            if not hmac.compare_digest(given.encode(), key.encode()):
                await _reject(send, 401, "Missing or invalid X-API-Key header.",
                              [(b"www-authenticate", b'ApiKey header="X-API-Key"')])
                return

        # 3. rate limit on state-changing routes
        if method != "GET" and path.startswith(RATE_LIMITED_PREFIXES):
            ok, retry = self.limiter.hit(client_ip(scope))
            if not ok:
                wait = max(1, round(retry))
                await _reject(send, 429, f"Rate limit: at most {self.limiter.limit} requests per "
                                         f"{self.limiter.window_s:.0f} s per client on {path}; retry in {wait} s.",
                              [(b"retry-after", str(wait).encode())])
                return

        # 4. headers on every response
        https = scope.get("scheme") == "https" or _header(scope, b"x-forwarded-proto") == "https"
        cache = cache_control(path, scope.get("query_string", b"").decode("latin-1"))

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"]
                headers += [*SECURITY_HEADERS, (b"cache-control", cache)]
                if https:
                    headers.append(HSTS)
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)
