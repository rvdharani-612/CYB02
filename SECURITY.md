# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub's **"Report a vulnerability"** button (Security tab →
Advisories) on this repository, not in a public issue. Include the affected endpoint or file, steps to reproduce,
and the impact you expect. We aim to acknowledge reports within 3 working days and to ship a fix or mitigation
for confirmed high-severity issues within 14 days.

## Supported versions

| Version | Supported |
|---|---|
| 1.1.x (`main`) | yes |
| older | no |

## Threat model (summary)

ActionGuard sits between an AI agent and its tools. It assumes the **agent is compromised or confused** (prompt
injection, a malicious plugin) and that **every document, web page and tool response is attacker-controlled**.

| Asset | Threat | Control |
|---|---|---|
| Secrets the agent can reach | Injected instruction reads and exfiltrates them | Signed intent scope, sensitive-path policy floor, taint tracking, attack-chain detection, canaries, containment |
| The user's intent | Injection widens what the agent is allowed to do | HMAC-SHA256 intent anchor, constant-time verification, tampered anchor = VIOLATION |
| The audit trail | An attacker edits or deletes a past decision | SHA-256 hash chain, `GET /audit/verify`; recovery appends, never edits |
| The guard itself | A broken or slow engine lets calls through | `call_teammate()`: 200 ms timeout, return-type checks, fail closed (BLOCK) |
| The dashboard | Stored XSS through tool parameters and reasons | `textContent` / `createElement` only, no `innerHTML`; CSP without `unsafe-inline`; tested with attacker payloads |
| The API | Abuse, oversized input, brute force | Per-client rate limit (429), 64 KB body limit (413), parameter limits (422), optional API key (401) |

## Hardening in this repository

- **HTTP headers** on every response: `Content-Security-Policy` (`default-src 'self'`, no inline script or style,
  `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
  and `Strict-Transport-Security` behind HTTPS. API responses are `Cache-Control: no-store`.
- **Rate limiting:** sliding window per client IP on `/tool-call`, `/demo/*`, `/approvals/*`, `/recover/*`
  (`ACTIONGUARD_RATE_LIMIT`, default `120/60`). `X-Forwarded-For` is trusted only with `ACTIONGUARD_TRUST_PROXY=1`.
- **Input limits:** request body 64 KB (`ACTIONGUARD_MAX_BODY`); ids 128 characters; tool parameters at most 32
  keys, 8 KB per value, 16 KB in total; 64 inputs; prompt 4000 characters; scope lists 50 items.
- **Authentication:** optional `ACTIONGUARD_API_KEY` (`X-API-Key`, constant-time compare) for every API route except
  `/health` and `/ui`. On Cloud Run the service is private behind IAM by default. The `X-Role` / `X-User-Id` headers
  are demo RBAC, **not** authentication: put an identity provider in front for real users.
- **Secrets:** read from Google Secret Manager when `GOOGLE_CLOUD_PROJECT` is set, else from the environment; never
  logged, never returned by `/health`. With `ENV=production` the server refuses to start on the development HMAC key.
- **Container:** `python:3.13-slim`, non-root user (uid 10001), only the backend and the prebuilt dashboard copied in.
- **Supply chain:** CI runs `bandit` (fails on medium or high), `pip-audit` on the runtime dependencies and
  `npm audit` on the dev tooling. The dashboard loads nothing from a CDN.

## Configuration checklist for a deployment

1. Store a random `actionguard-secret` (32+ bytes) in Secret Manager.
2. Keep `--no-allow-unauthenticated`, or set `actionguard-api-key` before making the service public.
3. Keep `ENV=production` and `ACTIONGUARD_TRUST_PROXY=1` (both set by the image / `cloudbuild.yaml`).
4. Leave `ACTIONGUARD_CORS_ORIGINS` empty unless another origin must call the API.
