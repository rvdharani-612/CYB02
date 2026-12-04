# CYB02

# ActionGuard (README owned by M4)

## Member 3 – Semantic Canary Tokens and Adaptive Containment

Member 3 implementation lives in `actionguard/backend/canary.py` and `containment.py`, with feature tests in
`actionguard/tests/` and an offline demonstration at `tests/member3_demo.py`.

Canaries are random, fake `api_key`, `decoy_file`, or `decoy_url` values. `plant_canary(type, location)` stores
their SHA-256 fingerprint in M1's `canaries` table and the generated fake value in feature-owned
`canary_details`; listing functions expose fingerprints and metadata, never the value. `check_canary(content, ...)`
recursively inspects nested dictionaries and sequences, hashes candidate strings and recognizes a registered
location reference. It records detections in `canary_detections` and redacted CRITICAL alerts in
`canary_alerts`. `check(event)` implements the M1 interception contract.

Canary hits cause `interception.intercept()` to return CONTAIN and call `containment.contain()`. Adaptive severity
uses the shared `RiskScore.level` (or a numeric/dict adapter): LOW logs, MEDIUM escalates, HIGH contains, and
CRITICAL contains and alerts. Containment records use M1's `containment_state`, with feature-owned metadata in
`containment_details`. Specific memory paths are stored in `containment_paths`; use `is_quarantined()` before
memory reads and `release_quarantined_path()` after review. `downgrade_privileges()` saves original state and sets
the affected agent to `READ_ONLY`; `authorize_operation()` blocks writes, deletes and sends while allowing safe
reads. The agent status remains `RUNNING`; `restore_privileges()` restores the saved state.

`filter_injection(params)` recursively detects common malicious instruction patterns, removes separable suspicious
segments, and returns `{original, sanitized, detected, rejected, explanation}`. It is a rule-based demonstration,
not a complete prompt-injection detector.

Run feature tests with `python -m pytest actionguard/tests -v`, all project tests with `python -m pytest tests -v`,
and the local database-backed flow with `python tests/member3_demo.py`. Public read helpers include
`list_canaries()`, `detection_history()`, `list_alerts()`, `active_state()`, `containment_history()`,
`list_quarantined_paths()`, and `restricted_agents()`. See [MEMBER3_INTEGRATION.md](MEMBER3_INTEGRATION.md) for
the interception, RiskScore, and dashboard handoff details.
