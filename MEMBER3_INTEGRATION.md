# Member 3 integration notes

## Member 1: interception and tool adapters

- `canary.check(event: ActionEvent) -> (hit: bool, canary_id: str | None, reason: str)` retains the existing
  200 ms teammate contract. It recursively inspects `event.params`, persists the redacted detection and alert,
  then returns the canary id. `interception.intercept()` calls `containment.contain()` for the CONTAIN decision.
- `canary.check_canary(content, detection_source="content", agent_id=None, task_id=None, contain=True)` is the
  general nested-content adapter for file reads, tool arguments, simulated outbound calls and mock memory.
  It returns JSON-safe `detected`, canary identity/type/location, source, severity, explanation and timestamp.
- Call `containment.authorize_operation(agent_id, operation, target, task_id)` in memory/tool adapters before
  operations; it denies writes/deletes/sends for READ_ONLY agents and denies access to quarantined paths, while
  allowing safe reads so the agent remains RUNNING. The shared interception module has this small adapter before
  normal intent/risk policy checks.
- Use `quarantine_path(task_id, path, reason)`, `is_quarantined(path, task_id)`, and
  `release_quarantined_path(path, task_id)` for targeted memory isolation.

## Member 2: risk integration

Pass the existing `RiskScore` object directly to `assess_severity(risk_score)`. It reads the shared `.level`
enum first and falls back to numeric score thresholds (LOW <30, MEDIUM 30–59, HIGH 60–79, CRITICAL >=80).
Canary hits are always forced to CRITICAL regardless of the ordinary risk score. No risk scoring engine is
duplicated here.

## Persistence and API handoff

M1's SQLite helpers `db.execute`, `db.rows`, and `db.dumps` are reused. Existing shared tables are `canaries`,
`containment_state`, and `events`. Feature-owned tables are `canary_details`, `canary_detections`,
`canary_alerts`, `containment_paths`, `agent_privileges`, and `containment_details`. Tables are created lazily
through these modules so no M1 database rewrite is needed.

The existing `GET /canaries` can return `canary.list_canaries()` plus `canary.list_alerts()` or
`canary.detection_history()`. `GET /containment` can return `containment.active_state()`; richer dashboard views
can use `containment.containment_history()`, `list_quarantined_paths()`, and `restricted_agents()`. Results avoid
including the complete canary value and decode containment state fields to JSON objects.

## Member 4 dashboard fields

Canary list rows contain `id`, `type`, `fingerprint`, `location`, `created_at`, and `active`. Detection/alert rows
contain canary id, agent/task ids, timestamp, source/severity, and a redacted explanation. Containment rows contain
action id/type/target, task and agent ids, reason, timestamp, before/after state, reversibility and active status.
Quarantine rows expose path, task, reason and active status; restricted-agent rows expose saved/current permission
level and the `RUNNING` status.
