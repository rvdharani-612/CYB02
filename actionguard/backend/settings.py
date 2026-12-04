"""Runtime configuration and secrets. Owner: M1.

Secrets (``ACTIONGUARD_SECRET``: the HMAC key for intent anchors; ``ACTIONGUARD_API_KEY``: optional API key)
come from Google Secret Manager when ``GOOGLE_CLOUD_PROJECT`` is set, and fall back to environment variables.
In production (``ENV=production``) the server refuses to start with the development HMAC key.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field

from logconfig import get_logger

DEFAULT_SECRET = "dev-secret-change-me"  # noqa: S105 - known dev placeholder; production refuses it  # nosec B105
# env var -> Secret Manager secret id (overridable with <ENV>_SECRET_ID); ids are names, not values
SECRET_IDS: tuple[tuple[str, str], ...] = (
    ("ACTIONGUARD_SECRET", "actionguard-secret"),
    ("ACTIONGUARD_API_KEY", "actionguard-api-key"),
)
_log = get_logger("settings")
_lock = threading.Lock()


@dataclass
class SecretStatus:
    """Where each secret came from, for ``/health`` (never the values)."""

    enabled: bool = False
    project: str | None = None
    loaded: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    reason: str = "secret manager disabled (GOOGLE_CLOUD_PROJECT not set)"


_values: dict[str, str] = {}
status = SecretStatus()


def _secret_manager_access(project: str, secret_id: str) -> str:
    """Read the latest version of one secret (imported lazily: optional dependency)."""
    from google.cloud import secretmanager

    client = secretmanager.SecretManagerServiceClient()
    name = f"projects/{project}/secrets/{secret_id}/versions/latest"
    response = client.access_secret_version(request={"name": name}, timeout=5.0)
    return str(response.payload.data.decode("utf-8")).strip()


def load_secrets() -> SecretStatus:
    """Load every secret: Secret Manager first (if a project is set), else the environment.

    Never raises: a Secret Manager failure is recorded in the status and the env value is used.

    Returns:
        The status shown by ``/health``.
    """
    global status
    project = os.environ.get("GOOGLE_CLOUD_PROJECT")
    new = SecretStatus(enabled=bool(project), project=project)
    values: dict[str, str] = {}
    for env_name, default_id in SECRET_IDS:
        secret_id = os.environ.get(f"{env_name}_SECRET_ID", default_id)
        if project:
            try:
                values[env_name] = _secret_manager_access(project, secret_id)
                new.loaded.append(env_name)
                continue
            except Exception as e:
                new.errors[env_name] = f"{type(e).__name__}: {str(e)[:120]}"
        env_value = os.environ.get(env_name)
        if env_value:
            values[env_name] = env_value
    if project:
        new.reason = (f"secret manager on (project {project}): loaded {new.loaded or 'none'}"
                      + (f"; env fallback for {sorted(new.errors)}" if new.errors else ""))
    with _lock:
        _values.clear()
        _values.update(values)
        status = new
    _log.info("secrets loaded", extra={"fields": {"secret_manager": new.enabled, "loaded": new.loaded,
                                                   "fallback": sorted(new.errors)}})
    return new


def secret(name: str) -> str | None:
    """The current value of a secret (after ``load_secrets``), else the environment variable."""
    with _lock:
        if name in _values:
            return _values[name]
    return os.environ.get(name)


def hmac_key() -> bytes:
    """The HMAC key for intent anchors (the development default if none is configured)."""
    return (secret("ACTIONGUARD_SECRET") or DEFAULT_SECRET).encode()


def api_key() -> str | None:
    """The API key required in ``X-API-Key``, or None when API-key auth is off."""
    return secret("ACTIONGUARD_API_KEY") or None


def is_production() -> bool:
    """True when ``ENV`` (or ``ACTIONGUARD_ENV``) is ``production``."""
    return (os.environ.get("ENV") or os.environ.get("ACTIONGUARD_ENV") or "").lower() == "production"


def check_production_secret() -> str:
    """Refuse to run production with the development HMAC key; warn about it elsewhere.

    Raises:
        RuntimeError: ``ENV=production`` and the HMAC key is missing or the development default.

    Returns:
        A reason describing the key in use.
    """
    default = hmac_key() == DEFAULT_SECRET.encode()
    if default and is_production():
        raise RuntimeError("Refusing to start: ENV=production but ACTIONGUARD_SECRET is not set (or is the "
                           "development default). Set it, or store it in Secret Manager as 'actionguard-secret'.")
    if default:
        _log.warning("ACTIONGUARD_SECRET is the development default; set it before deploying")
        return "HMAC key: development default (set ACTIONGUARD_SECRET)"
    return "HMAC key: configured"


def env_int(name: str, default: int) -> int:
    """An integer environment variable, or the default if unset or invalid."""
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default
