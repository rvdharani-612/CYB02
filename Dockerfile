# ActionGuard: Runtime Security Firewall for Autonomous AI Agents (Cloud Run image)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8080 \
    ENV=production \
    ACTIONGUARD_TRUST_PROXY=1 \
    ACTIONGUARD_DB=/tmp/actionguard.db

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# Only what the server needs: the backend and the prebuilt dashboard (no tests, no tooling, no node_modules).
COPY actionguard/backend/ actionguard/backend/
COPY actionguard/frontend/ actionguard/frontend/

# Run as a non-root user; /tmp is writable (Cloud Run keeps it in memory, per instance).
RUN useradd --create-home --uid 10001 actionguard
USER 10001

WORKDIR /app/actionguard/backend
EXPOSE 8080
# ENV=production: the server refuses to start without a real ACTIONGUARD_SECRET (env or Secret Manager).
CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*' --no-server-header"]
