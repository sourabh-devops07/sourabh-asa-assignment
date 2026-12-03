"""Runtime configuration.

Everything sensitive comes from the environment. In Kubernetes these env vars
are filled from a Secret that External Secrets Operator syncs out of AWS
Secrets Manager (see helm/vulntracker). Nothing secret lives in this repo.
"""

import logging
import os
import secrets

logger = logging.getLogger(__name__)

APP_ENV = os.getenv("APP_ENV", "development")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./vulntracker.db")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

def _read_secret(name: str) -> str:
    """Read NAME_FILE (a mounted secret file) first, then fall back to NAME.

    The file form is what the Helm chart uses: the value never appears in the
    pod spec, `kubectl describe`, or /proc/<pid>/environ.
    """
    path = os.getenv(f"{name}_FILE")
    if path:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    return os.getenv(name, "")


SECRET_KEY = _read_secret("JWT_SECRET_KEY")
if not SECRET_KEY:
    if APP_ENV == "production":
        raise RuntimeError("JWT_SECRET_KEY must be set in production")
    # Local dev / tests only: a random per-process key. Tokens die on restart,
    # which is fine outside production and much safer than a shared constant.
    SECRET_KEY = secrets.token_urlsafe(48)
    logger.warning("JWT_SECRET_KEY not set; using an ephemeral key (dev only)")
elif len(SECRET_KEY) < 32:
    raise RuntimeError("JWT_SECRET_KEY must be at least 32 characters")

NOTIFY_SERVICE_URL = os.getenv("NOTIFY_SERVICE_URL", "http://localhost:3001")

# Comma-separated list of browser origins allowed to call the API.
CORS_ALLOWED_ORIGINS = [o.strip() for o in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()]

# Shared report links (Task 1)
# The share URL is built from this configured base URL, NOT from the incoming
# request's Host header: trusting Host would let an attacker poison generated
# links (host-header injection). Override per environment.
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://localhost:8000")
SHARE_LINK_TTL_HOURS = 24
SHARE_MAX_FAILED_ATTEMPTS = int(os.getenv("SHARE_MAX_FAILED_ATTEMPTS", "5"))
