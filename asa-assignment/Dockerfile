# syntax=docker/dockerfile:1.7
#
# VulnTracker API image.
#   docker build -t vulntracker-api:local .
#   docker run --rm -p 8000:8000 -e JWT_SECRET_KEY="$(openssl rand -base64 48)" vulntracker-api:local
#
# Base image is pinned to an exact patch release (Python 3.11 to match CI).
# CI records the resolved digest; Dependabot keeps the tag current.

# ---- build stage: compile/install wheels into a venv -----------------------
FROM python:3.11.14-slim-bookworm AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt /tmp/requirements.txt
# pytest is a test-only dependency; keep it out of the runtime image.
RUN grep -v '^pytest' /tmp/requirements.txt > /tmp/requirements-runtime.txt \
 && pip install --upgrade pip \
 && pip install -r /tmp/requirements-runtime.txt

# ---- runtime stage ---------------------------------------------------------
FROM python:3.11.14-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="vulntracker-api" \
      org.opencontainers.image.source="https://github.com/<your-username>/<your-repo>"

# Patch OS packages that have fixes available, then drop the apt lists.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

# Fixed, non-root UID/GID so Kubernetes runAsUser/fsGroup can match it.
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /data \
 && chown app:app /data

COPY --from=build /opt/venv /opt/venv
COPY --chown=root:root app/ /srv/app/

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    DATABASE_URL=sqlite:////data/vulntracker.db

# Code is owned by root and read-only to the app user; only /data is writable.
WORKDIR /srv/app
USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"]
