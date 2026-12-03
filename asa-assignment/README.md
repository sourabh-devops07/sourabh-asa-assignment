# Security Automation Engineer — Take-Home Assignment

Welcome. This assignment is designed to reflect the real work of a Lead Security Automation Engineer: extending an existing service, identifying and assessing security risks, remediating them with code, and deploying it securely. There are no trick questions — we are evaluating your depth of knowledge, your judgment under constraints, and your ability to communicate risk.

**Estimated time: 4–6 hours.** We respect your time. If you find yourself going significantly over, scope down rather than rushing.

---

## Background

**VulnTracker** is a two-service system for managing vulnerability scan results:

- **`app/`** — Python/FastAPI REST API. Security teams use it to log findings, track remediation, and share reports with stakeholders.
- **`notify/`** — Node.js/Express notification service. Intended to dispatch webhook events to registered endpoints when scan records are created or updated.

Both services are working but imperfect internal prototypes. Neither has gone through a formal security review. The Python API calls the notification service in the background whenever a scan is created or updated — start both services to see the full flow.

---

## Getting Started

**Create your own repository for this assignment.** Do not fork — your solution must be in a fresh repo. You may use the starter code as a base, but your work must be in your own repo.

```bash
# 1. Clone the assignment repo locally
git clone https://github.com/cloudtriquetra/asa-assignment.git
cd asa-assignment

# 2. Point it at your own new GitHub repo (create one first at github.com)
git remote set-url origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

From here, work on your own repo and share its URL when you submit.

**Requirements:** Python 3.11 (exactly — see CI), Node.js 20+, Docker

**Python API (`app/`)**

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

The API must be started from inside the `app/` directory — the modules use bare imports and won't resolve from the repo root:

```bash
cd app
uvicorn main:app --reload
```

Available at `http://localhost:8000`. Interactive docs at `http://localhost:8000/docs`.

Run the Python test suite from the **repo root**:

```bash
pytest tests/ -v
```

**Notification Service (`notify/`)**

```bash
cd notify
npm install
npm start
```

Available at `http://localhost:3001`.

Run the Node.js test suite (stop the notify service first if it is running — the test suite starts its own server on the same port):

```bash
cd notify
npm test
```

---

## Solution notes (submission)

Docs: [`docs/findings.md`](docs/findings.md) · [`docs/remediation-plan.md`](docs/remediation-plan.md) · [`docs/executive-summary.md`](docs/executive-summary.md)

### Configuration

The API reads everything sensitive from the environment. Nothing secret is committed.

| Variable | Default | Notes |
|---|---|---|
| `APP_ENV` | `development` | In `production` the app won't start without a JWT key |
| `JWT_SECRET_KEY` / `JWT_SECRET_KEY_FILE` | random per process (dev only) | Min 32 chars. `_FILE` takes priority (used by Helm) |
| `DATABASE_URL` | `sqlite:///./vulntracker.db` | Image default is `sqlite:////data/vulntracker.db` |
| `PUBLIC_BASE_URL` | `http://localhost:8000` | Base for generated share links |
| `CORS_ALLOWED_ORIGINS` | empty (CORS off) | Comma-separated list |
| `NOTIFY_SERVICE_URL` | `http://localhost:3001` | |
| `SHARE_MAX_FAILED_ATTEMPTS` | `5` | Bad passwords before a share link locks |

Local dev works exactly as before (`cd app && uvicorn main:app --reload`). Without `JWT_SECRET_KEY` you get a throwaway key and a warning.

### Shared report links (Task 1)

```bash
# create (owner only); password is optional, 8-72 chars
curl -X POST localhost:8000/scans/1/share \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"password": "auditor-pass-1"}'
# -> {"share_url": "http://localhost:8000/share/<token>", "expires_at": "...", "password_protected": true}

# read (public)
curl localhost:8000/share/<token> -H "X-Share-Password: auditor-pass-1"   # preferred
curl "localhost:8000/share/<token>?password=auditor-pass-1"               # also works, per spec
```

Design choices:

- **`share_url` comes from `PUBLIC_BASE_URL`, not the request's Host header.** Building links from `Host` lets anyone who can send a request with a forged `Host` get links pointing at their own domain (host-header injection). The default is `http://localhost:8000` for the prototype.
- Tokens are 256-bit random (`secrets.token_urlsafe(32)`). Only their SHA-256 is stored, so a DB leak doesn't leak working links.
- Expiry is 24h, checked server-side on every read. Expired and unknown tokens get the same 404.
- Passwords are bcrypt-hashed. After 5 wrong attempts the link is dead and the owner issues a new one.
- The public view leaves out `owner_id`. Responses are `no-store` / `no-referrer`, and access logs strip the token and query string.

### Docker

```bash
docker build -t vulntracker-api:local .

docker run --rm -p 8000:8000 \
  -e JWT_SECRET_KEY="$(openssl rand -base64 48)" \
  -v vulntracker-data:/data \
  vulntracker-api:local

curl localhost:8000/health
docker inspect --format '{{.State.Health.Status}}' <container-id>   # "healthy" after ~30s
```

The image runs as UID 10001. Application code is read-only to that user and only `/data` is writable, so it also runs with `--read-only --tmpfs /tmp`. It contains no secrets. The JWT key must be passed at run time, or the container exits on start.

### Helm (Kubernetes)

```bash
# prerequisites: External Secrets Operator + a ClusterSecretStore named aws-secrets-manager,
# and an AWS Secrets Manager secret prod/vulntracker/api = {"jwt_secret_key": "..."}
helm upgrade --install vt helm/vulntracker -n vulntracker --create-namespace \
  --set image.repository=ghcr.io/<you>/vulntracker-api \
  --set image.digest=sha256:<digest from CI> \
  --set config.publicBaseUrl=https://vulntracker.example.com
```

- Secrets are synced by an `ExternalSecret` and mounted as a read-only file (mode 0400). They aren't in values, manifests or env vars.
- The `NetworkPolicy` is default-deny. Ingress is allowed only from the `ingress-nginx` namespace on 8000. Egress is allowed only to DNS and the notify service.
- The pod runs as non-root UID 10001 with a read-only root filesystem, all capabilities dropped, no privilege escalation, seccomp `RuntimeDefault`, no service-account token, and CPU/memory/ephemeral-storage limits.
- One replica only, because of SQLite (see the remediation plan).

### Security scans

CI runs all four on every push (`.github/workflows/ci.yml`) and uploads the JSON as artifacts:

| Job | Tools | Fails on |
|---|---|---|
| `sast` | Semgrep, Bandit | Semgrep ERROR or Bandit HIGH in `app/` |
| `sca` | pip-audit, npm audit | any known Python vuln; npm high/critical |
| `container-scan` | docker build + smoke test + Trivy | fixable CRITICAL |
| `iac-scan` | helm lint/template + Checkov | any failed check |

See `reports/README.md` for what each report covers.

Run them locally:

```bash
pip install semgrep bandit pip-audit checkov
semgrep scan --config p/python --config p/javascript --config p/secrets --json -o reports/sast.semgrep.json app notify/src
bandit -r app -f json -o reports/sast.bandit.json
pip-audit -r requirements.txt -f json -o reports/sca.pip-audit.json
(cd notify && npm audit --json > ../reports/sca.npm-audit.json)
docker build -t vulntracker-api:local . && \
  trivy image --format json -o reports/container.trivy.json vulntracker-api:local
helm template vt helm/vulntracker -n vulntracker > /tmp/vt.yaml && \
  checkov -f /tmp/vt.yaml -f Dockerfile -o json > reports/iac.checkov.json
```

### Assumptions

- The external stakeholder sees the scan's title, description, severity, status, CVE, component and remediation notes, but not the internal owner ID.
- The spec puts the share password in a query parameter. I kept that and added a header alternative, because query strings end up in logs and browser history.
- notify needed no changes per the brief. I only upgraded its vulnerable dependencies, since that was low-risk and its tests still pass. Its design issues are written up in the remediation plan.

---

## Your Tasks

### Task 1 — Extend the App _(~1–1.5 hrs)_

Implement the **"Shared Report Link"** feature:

> As a VulnTracker user, I want to share a specific scan result with an external stakeholder (e.g. a customer or auditor) via a unique link. The link must expire after **24 hours** and must support **optional password protection**.

Add the following endpoints to the app:

| Method | Path                     | Auth          | Description                                                                                                              |
| ------ | ------------------------ | ------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `POST` | `/scans/{scan_id}/share` | Bearer token  | Generate a share token for a scan. Accepts optional `password` in the request body. Returns `{ "share_url": "..." }`     |
| `GET`  | `/share/{token}`         | None (public) | Return the scan data if the token is valid and not expired. If password-protected, require a `password` query parameter. |

Implementation choices are yours. We will read and evaluate the code you write here — including the security properties of your implementation. For the `share_url` value, use the incoming request's host, or hard-code `http://localhost:8000` for the prototype — document whichever you choose.

---

### Task 2 — Security Analysis _(~1.5 hrs)_

#### 2a. Run the required scans

You must run **all four** of the following scan categories. Select an appropriate open-source or free-tier tool for each — your tool choices are part of the evaluation.

| Scan type                                      | What it covers                                                                         |
| ---------------------------------------------- | -------------------------------------------------------------------------------------- |
| **Static Application Security Testing (SAST)** | Source code — identify insecure coding patterns, injection risks, hardcoded secrets    |
| **Dependency / SCA vulnerability scan**        | Third-party packages — known CVEs in pinned dependencies                               |
| **Container image scan**                       | The Docker image you build — OS packages, installed libraries, misconfigurations       |
| **Infrastructure-as-Code (IaC) security scan** | Your Helm chart or Terraform — misconfigurations, insecure defaults, policy violations. Complete Task 4 first, then run this scan. |

Save the raw JSON output of each tool to the `reports/` directory, named clearly by scan type:

```
reports/
├── sast.<tool>.json
├── sca.<tool>.json
├── container.<tool>.json
└── iac.<tool>.json
```

#### 2b. Prioritised findings

Write a `docs/findings.md` with a table of security findings, sourced from your scans and your own manual review. For each finding:

- Tool and scan type that detected it (or "manual")
- Severity (your assessment — justify it)
- Business impact in the context of _this specific application_
- Whether it is in the starter code or in your new feature

**Do not copy-paste tool output.** We are evaluating your ability to interpret findings and apply business context to prioritisation — not your ability to run a command.

---

### Task 3 — Remediate _(~1 hr)_

- Fix **at least 3 critical or high severity findings** in code. Show the changes clearly (they will be visible in your git diff / PR).
- At least one fix must be in the code you wrote in Task 1.
- For findings you do not fix, document why in `docs/remediation-plan.md`: what is the residual risk, what effort would remediation require, and what compensating controls (if any) exist?

---

### Task 4 — Containerisation and Deployment Artifacts _(~30–45 min)_

#### Dockerfile (mandatory)

Write a production-grade `Dockerfile` for the **Python FastAPI service** (`app/`). It must:

- Use a minimal, pinned base image
- Run as a non-root user
- Include a `HEALTHCHECK`
- Not embed secrets or credentials

The container image must build successfully and the app must be reachable via `docker run`. Include build and run instructions in your README.

#### Infrastructure

Add either a `terraform/` or `helm/` directory (your choice) that could deploy this service to a Kubernetes cluster or cloud environment. Your deployment must:

- Source secrets from a secrets manager (not hardcoded in manifests or env vars)
- Restrict network ingress to only what is required
- Define resource limits and security contexts

---

### Task 5 — Executive Summary _(~30 min)_

Write `docs/executive-summary.md` as if you are presenting to a CISO who has 5 minutes.

Cover:

1. The overall security posture of the application before and after your work
2. The top 3 residual risks and the reason they were not fully remediated
3. Your recommended next steps if this were a real production service

No jargon. No tool names in the first paragraph. Your audience cares about business risk, not CVE numbers.

---

## Submission

Push your completed solution to your own GitHub repository and share the URL with us. Your repository must contain:

```
/
├── app/                        # extended Python API code
├── notify/                     # Node.js notification service (no changes required)
├── Dockerfile                  # mandatory (may cover one or both services)
├── reports/
│   ├── sast.<tool>.json
│   ├── sca.<tool>.json
│   ├── container.<tool>.json
│   └── iac.<tool>.json
├── terraform/  OR  helm/
├── docs/
│   ├── findings.md
│   ├── remediation-plan.md
│   └── executive-summary.md
├── tests/                      # updated if you added Python tests
└── README.md                   # update with Docker build/run instructions
```

CI must pass (green) on your repo before submission.

---

## What We Are Looking For

We are not grading on volume. We are grading on judgment.

- **Security depth**: Did you find the real issues? Did you prioritise them correctly for this application?
- **Implementation security**: Does your new feature introduce, or avoid, new vulnerabilities?
- **Remediation quality**: Are your fixes correct and complete? Are your deferral reasons honest?
- **Deployment security**: Does your container and infrastructure configuration reflect real-world security practices?
- **Communication**: Would a non-technical executive understand your summary?

Good luck. If anything in the brief is ambiguous, document your assumption and proceed.
