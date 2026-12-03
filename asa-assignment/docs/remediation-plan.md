# Remediation plan

Finding numbers refer to `docs/findings.md`.

## Fixed in this submission

Each fix has a regression test in `tests/test_api.py` (the "Security regression tests" section).

| # | What changed | Commit |
|---|---|---|
| 1, 10 | `jwt.decode` now accepts only HS256 and requires `exp` and `sub`. Swapped python-jose for PyJWT. The global exception handler logs the stack server-side and returns `{"detail": "Internal server error"}`. | `Fix critical/high findings…` |
| 2 | All secrets read from the environment. The JWT key can also come from a mounted file (`JWT_SECRET_KEY_FILE`), which is what the Helm chart uses. In `APP_ENV=production` the app refuses to start without a key of at least 32 chars. Outside production it generates a random per-process key instead of falling back to a shared constant. | same |
| 3, 4 | Search uses the ORM with bound parameters, escapes `%`/`_`, caps the query at 100 chars and results at 100 rows, and only searches the caller's own scans. | same |
| 5 | `GET /scans/{id}` filters on `owner_id`, same as PATCH/DELETE already did. Returns 404, not 403, so it doesn't confirm the ID exists. | same |
| 6 | Login no longer logs passwords. Failed logins log only the username. | same |
| 7, 8, 9 | Dependencies: PyJWT + bcrypt replace python-jose + passlib. fastapi/starlette/uvicorn/sqlalchemy/httpx/pytest upgraded. Unused `cryptography` and `python-multipart` removed. `pip-audit` reports 0 known vulnerabilities. | same |
| 11 | Replaced the reflecting middleware with Starlette's `CORSMiddleware` and an explicit allowlist (`CORS_ALLOWED_ORIGINS`, empty by default). | same |
| 14, 15, 17a (share feature) | Links lock after 5 bad passwords (atomic counter; opening the link without a password doesn't count). Deleting a scan deletes its links. Password accepted in `X-Share-Password` (preferred) or `?password=`. Access logs drop query strings and the token. `/share/*` responses send `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. | same |
| 21 | notify: express 4.18.2 → 4.22.3, axios 0.21.1 → 1.22.0, `uuid` replaced with `crypto.randomUUID`. `npm audit` is clean and the existing notify tests pass. | `notify: upgrade…` |
| 25 | `get_current_user` rejects inactive users. | `Fix critical/high findings…` |
| 26 | Helm templates set `namespace: {{ .Release.Namespace }}`. | `Add production Dockerfile…` |

**Not done in code, needs an owner:** the JWT key, DB password and `sk-vt-prod-…` API key were committed to git and should be treated as compromised. Moving them out of the code doesn't help on its own. They need rotating in whatever systems use them, and any tokens signed with the old key die when it changes.

## Deferred

### #18 / #19 / #20 – notify: SSRF, no auth, hardcoded service key

**Residual risk:** High. Anything that can reach notify on port 3001 can register a webhook pointing at internal services or the cloud metadata endpoint. It can also receive every scan event and list other people's webhook URLs.

**Why deferred:** The brief says notify needs no changes, and a proper fix is a design change, not a patch:

1. Authenticate callers. `/notify` should accept only the API (mTLS or a shared secret from the secrets manager). `/webhooks` needs real user auth and per-user ownership, which notify has no concept of today.
2. Validate destinations on every dispatch: https only, resolve DNS and block private/link-local/loopback ranges, disable redirects. The check has to run at send time, not just at registration, or DNS rebinding gets around it.
3. Replace the static `SERVICE_KEY` with a per-webhook HMAC signature (`X-Signature: sha256=...`) so receivers can verify payloads, and each secret only goes to its own endpoint.

**Effort:** about 1–2 days including tests. Point 2 is the fiddly part.

**Compensating controls in place:**

- I only wrote the Helm chart for the API. When notify is deployed, it needs its own NetworkPolicy allowing ingress only from the API pods. Egress should allow only 443 to the internet, with cloud metadata explicitly blocked (`169.254.169.254/32` in an `except` block). That alone removes most of #18 and #19.
- On AWS, IMDSv2 with hop limit 1 stops a pod from reaching instance credentials even if SSRF works.

### #12 / #13 – login brute force, password policy, user enumeration

**Residual risk:** Medium. Credential stuffing against `/auth/login`.

**Why deferred:** A proper per-account and per-IP limiter needs shared state (Redis). With one SQLite replica, an in-process limiter would reset on every restart. A password policy also breaks the starter tests that use passwords like `"pw"`.

**Effort:** About half a day: `slowapi` + Redis, a minimum length plus a breached-password check (k-anonymity HIBP API), and the same response for "username taken" as for success, followed by an email.

**Compensating control:** The ingress sets `limit-rps: 10` per client IP.

### #16 – share links can't be revoked early

**Residual risk:** Medium. A link sent to the wrong person stays valid until the 24h expiry, unless someone burns it with 5 wrong passwords (only possible if it has a password).

**Effort:** Small, about 1–2 hours. Add `DELETE /scans/{id}/share/{link_id}` plus `GET /scans/{id}/shares` to list active links, a `revoked_at` column, and a check in `get_shared_scan`.

**Compensating control:** The 24h TTL. In an emergency the owner can also delete the scan, which deletes its links.

### #23 – SQLite, single replica

**Residual risk:** Medium (availability and durability). One PVC is the only copy of the data. The chart runs exactly one replica with `Recreate` so two pods never write the same file.

**Effort:** About a day. Move to Postgres (RDS) with encryption at rest, automated backups and IAM auth or a rotated password from Secrets Manager. Add Alembic migrations, then raise replicas, add a PodDisruptionBudget and drop the PVC.

**Compensating control:** Volume snapshots via the storage class or Velero, if the cluster has them.

### #24 – JWT revocation

**Residual risk:** Low. A stolen token is good for up to 30 minutes.

**Effort:** Half a day for refresh tokens plus a `jti` denylist, or move to the company IdP (OIDC) and get revocation and MFA for free. The IdP is what I'd do.

### #22 – notify error handler / `Object.assign`

**Residual risk:** Low. Fold it into the notify rework above.

### #27 – container base image CVEs

Debian publishes some CVEs with no fix available, and CI doesn't gate on those (`--ignore-unfixed`). Watching them is enough. When the base tag moves, Dependabot opens a PR and the CI scan re-runs. If the unfixed list grows, the next step is a distroless Python 3.11 base. No shell or apt makes the image smaller and leaves less to patch. The exec-form `HEALTHCHECK` already avoids needing a shell.

## Process fixes (so this doesn't come back)

- The CI gates added here (SAST, SCA, container, IaC) are now required checks on `main`.
- Add `gitleaks` as a pre-commit hook and a CI step. Secrets in `config.py` should never have reached git in the first place.
- Turn on Dependabot for pip, npm, Docker and GitHub Actions. Then pin the actions to commit SHAs.
