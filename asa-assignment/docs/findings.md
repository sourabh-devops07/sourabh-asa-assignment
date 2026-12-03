# Security findings – VulnTracker

Scope: `app/` (FastAPI API, including my new share-link feature), `notify/` (webhook service), the Dockerfile and the Helm chart.

## How I rated severity

VulnTracker stores vulnerability details about our own and our customers' systems. Leaked records give an attacker a list of unpatched weaknesses to go after, so I treat confidentiality of scan data as the main asset, followed by integrity (someone marking a finding "resolved" when it isn't) and then availability.

I took the scanner severity as a starting point and then adjusted it for this app:

- **Critical**: exploitable remotely with nothing more than a free self-registered account (registration is open), and leads to account takeover or reading every tenant's data.
- **High**: exposes other users' data or credentials, but needs one more condition (a specific ID, network position, log access).
- **Medium**: real weakness, limited blast radius or needs an unusual setup.
- **Low**: hygiene / defence in depth.

## Tools

| Scan | Tool | Why this one |
|---|---|---|
| SAST | **Semgrep** (Python, JavaScript and secrets rulesets) + **Bandit** | Semgrep covers both services and has a JWT `alg=none` rule. Bandit adds Python-specific checks (hardcoded passwords, string-built SQL). The two overlap a little, which is useful as a cross-check. |
| SCA | **pip-audit** (PyPI/OSV advisories) + **npm audit** | Official tools for each ecosystem. They read the exact pinned versions and need no account or API key. |
| Container | **Trivy** (vuln + secret + misconfig scanners) | Scans OS packages and Python site-packages in the built image in one pass. Runs in CI after the image builds and passes a smoke test. |
| IaC | **Checkov** on the rendered Helm output + the Dockerfile | Strong Kubernetes policy set. Scanning the *rendered* manifests catches what actually gets applied, not template text. |

Raw output is in `reports/` (scans of the code **before** my fixes) and `reports/after/` (re-scan after fixes). The IaC first pass is in `reports/before/iac.checkov.json`.

Scanner noise I dismissed after checking:

- Semgrep `is-function-without-parentheses` on `user.is_active`: it's a column, not a method.
- Semgrep `logger-credential-disclosure` on the share-link log line: it logs a link ID and a counter, not the password.
- Bandit B105 on `"token_type": "bearer"`: that's the OAuth2 token type string.
- Checkov CKV_DOCKER_7 on the first Dockerfile: it couldn't resolve an `ARG` in `FROM`. I removed the ARG anyway, since a literal tag is easier to read.

## Findings

Origin: **S** = starter code, **N** = my new share-link feature, **D** = my deployment artefacts.

| # | Finding | Location | Found by | Sev | Why / business impact | Origin | Status |
|---|---|---|---|---|---|---|---|
| 1 | JWT decoder allows `alg: none`, and the resulting error leaks the signing key | `app/auth.py` `decode_token` + `main.py` error handler | Semgrep `jwt-python-none-alg`, manual (verified) | **Critical** | On its own `alg=none` does *not* bypass auth here: python-jose can't build a key for `none` and throws. The problem is that error isn't a `JWTError`, so it falls through to the global handler, which returns `str(exc)`. That string is `Unable to find an algorithm for key: <JWT secret>`. So a single unauthenticated request with a junk `none` token returns the signing key, and with it you can mint an HS256 token for any user. I reproduced the full chain against the starter code: one request, then `200` on another user's `/scans`. | S | Fixed (alg pinned, generic errors, new library) |
| 2 | JWT signing key, DB password and an admin API key committed in `config.py` | `app/config.py` | Bandit B105, manual | **Critical** | With the signing key, anyone who has seen the repo can mint valid tokens for any user, even after #1 is fixed. The key looks like a prod key (`sk-vt-prod-…`), so it should be treated as leaked and rotated. | S | Fixed (moved to env / mounted secret). Rotation is an ops task. |
| 3 | SQL injection in `/scans/search` | `app/database.py` | Semgrep `avoid-sqlalchemy-text`, Bandit B608, manual | **Critical** | The query is built with an f-string. Any registered user (registration is open) can `UNION SELECT` from `users`. I pulled every username and bcrypt hash with one request from a fresh account. The same works for every tenant's scans. | S | Fixed |
| 4 | Search returns every user's scans even with a harmless query | `app/database.py` | manual | **High** | No `owner_id` filter, so searching `"a"` lists other customers' findings. This is the same data exposure as #3 but needs no injection skill. | S | Fixed |
| 5 | IDOR on `GET /scans/{id}` | `app/main.py` | manual | **High** | Ownership isn't checked. IDs are sequential integers, so walking 1..N reads everyone's findings. PATCH/DELETE did check, which suggests this was an oversight. Verified: a second user got `200` on the first user's scan. | S | Fixed |
| 6 | Plaintext passwords written to logs on every login attempt | `app/main.py` `login` | Semgrep `logger-credential-disclosure` | **High** | Anyone with log access (ops staff, log platform, a compromised log shipper) gets valid passwords, and failed attempts often contain a user's real password for another site. Logs are usually retained longer and guarded less than the DB. | S | Fixed |
| 7 | `python-jose 3.3.0` (+ `ecdsa`): CVE-2024-33663 algorithm confusion, CVE-2024-33664 JWE decompression DoS, CVE-2024-23342; some advisories have no fixed release | `requirements.txt` | pip-audit | **High** | The JWT library guards every request. Even 3.4.0 leaves open advisories, and the project is barely maintained. | S | Fixed: replaced with PyJWT |
| 8 | `starlette 0.27` / `fastapi 0.104` / `python-multipart 0.0.6` DoS CVEs (e.g. CVE-2024-24762, CVE-2024-47874) | `requirements.txt` | pip-audit | **Medium** | Unauthenticated request-parsing DoS. Lowered from High because the app has no form/multipart endpoints, which removes the most common trigger. Still worth fixing since it's a version bump. | S | Fixed (upgraded, removed unused `python-multipart`) |
| 9 | `cryptography 38.0.1`, 20+ advisories | `requirements.txt` | pip-audit | **Low** | Pinned but not imported anywhere; it only came in for `python-jose`. Low reachability, but it ships in the image and keeps the scanners red. | S | Fixed (removed) |
| 10 | Unhandled exceptions return message, traceback, file paths and URL | `app/main.py` | manual | **High** | Normally Medium. Raised to High because, as #1 shows, at least one exception message carries the JWT secret. Any library that puts a secret or a query in its error text leaks it straight to the client. | S | Fixed |
| 11 | CORS reflects any `Origin` with `Allow-Credentials: true` | `app/main.py` | manual | **Medium** | Looks bad, but auth is a Bearer header, not a cookie, so a malicious site can't make the browser attach credentials. Medium rather than High for that reason. It would turn High the moment someone adds cookie auth. | S | Fixed (explicit allowlist, empty by default) |
| 12 | No brute-force protection on `/auth/login` | `app/main.py` | manual | **Medium** | Unlimited online password guessing. bcrypt slows each attempt but doesn't stop credential stuffing. | S | Partly: coarse rate limit at the ingress. App-level limiter deferred. |
| 13 | No password policy; register reveals whether a username/email exists | `app/main.py` | manual | **Low** | Weak passwords make #12 worse. Enumeration helps targeting. | S | Deferred |
| 14 | Share link password unlimited guessing | `app/main.py` `GET /share/{token}` | manual (self-review) | **High** | The share endpoint is public by design. Anyone who gets the URL (forwarded email, ticket, chat) can try passwords forever, and an auditor-chosen password is often short. Behind it is a full finding with remediation notes. | N | Fixed: link locks after 5 bad tries |
| 15 | Share password travels in the URL query string | `GET /share/{token}?password=` | manual (self-review) | **Medium** | Query strings land in uvicorn access logs, proxy/CDN logs, browser history and `Referer` headers. The spec asks for a query param, so I kept it. | N | Fixed: access-log redaction, `X-Share-Password` header option, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` |
| 16 | No way to revoke a share link before it expires | share feature | manual | **Medium** | If a link goes to the wrong person, the owner has to wait up to 24h. | N | Deferred |
| 17 | bcrypt check on an unauthenticated endpoint is CPU-heavy | `GET /share/{token}` | manual | **Low** | Repeated requests burn CPU. Bounded by the 5-try lockout (only valid tokens reach bcrypt) and the ingress rate limit. | N | Mitigated |
| 17a | Deleting a scan left its share links behind, and SQLite can reuse the freed ID | `DELETE /scans/{id}` + share feature | manual (self-review, verified with a test) | **High** | Scan IDs are global, not per user. If the deleted scan had the highest ID, the next scan anyone creates gets the same ID, and the old public link now shows that scan. That's another customer's finding, readable by whoever has the old URL. | N | Fixed: links are deleted with the scan |
| 18 | Notify: webhook URL not validated (SSRF) | `notify/src/index.js`, `dispatcher.js` | manual | **High** | Anyone who can reach notify can register `http://169.254.169.254/...` or an internal admin URL, and every scan event makes notify call it. On AWS that can mean instance credentials. axios also follows redirects. | S | Deferred (see plan) |
| 19 | Notify: no authentication on `/webhooks` or `/notify` | `notify/src/index.js` | Semgrep `express-data-exfiltration` (partial), manual | **High** | Anyone on the network can register a webhook and receive every scan title/severity/owner, list everyone else's webhook URLs, or inject fake `scan.created` events. The code comment says "assumed internal only", but nothing enforces that. | S | Deferred; NetworkPolicy is the compensating control |
| 20 | Notify: hardcoded `SERVICE_KEY` sent to every webhook | `notify/src/config.js` | Semgrep `generic-api-key` | **Medium** | The "secret" is in the repo and goes out in a header to whatever URL anyone registers, so it authenticates nothing. | S | Deferred |
| 21 | Notify: vulnerable deps: express 4.18.2 (path-to-regexp ReDoS, body-parser DoS, open redirect), axios 0.21.1 (CVE-2025-27152 SSRF/credential leak, ReDoS), proxy-addr (rated critical) | `notify/package.json` | npm audit | **High** | The axios issue matters here because notify posts to user-supplied URLs (#18). The proxy-addr critical isn't reachable: notify never enables `trust proxy`. I'd rate that one Low on its own. | S | Fixed (express 4.22.3, axios 1.22.0, uuid dropped) |
| 22 | Notify: error handler returns stack traces; `metadata` copied with `Object.assign` | `notify/src/index.js` | manual | **Low** | Stack traces leak internals. On `Object.assign`: a JSON `__proto__` key only changes that one object's prototype, not `Object.prototype` globally, so this is not a real prototype-pollution exploit. Low. | S | Deferred |
| 23 | Single-replica SQLite, no backups, no encryption at rest beyond the volume | `app/database.py`, Helm | manual | **Medium** | One pod or disk loss means downtime or data loss for the system of record. Not a confidentiality bug, but a production blocker. | S / D | Deferred |
| 24 | JWTs can't be revoked; HS256 shared secret | `app/auth.py` | manual | **Low** | A stolen token works for up to 30 minutes. Acceptable for now with short expiry. | S | Deferred |
| 25 | `is_active` never checked, so disabled users can still log in with existing tokens | `app/auth.py` | manual | **Low** | No "disable user" flow exists yet, but the check costs nothing. | S | Fixed |
| 26 | Helm resources landed in the `default` namespace | Helm chart | Checkov CKV_K8S_21 | **Low** | Weaker isolation, and NetworkPolicy/RBAC scoping gets messy. | D | Fixed (`namespace: {{ .Release.Namespace }}`) |
| 27 | Container image OS/library CVEs | Docker image | Trivy (CI `container-scan` job) | see report | Runtime image is slim Debian with `apt-get upgrade` at build. The Python layer contains only the pinned, now-clean deps. CI fails the build on any **fixable CRITICAL**. Unfixed Debian CVEs are tracked, not gated. | D | Gated in CI; see `reports/container.trivy.json` |

## What I'd look at first if I had another day

1. Notify (#18, #19). It's the biggest remaining hole and can be reached by anything inside the cluster.
2. Rotating every secret that was in git (#2). Moving them out of the code doesn't un-leak them.
3. Rate limiting in the app itself (#12, #14), not just at the ingress.
